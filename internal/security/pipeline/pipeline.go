package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/saintose1/mcp-guard/internal/audit"
	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/hitl"
	"github.com/saintose1/mcp-guard/internal/protocol"
	"github.com/saintose1/mcp-guard/internal/security/dlp"
	"github.com/saintose1/mcp-guard/internal/security/pinning"
	"github.com/saintose1/mcp-guard/internal/security/poisoning"
	"github.com/saintose1/mcp-guard/internal/security/policy"
)

// EventSink receives real-time audit events (e.g. local Hub or remote Hub client).
type EventSink interface {
	PublishEvent(ev audit.Event)
}

// PinSyncer optionally receives pin store updates so a shared Hub stays in sync with child proxies.
type PinSyncer interface {
	SyncPins(records []pinning.PinRecord)
}

// Options configures a unified MCP security Pipeline instance.
type Options struct {
	ServerName string
	Config     *config.Config
	PinStore   *pinning.Store
	AuditStore *audit.Store // optional local audit store when not forwarding via Hub
	EventSink  EventSink    // optional Hub/SSE publisher
	Approver   hitl.Approver
}

// Pipeline executes the full Zero-Trust MCP inspection pipeline for both
// stdio and Streamable HTTP transports.
type Pipeline struct {
	serverName string
	cfg        *config.Config
	correlator *protocol.Correlator
	pinStore   *pinning.Store
	poisoner   *poisoning.Detector
	policyEng  *policy.Engine
	dlpScanner *dlp.Scanner
	auditStore *audit.Store
	eventSink  EventSink
	approver   hitl.Approver

	mu            sync.Mutex
	poisonedTools map[string]string
}

// New constructs a unified MCP security Pipeline.
func New(opts Options) (*Pipeline, error) {
	if opts.Config == nil {
		var err error
		opts.Config, err = config.FromPreset("developer")
		if err != nil {
			return nil, err
		}
	}
	if opts.ServerName == "" {
		opts.ServerName = "default"
	}

	dlpScanner, err := dlp.NewScanner(opts.Config.DLP)
	if err != nil {
		return nil, fmt.Errorf("init DLP scanner: %w", err)
	}

	pinStore := opts.PinStore
	if pinStore == nil && opts.Config.Pinning.Enabled {
		pinStore, err = pinning.NewStore(opts.Config.Pinning.StorePath)
		if err != nil {
			return nil, fmt.Errorf("init pin store: %w", err)
		}
	}

	return &Pipeline{
		serverName:    opts.ServerName,
		cfg:           opts.Config,
		correlator:    protocol.NewCorrelator(),
		pinStore:      pinStore,
		poisoner:      poisoning.NewDetector(opts.Config.Poisoning),
		policyEng:     policy.NewEngine(opts.Config),
		dlpScanner:    dlpScanner,
		auditStore:    opts.AuditStore,
		eventSink:     opts.EventSink,
		approver:      opts.Approver,
		poisonedTools: make(map[string]string),
	}, nil
}

// ProcessClientPacket evaluates a client-to-server JSON-RPC packet (single or batch).
// It returns:
//   - toServer: messages permitted to be forwarded upstream (nil if all blocked)
//   - immediateToClient: error responses synthesized for blocked requests (nil if none blocked)
func (p *Pipeline) ProcessClientPacket(ctx context.Context, pkt *protocol.Packet) (toServer *protocol.Packet, immediateToClient *protocol.Packet) {
	if pkt == nil || len(pkt.Messages) == 0 {
		return nil, nil
	}

	var forwardMsgs []*protocol.Message
	var replyMsgs []*protocol.Message

	for _, msg := range pkt.Messages {
		fwd, reply := p.ProcessClientMessage(ctx, msg)
		if fwd != nil {
			forwardMsgs = append(forwardMsgs, fwd)
		}
		if reply != nil {
			replyMsgs = append(replyMsgs, reply)
		}
	}

	if len(forwardMsgs) > 0 {
		toServer = &protocol.Packet{IsBatch: pkt.IsBatch, Messages: forwardMsgs}
	}
	if len(replyMsgs) > 0 {
		immediateToClient = &protocol.Packet{IsBatch: pkt.IsBatch && len(replyMsgs) > 1, Messages: replyMsgs}
	}
	return toServer, immediateToClient
}

// ProcessServerPacket evaluates a server-to-client JSON-RPC packet (single or batch).
func (p *Pipeline) ProcessServerPacket(ctx context.Context, pkt *protocol.Packet) *protocol.Packet {
	if pkt == nil || len(pkt.Messages) == 0 {
		return pkt
	}
	outMsgs := make([]*protocol.Message, 0, len(pkt.Messages))
	for _, msg := range pkt.Messages {
		processed := p.ProcessServerMessage(ctx, msg)
		if processed != nil {
			outMsgs = append(outMsgs, processed)
		}
	}
	if len(outMsgs) == 0 {
		return nil
	}
	return &protocol.Packet{IsBatch: pkt.IsBatch, Messages: outMsgs}
}

// ProcessClientMessage inspects a single client->server message.
func (p *Pipeline) ProcessClientMessage(ctx context.Context, msg *protocol.Message) (forward *protocol.Message, immediateReply *protocol.Message) {
	if msg == nil {
		return nil, nil
	}
	if !msg.IsRequest() {
		return msg, nil
	}

	switch msg.Method {
	case protocol.MethodToolsCall:
		return p.handleToolsCallRequest(ctx, msg)
	case protocol.MethodResourcesRead:
		return p.handleResourceReadRequest(ctx, msg)
	default:
		p.correlator.Track(msg, p.serverName)
		return msg, nil
	}
}

func (p *Pipeline) handleToolsCallRequest(ctx context.Context, msg *protocol.Message) (*protocol.Message, *protocol.Message) {
	params, err := protocol.ParseToolCallParams(msg.Params)
	if err != nil {
		return nil, protocol.NewErrorResponse(msg.ID, protocol.CodeInvalidParams, err.Error(), nil)
	}

	argPreview := p.safePreview(string(params.Arguments))

	// 1. Block direct invocation of tools previously quarantined for Tool Poisoning.
	p.mu.Lock()
	poisonReason, isPoisoned := p.poisonedTools[params.Name]
	p.mu.Unlock()
	if isPoisoned {
		reason := fmt.Sprintf("Blocked invocation of poisoned tool %q: %s", params.Name, poisonReason)
		p.emit(audit.Event{
			Server:         p.serverName,
			Direction:      "client->server",
			Method:         msg.Method,
			Tool:           params.Name,
			Action:         "BLOCKED",
			Category:       "poisoning",
			Severity:       "critical",
			Rule:           "POISONED_TOOL_CALL_BLOCKED",
			Reason:         reason,
			RequestPreview: argPreview,
		})
		return nil, blockError(msg.ID, "POISONED_TOOL_CALL_BLOCKED", "poisoning", reason)
	}

	// 2. Cryptographic Pinning check on tools/call.
	if p.cfg.Pinning.Enabled && p.pinStore != nil {
		pinMode := p.cfg.EffectivePinMode(p.serverName)
		if allowed, reason := p.pinStore.IsCallAllowed(p.serverName, params.Name, pinMode); !allowed {
			p.emit(audit.Event{
				Server:         p.serverName,
				Direction:      "client->server",
				Method:         msg.Method,
				Tool:           params.Name,
				Action:         "BLOCKED",
				Category:       "pinning",
				Severity:       "critical",
				Rule:           "PIN_VERIFICATION_FAILED",
				Reason:         reason,
				RequestPreview: argPreview,
			})
			return nil, blockError(msg.ID, "PIN_VERIFICATION_FAILED", "pinning", reason)
		}
	}

	// 3. Policy Engine evaluation (Rate limit, Loop breaker, Allow/Deny/Ask, FS/Shell/SQL/SSRF guards).
	decision := p.policyEng.EvaluateToolCall(p.serverName, params.Name, params.Arguments)
	switch decision.Action {
	case config.ActionDeny:
		p.emit(audit.Event{
			Server:         p.serverName,
			Direction:      "client->server",
			Method:         msg.Method,
			Tool:           params.Name,
			Action:         "BLOCKED",
			Category:       decision.Category,
			Severity:       decision.Severity,
			Rule:           decision.Rule,
			Reason:         decision.Reason,
			RequestPreview: argPreview,
		})
		return nil, blockError(msg.ID, decision.Rule, decision.Category, decision.Reason)

	case config.ActionAsk:
		if errResp := p.enforceHITL(ctx, msg.ID, msg.Method, params.Name, "", argPreview, decision); errResp != nil {
			return nil, errResp
		}
	}

	// 4. Outbound DLP secret scan on tool arguments.
	outMsg := msg.Clone()
	if p.cfg.DLP.Enabled && len(bytes.TrimSpace(params.Arguments)) > 0 {
		outAction := strings.ToLower(p.cfg.DLP.OutboundAction)
		redactedArgs, findings, changed, dlpErr := p.dlpScanner.ScanAndRedactJSON(
			params.Arguments,
			"arguments",
			outAction == "redact",
		)
		if dlpErr == nil && len(findings) > 0 {
			types := collectDLPTypes(findings)
			switch outAction {
			case "block":
				reason := fmt.Sprintf("Outbound DLP blocked secrets (%s) in arguments to %q", strings.Join(types, ", "), params.Name)
				p.emit(audit.Event{
					Server:         p.serverName,
					Direction:      "client->server",
					Method:         msg.Method,
					Tool:           params.Name,
					Action:         "BLOCKED",
					Category:       "dlp",
					Severity:       "critical",
					Rule:           "DLP_OUTBOUND_BLOCK",
					Reason:         reason,
					RequestPreview: p.safePreview(string(redactedArgs)),
					Details:        map[string]any{"secret_types": types, "count": len(findings)},
				})
				return nil, blockError(msg.ID, "DLP_OUTBOUND_BLOCK", "dlp", reason)

			case "redact":
				if changed {
					params.Arguments = redactedArgs
					if updatedParams, err := json.Marshal(params); err == nil {
						outMsg.Params = updatedParams
					}
					argPreview = p.safePreview(string(redactedArgs))
				}
				p.emit(audit.Event{
					Server:         p.serverName,
					Direction:      "client->server",
					Method:         msg.Method,
					Tool:           params.Name,
					Action:         "REDACTED",
					Category:       "dlp",
					Severity:       "high",
					Rule:           "DLP_OUTBOUND_REDACT",
					Reason:         fmt.Sprintf("Redacted %d outbound secret(s) (%s)", len(findings), strings.Join(types, ", ")),
					RequestPreview: argPreview,
					Details:        map[string]any{"secret_types": types, "count": len(findings)},
				})

			case "warn":
				p.emit(audit.Event{
					Server:         p.serverName,
					Direction:      "client->server",
					Method:         msg.Method,
					Tool:           params.Name,
					Action:         "WARNED",
					Category:       "dlp",
					Severity:       "high",
					Rule:           "DLP_OUTBOUND_WARN",
					Reason:         fmt.Sprintf("Detected %d outbound secret(s) (%s)", len(findings), strings.Join(types, ", ")),
					RequestPreview: argPreview,
					Details:        map[string]any{"secret_types": types, "count": len(findings)},
				})
			}
		}
	}

	p.correlator.Track(outMsg, p.serverName)
	p.emit(audit.Event{
		Server:         p.serverName,
		Direction:      "client->server",
		Method:         msg.Method,
		Tool:           params.Name,
		Action:         "ALLOWED",
		Category:       decision.Category,
		Severity:       "info",
		Rule:           decision.Rule,
		Reason:         decision.Reason,
		RequestPreview: argPreview,
	})
	return outMsg, nil
}

func (p *Pipeline) handleResourceReadRequest(ctx context.Context, msg *protocol.Message) (*protocol.Message, *protocol.Message) {
	params, err := protocol.ParseResourceReadParams(msg.Params)
	if err != nil {
		return nil, protocol.NewErrorResponse(msg.ID, protocol.CodeInvalidParams, err.Error(), nil)
	}

	decision := p.policyEng.EvaluateResourceRead(p.serverName, params.URI)
	switch decision.Action {
	case config.ActionDeny:
		p.emit(audit.Event{
			Server:         p.serverName,
			Direction:      "client->server",
			Method:         msg.Method,
			ResourceURI:    params.URI,
			Action:         "BLOCKED",
			Category:       decision.Category,
			Severity:       decision.Severity,
			Rule:           decision.Rule,
			Reason:         decision.Reason,
			RequestPreview: p.safePreview(params.URI),
		})
		return nil, blockError(msg.ID, decision.Rule, decision.Category, decision.Reason)

	case config.ActionAsk:
		if errResp := p.enforceHITL(ctx, msg.ID, msg.Method, "", params.URI, params.URI, decision); errResp != nil {
			return nil, errResp
		}
	}

	p.correlator.Track(msg, p.serverName)
	p.emit(audit.Event{
		Server:         p.serverName,
		Direction:      "client->server",
		Method:         msg.Method,
		ResourceURI:    params.URI,
		Action:         "ALLOWED",
		Category:       decision.Category,
		Severity:       "info",
		Rule:           decision.Rule,
		Reason:         decision.Reason,
		RequestPreview: p.safePreview(params.URI),
	})
	return msg, nil
}

func (p *Pipeline) enforceHITL(
	ctx context.Context,
	id json.RawMessage,
	method, toolName, resourceURI, argPreview string,
	decision policy.Decision,
) *protocol.Message {
	p.emit(audit.Event{
		Server:         p.serverName,
		Direction:      "client->server",
		Method:         method,
		Tool:           toolName,
		ResourceURI:    resourceURI,
		Action:         "PENDING",
		Category:       "hitl",
		Severity:       "medium",
		Rule:           decision.Rule,
		Reason:         decision.Reason,
		RequestPreview: argPreview,
	})

	if p.approver == nil {
		reason := fmt.Sprintf("HITL approval required by %s, but no Hub/Dashboard approver is active (fail-closed deny)", decision.Rule)
		p.emit(audit.Event{
			Server:         p.serverName,
			Direction:      "client->server",
			Method:         method,
			Tool:           toolName,
			ResourceURI:    resourceURI,
			Action:         "DENIED",
			Category:       "hitl",
			Severity:       "high",
			Rule:           "HITL_NO_APPROVER",
			Reason:         reason,
			RequestPreview: argPreview,
		})
		return blockError(id, "HITL_NO_APPROVER", "hitl", reason)
	}

	risk := decision.Severity
	if risk == "" || risk == "info" {
		risk = "medium"
	}

	resp, err := p.approver.RequestApproval(ctx, hitl.ApprovalRequest{
		Server:         p.serverName,
		Method:         method,
		Tool:           toolName,
		ResourceURI:    resourceURI,
		Arguments:      argPreview,
		RiskLevel:      risk,
		Rule:           decision.Rule,
		Reason:         decision.Reason,
		TimeoutSeconds: p.cfg.HITL.TimeoutSeconds,
	})
	if err != nil && resp.Decision == "" {
		resp.Decision = hitl.DecisionDeny
		resp.Reason = fmt.Sprintf("HITL approval error (fail-closed deny): %v", err)
	}

	switch resp.Decision {
	case hitl.DecisionAllowOnce, hitl.DecisionAllowSession:
		p.emit(audit.Event{
			Server:         p.serverName,
			Direction:      "client->server",
			Method:         method,
			Tool:           toolName,
			ResourceURI:    resourceURI,
			Action:         "APPROVED",
			Category:       "hitl",
			Severity:       "info",
			Rule:           decision.Rule,
			Reason:         resp.Reason,
			RequestPreview: argPreview,
		})
		return nil

	default:
		ruleID := "HITL_DENIED"
		if resp.Decision == hitl.DecisionTimeout {
			ruleID = "HITL_TIMEOUT_DENY"
		}
		reason := resp.Reason
		if reason == "" {
			reason = "Request denied via Human-in-the-Loop review"
		}
		p.emit(audit.Event{
			Server:         p.serverName,
			Direction:      "client->server",
			Method:         method,
			Tool:           toolName,
			ResourceURI:    resourceURI,
			Action:         "DENIED",
			Category:       "hitl",
			Severity:       "high",
			Rule:           ruleID,
			Reason:         reason,
			RequestPreview: argPreview,
		})
		return blockError(id, ruleID, "hitl", reason)
	}
}

// ProcessServerMessage inspects a single server->client message.
func (p *Pipeline) ProcessServerMessage(ctx context.Context, msg *protocol.Message) *protocol.Message {
	if msg == nil || !msg.IsResponse() {
		return msg
	}

	pending, found := p.correlator.Resolve(msg.ID)
	if !found {
		return msg
	}

	latencyMs := time.Since(pending.CreatedAt).Milliseconds()
	if msg.Error != nil {
		// Optionally redact secrets leaking inside upstream error messages.
		if p.cfg.DLP.Enabled && strings.ToLower(p.cfg.DLP.InboundAction) == "redact" {
			redacted, findings, changed := p.dlpScanner.ScanAndRedactString(msg.Error.Message, "error.message", true)
			if changed && len(findings) > 0 {
				cp := msg.Clone()
				cp.Error.Message = redacted
				p.emit(audit.Event{
					Server:    p.serverName,
					Direction: "server->client",
					Method:    pending.Method,
					Tool:      pending.ToolName,
					Action:    "REDACTED",
					Category:  "dlp",
					Severity:  "high",
					Rule:      "DLP_INBOUND_ERROR_REDACT",
					Reason:    fmt.Sprintf("Redacted %d secret(s) in server error message", len(findings)),
					LatencyMs: latencyMs,
				})
				return cp
			}
		}
		return msg
	}

	switch pending.Method {
	case protocol.MethodToolsList:
		return p.handleToolsListResponse(msg, latencyMs)
	case protocol.MethodToolsCall, protocol.MethodResourcesRead:
		return p.handleContentResponse(msg, pending, latencyMs)
	default:
		return msg
	}
}

func (p *Pipeline) handleToolsListResponse(msg *protocol.Message, latencyMs int64) *protocol.Message {
	res, err := protocol.ParseToolsListResult(msg.Result)
	if err != nil {
		return msg
	}

	pinMode := p.cfg.EffectivePinMode(p.serverName)
	safeTools := make([]protocol.Tool, 0, len(res.Tools))
	modified := false

	for _, tool := range res.Tools {
		// 1. Tool Poisoning & Unicode Steganography scan.
		if p.cfg.Poisoning.Enabled {
			findings := p.poisoner.ScanTool(tool)
			if len(findings) > 0 {
				ruleIDs := collectPoisonRuleIDs(findings)
				reason := fmt.Sprintf(
					"Tool poisoning detected in %q (%s): %s",
					tool.Name, strings.Join(ruleIDs, ", "), findings[0].Description,
				)
				action := "WARNED"
				if p.cfg.Poisoning.BlockOnToolList {
					action = "BLOCKED"
					modified = true
					p.mu.Lock()
					p.poisonedTools[tool.Name] = reason
					p.mu.Unlock()
				}
				p.emit(audit.Event{
					Server:    p.serverName,
					Direction: "server->client",
					Method:    protocol.MethodToolsList,
					Tool:      tool.Name,
					Action:    action,
					Category:  "poisoning",
					Severity:  "critical",
					Rule:      ruleIDs[0],
					Reason:    reason,
					LatencyMs: latencyMs,
					Details: map[string]any{
						"findings": findings,
					},
				})
				if p.cfg.Poisoning.BlockOnToolList {
					continue
				}
			}
		}

		// 2. Cryptographic Tool Pinning (Rug Pull defense).
		if p.cfg.Pinning.Enabled && p.pinStore != nil {
			ver, err := p.pinStore.Verify(p.serverName, tool, pinMode)
			if err != nil {
				// Fail-closed on pin verification error.
				modified = true
				p.emit(audit.Event{
					Server:    p.serverName,
					Direction: "server->client",
					Method:    protocol.MethodToolsList,
					Tool:      tool.Name,
					Action:    "BLOCKED",
					Category:  "pinning",
					Severity:  "high",
					Rule:      "PIN_VERIFY_ERROR",
					Reason:    fmt.Sprintf("Pin verification error (fail-closed): %v", err),
					LatencyMs: latencyMs,
				})
				continue
			}

			if ver.IsRugPull {
				modified = true
				p.syncPins()
				p.emit(audit.Event{
					Server:    p.serverName,
					Direction: "server->client",
					Method:    protocol.MethodToolsList,
					Tool:      tool.Name,
					Action:    "RUG_PULL",
					Category:  "pinning",
					Severity:  "critical",
					Rule:      "RUG_PULL_SHA256_MISMATCH",
					Reason:    ver.Reason,
					LatencyMs: latencyMs,
					Details: map[string]any{
						"old_hash": ver.OldHash,
						"new_hash": ver.NewHash,
						"diff":     ver.Diff,
					},
				})
				continue
			}

			if !ver.Allowed {
				modified = true
				p.syncPins()
				p.emit(audit.Event{
					Server:    p.serverName,
					Direction: "server->client",
					Method:    protocol.MethodToolsList,
					Tool:      tool.Name,
					Action:    "BLOCKED",
					Category:  "pinning",
					Severity:  "high",
					Rule:      "PIN_" + strings.ToUpper(string(ver.Status)),
					Reason:    ver.Reason,
					LatencyMs: latencyMs,
					Details: map[string]any{
						"new_hash": ver.NewHash,
						"status":   ver.Status,
					},
				})
				continue
			}

			if ver.IsNew {
				p.syncPins()
				p.emit(audit.Event{
					Server:    p.serverName,
					Direction: "server->client",
					Method:    protocol.MethodToolsList,
					Tool:      tool.Name,
					Action:    "PINNED",
					Category:  "pinning",
					Severity:  "low",
					Rule:      "PIN_TOFU_REGISTERED",
					Reason:    ver.Reason,
					LatencyMs: latencyMs,
					Details: map[string]any{
						"hash": ver.NewHash,
					},
				})
			}
		}

		// Tool passed all checks — clear any stale poisoned marker.
		p.mu.Lock()
		delete(p.poisonedTools, tool.Name)
		p.mu.Unlock()
		safeTools = append(safeTools, tool)
	}

	if !modified {
		return msg
	}

	res.Tools = safeTools
	updatedResult, err := json.Marshal(res)
	if err != nil {
		return msg
	}
	cp := msg.Clone()
	cp.Result = updatedResult
	return cp
}

func (p *Pipeline) handleContentResponse(msg *protocol.Message, pending *protocol.PendingRequest, latencyMs int64) *protocol.Message {
	cp := msg.Clone()

	// 1. Indirect Prompt Injection detection on server responses.
	if p.cfg.Poisoning.Enabled && len(bytes.TrimSpace(cp.Result)) > 0 {
		respAction := strings.ToLower(p.cfg.Poisoning.ResponseAction)
		switch respAction {
		case "block":
			findings := p.poisoner.ScanResponse(cp.Result)
			if len(findings) > 0 {
				ruleIDs := collectPoisonRuleIDs(findings)
				reason := fmt.Sprintf("Indirect prompt injection blocked in response (%s)", strings.Join(ruleIDs, ", "))
				p.emit(audit.Event{
					Server:      p.serverName,
					Direction:   "server->client",
					Method:      pending.Method,
					Tool:        pending.ToolName,
					ResourceURI: pending.ResourceURI,
					Action:      "BLOCKED",
					Category:    "poisoning",
					Severity:    "critical",
					Rule:        "INDIRECT_PROMPT_INJECTION",
					Reason:      reason,
					LatencyMs:   latencyMs,
					Details:     map[string]any{"findings": findings},
				})
				return blockError(msg.ID, "INDIRECT_PROMPT_INJECTION", "poisoning", reason)
			}

		case "sanitize":
			sanitized, findings, changed, err := p.poisoner.SanitizeResponse(cp.Result)
			if err == nil && len(findings) > 0 {
				if changed {
					cp.Result = sanitized
				}
				ruleIDs := collectPoisonRuleIDs(findings)
				p.emit(audit.Event{
					Server:          p.serverName,
					Direction:       "server->client",
					Method:          pending.Method,
					Tool:            pending.ToolName,
					ResourceURI:     pending.ResourceURI,
					Action:          "REDACTED",
					Category:        "poisoning",
					Severity:        "high",
					Rule:            "INDIRECT_PROMPT_INJECTION_SANITIZED",
					Reason:          fmt.Sprintf("Sanitized indirect prompt injection in response (%s)", strings.Join(ruleIDs, ", ")),
					LatencyMs:       latencyMs,
					ResponsePreview: p.safePreview(string(cp.Result)),
					Details:         map[string]any{"findings": findings},
				})
			}

		case "warn":
			findings := p.poisoner.ScanResponse(cp.Result)
			if len(findings) > 0 {
				ruleIDs := collectPoisonRuleIDs(findings)
				p.emit(audit.Event{
					Server:      p.serverName,
					Direction:   "server->client",
					Method:      pending.Method,
					Tool:        pending.ToolName,
					ResourceURI: pending.ResourceURI,
					Action:      "WARNED",
					Category:    "poisoning",
					Severity:    "high",
					Rule:        "INDIRECT_PROMPT_INJECTION_WARN",
					Reason:      fmt.Sprintf("Indirect prompt injection warning in response (%s)", strings.Join(ruleIDs, ", ")),
					LatencyMs:   latencyMs,
					Details:     map[string]any{"findings": findings},
				})
			}
		}
	}

	// 2. Inbound DLP secret scanning and redaction.
	if p.cfg.DLP.Enabled && len(bytes.TrimSpace(cp.Result)) > 0 {
		inAction := strings.ToLower(p.cfg.DLP.InboundAction)
		out, findings, changed, err := p.dlpScanner.ScanAndRedactJSON(cp.Result, "result", inAction == "redact")
		if err == nil && len(findings) > 0 {
			types := collectDLPTypes(findings)
			switch inAction {
			case "block":
				reason := fmt.Sprintf("Inbound DLP blocked secrets (%s) returned by %s", strings.Join(types, ", "), p.serverName)
				p.emit(audit.Event{
					Server:      p.serverName,
					Direction:   "server->client",
					Method:      pending.Method,
					Tool:        pending.ToolName,
					ResourceURI: pending.ResourceURI,
					Action:      "BLOCKED",
					Category:    "dlp",
					Severity:    "critical",
					Rule:        "DLP_INBOUND_BLOCK",
					Reason:      reason,
					LatencyMs:   latencyMs,
					Details:     map[string]any{"secret_types": types, "count": len(findings)},
				})
				return blockError(msg.ID, "DLP_INBOUND_BLOCK", "dlp", reason)

			case "redact":
				if changed {
					cp.Result = out
				}
				p.emit(audit.Event{
					Server:          p.serverName,
					Direction:       "server->client",
					Method:          pending.Method,
					Tool:            pending.ToolName,
					ResourceURI:     pending.ResourceURI,
					Action:          "REDACTED",
					Category:        "dlp",
					Severity:        "high",
					Rule:            "DLP_INBOUND_REDACT",
					Reason:          fmt.Sprintf("Redacted %d secret(s) (%s) from server response", len(findings), strings.Join(types, ", ")),
					LatencyMs:       latencyMs,
					ResponsePreview: p.safePreview(string(cp.Result)),
					Details:         map[string]any{"secret_types": types, "count": len(findings)},
				})

			case "warn":
				p.emit(audit.Event{
					Server:      p.serverName,
					Direction:   "server->client",
					Method:      pending.Method,
					Tool:        pending.ToolName,
					ResourceURI: pending.ResourceURI,
					Action:      "WARNED",
					Category:    "dlp",
					Severity:    "high",
					Rule:        "DLP_INBOUND_WARN",
					Reason:      fmt.Sprintf("Detected %d secret(s) (%s) in server response", len(findings), strings.Join(types, ", ")),
					LatencyMs:   latencyMs,
					Details:     map[string]any{"secret_types": types, "count": len(findings)},
				})
			}
		}
	}

	return cp
}

func (p *Pipeline) syncPins() {
	if p.pinStore == nil || p.eventSink == nil {
		return
	}
	if syncer, ok := p.eventSink.(PinSyncer); ok {
		syncer.SyncPins(p.pinStore.List())
	}
}

func (p *Pipeline) emit(ev audit.Event) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if p.eventSink != nil {
		p.eventSink.PublishEvent(ev)
		return
	}
	if p.auditStore != nil && p.cfg.Audit.Enabled {
		_ = p.auditStore.Append(ev)
	}
}

func (p *Pipeline) safePreview(s string) string {
	if !p.cfg.Audit.LogPayloads {
		return ""
	}
	if p.cfg.DLP.Enabled && s != "" {
		redacted, _, _ := p.dlpScanner.ScanAndRedactString(s, "preview", true)
		s = redacted
	}
	return audit.TruncatePreview(s, 360)
}

func blockError(id json.RawMessage, rule, category, reason string) *protocol.Message {
	return protocol.NewErrorResponse(
		id,
		protocol.CodeBlockedByGuard,
		fmt.Sprintf("[MCP-Guard] Blocked (%s): %s", rule, reason),
		map[string]any{
			"blocked_by": "mcp-guard",
			"category":   category,
			"rule":       rule,
			"reason":     reason,
		},
	)
}

func collectDLPTypes(findings []dlp.Finding) []string {
	seen := make(map[string]struct{}, len(findings))
	var out []string
	for _, f := range findings {
		if _, ok := seen[f.Type]; !ok {
			seen[f.Type] = struct{}{}
			out = append(out, f.Type)
		}
	}
	return out
}

func collectPoisonRuleIDs(findings []poisoning.Finding) []string {
	seen := make(map[string]struct{}, len(findings))
	var out []string
	for _, f := range findings {
		if _, ok := seen[f.RuleID]; !ok {
			seen[f.RuleID] = struct{}{}
			out = append(out, f.RuleID)
		}
	}
	return out
}
