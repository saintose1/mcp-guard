package pipeline

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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

type catalogEntry struct {
	hash         string
	revision     uint64
	poisoned     bool
	poisonReason string
	allowed      bool
	blockRule    string
	blockCat     string
	blockReason  string
}

type catalogSnapshot struct {
	generation uint64
	complete   bool
	stale      bool
	entries    map[string]catalogEntry
}

// Pipeline executes the full Zero-Trust MCP inspection pipeline for both
// stdio and Streamable HTTP transports.
type Pipeline struct {
	sessionID  string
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

	mu      sync.Mutex
	catalog catalogSnapshot
	staging map[string]catalogEntry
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

	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, fmt.Errorf("generate client session: %w", err)
	}
	return &Pipeline{sessionID: hex.EncodeToString(id[:]),
		serverName: opts.ServerName,
		cfg:        opts.Config,
		correlator: protocol.NewCorrelator(),
		pinStore:   pinStore,
		poisoner:   poisoning.NewDetector(opts.Config.Poisoning),
		policyEng:  policy.NewEngine(opts.Config),
		dlpScanner: dlpScanner,
		auditStore: opts.AuditStore,
		eventSink:  opts.EventSink,
		approver:   opts.Approver,
		catalog: catalogSnapshot{
			entries: make(map[string]catalogEntry),
		},
	}, nil
}

type exchangeKey struct{}

// WithHTTPExchange isolates POST responses, including SSE, from all other requests.
// The caller defers cleanup even when upstream fails or the client disconnects.
func WithHTTPExchange(ctx context.Context) (context.Context, func()) {
	c := protocol.NewCorrelator()
	return context.WithValue(ctx, exchangeKey{}, c), c.Clear
}
func (p *Pipeline) correlations(ctx context.Context) *protocol.Correlator {
	if c, ok := ctx.Value(exchangeKey{}).(*protocol.Correlator); ok {
		return c
	}
	return p.correlator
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
	if msg.IsResponse() {
		return p.inspectOutbound(msg)
	}
	rule := route(msg.Method)
	if msg.IsNotification() {
		switch rule.clientNotification {
		case reject:
			return nil, nil
		case inspect:
			return p.inspectOutbound(msg)
		}
		if msg.Method == protocol.MethodCancelled {
			id := msg.CancelledID()
			if id == nil {
				return nil, nil
			}
			p.correlations(ctx).Remove(id)
		}
		return msg, nil
	}
	if !msg.IsRequest() || rule.clientRequest == reject {
		return nil, protocol.NewErrorResponse(msg.ID, protocol.CodeInvalidRequest, "invalid message direction", nil)
	}

	c := p.correlations(ctx)
	if _, exists := c.Peek(msg.ID); exists {
		return nil, protocol.NewErrorResponse(msg.ID, protocol.CodeInvalidRequest, "duplicate active request ID", nil)
	}
	switch msg.Method {
	case protocol.MethodToolsCall:
		forward, immediateReply = p.handleToolsCallRequest(ctx, msg)
	case protocol.MethodResourcesRead:
		forward, immediateReply = p.handleResourceReadRequest(ctx, msg)
	default:
		if rule.clientRequest == inspect {
			forward, immediateReply = p.inspectOutbound(msg)
		} else {
			forward = msg
		}
	}
	if forward != nil && c.TrackContext(ctx, forward) == nil {
		return nil, protocol.NewErrorResponse(msg.ID, protocol.CodeInvalidRequest, "invalid, duplicate or excessive in-flight request", nil)
	}
	return forward, immediateReply
}

func (p *Pipeline) invalidateCatalog() {
	p.mu.Lock()
	if p.catalog.generation > 0 {
		p.catalog.stale = true
	}
	p.staging = nil
	p.mu.Unlock()
}

func (p *Pipeline) lookupCatalog(toolName string) (catalogSnapshot, catalogEntry, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	snap := p.catalog
	if p.staging != nil {
		if e, ok := p.staging[toolName]; ok && (!e.allowed || e.poisoned) {
			return snap, e, true
		}
	}
	e, ok := p.catalog.entries[toolName]
	return snap, e, ok
}

func (p *Pipeline) handleToolsCallRequest(ctx context.Context, msg *protocol.Message) (*protocol.Message, *protocol.Message) {
	params, err := protocol.ParseToolCallParams(msg.Params)
	if err != nil {
		return nil, protocol.NewErrorResponse(msg.ID, protocol.CodeInvalidParams, err.Error(), nil)
	}

	// Build structurally-redacted outbound preview ONCE before any audit or HITL emission (MG-025).
	var (
		redactedArgs json.RawMessage
		dlpFindings  []dlp.Finding
		dlpChanged   bool
	)
	if p.cfg.DLP.Enabled && len(bytes.TrimSpace(params.Arguments)) > 0 {
		var dlpErr error
		redactedArgs, dlpFindings, dlpChanged, dlpErr = p.dlpScanner.ScanAndRedactJSON(
			params.Arguments,
			"arguments",
			true,
		)
		if dlpErr != nil || (len(dlpFindings) > 0 && !dlpChanged) {
			return nil, inspectionError(msg)
		}
	}

	argPreview := ""
	hitlArgs := ""
	hitlTruncated := false
	argsDigest := ""
	effectiveArgs := params.Arguments
	if p.cfg.DLP.Enabled && len(redactedArgs) > 0 {
		effectiveArgs = redactedArgs
	}
	if len(bytes.TrimSpace(effectiveArgs)) > 0 {
		argsDigest = fmt.Sprintf("%x", sha256.Sum256(effectiveArgs))
	}
	if p.LogPayloads() && len(bytes.TrimSpace(effectiveArgs)) > 0 {
		effStr := string(effectiveArgs)
		argPreview = audit.TruncatePreview(effStr, 360)
		// Dedicated operator review card preview (up to 1024 bytes) with explicit truncation flag (MG-071).
		const hitlMaxPreview = 1024
		if len(effStr) > hitlMaxPreview {
			hitlTruncated = true
			hitlArgs = fmt.Sprintf("%s [truncated %d bytes]", audit.TruncatePreview(effStr, hitlMaxPreview), len(effStr)-hitlMaxPreview)
		} else {
			hitlArgs = effStr
		}
	}
	callID := newCallID()

	// 1. Consult atomically published catalog generation (poisoning, duplicates, verified hash).
	cat, catEntry, inCatalog := p.lookupCatalog(params.Name)
	if inCatalog && catEntry.poisoned {
		reason := fmt.Sprintf("Blocked invocation of poisoned tool %q: %s", params.Name, catEntry.poisonReason)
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
	if inCatalog && !catEntry.allowed && catEntry.blockRule != "" {
		p.emit(audit.Event{
			Server:         p.serverName,
			Direction:      "client->server",
			Method:         msg.Method,
			Tool:           params.Name,
			Action:         "BLOCKED",
			Category:       catEntry.blockCat,
			Severity:       "critical",
			Rule:           catEntry.blockRule,
			Reason:         catEntry.blockReason,
			RequestPreview: argPreview,
		})
		return nil, blockError(msg.ID, catEntry.blockRule, catEntry.blockCat, catEntry.blockReason)
	}

	// 2. Cryptographic Pinning check on tools/call (bound to verified catalog hash when present).
	if p.cfg.Pinning.Enabled && p.pinStore != nil {
		pinMode := p.cfg.EffectivePinMode(p.serverName)
		if cat.stale && (pinMode == "strict" || pinMode == "quarantine") {
			reason := fmt.Sprintf("Tool catalog for %q was invalidated by tools/list_changed; refresh tools/list before invoking %q", p.serverName, params.Name)
			p.emit(audit.Event{
				Server:         p.serverName,
				Direction:      "client->server",
				Method:         msg.Method,
				Tool:           params.Name,
				Action:         "BLOCKED",
				Category:       "pinning",
				Severity:       "high",
				Rule:           "PIN_CATALOG_STALE",
				Reason:         reason,
				RequestPreview: argPreview,
			})
			return nil, blockError(msg.ID, "PIN_CATALOG_STALE", "pinning", reason)
		}
		if cat.generation > 0 && cat.complete && !inCatalog && (pinMode == "strict" || pinMode == "quarantine") {
			reason := fmt.Sprintf("Tool %q is not present in the latest verified catalog (mode=%s)", params.Name, pinMode)
			p.emit(audit.Event{
				Server:         p.serverName,
				Direction:      "client->server",
				Method:         msg.Method,
				Tool:           params.Name,
				Action:         "BLOCKED",
				Category:       "pinning",
				Severity:       "critical",
				Rule:           "PIN_UNLISTED_TOOL",
				Reason:         reason,
				RequestPreview: argPreview,
			})
			return nil, blockError(msg.ID, "PIN_UNLISTED_TOOL", "pinning", reason)
		}
		expectedHash := ""
		if inCatalog {
			expectedHash = catEntry.hash
		}
		if allowed, reason := p.pinStore.IsCallAllowedForHash(p.serverName, params.Name, pinMode, expectedHash); !allowed {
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
	if decision.Action == config.ActionDeny {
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
	}

	// 4. Enforce unconditional outbound DLP block BEFORE HITL prompting (MG-025).
	outAction := strings.ToLower(p.cfg.DLP.OutboundAction)
	if p.cfg.DLP.Enabled && len(dlpFindings) > 0 && outAction == "block" {
		types := collectDLPTypes(dlpFindings)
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
			RequestPreview: argPreview,
			Details:        map[string]any{"secret_types": types, "count": len(dlpFindings)},
		})
		return nil, blockError(msg.ID, "DLP_OUTBOUND_BLOCK", "dlp", reason)
	}

	// 5. HITL approval gate (receives dedicated operator summary bound to post-DLP args, MG-071).
	if decision.Action == config.ActionAsk {
		if errResp := p.enforceHITL(ctx, msg.ID, callID, msg.Method, params.Name, "", argPreview, hitlArgs, argsDigest, hitlTruncated, decision); errResp != nil {
			return nil, errResp
		}
	}

	// 6. Apply outbound DLP redaction or warning.
	outMsg := msg.Clone()
	if p.cfg.DLP.Enabled && len(dlpFindings) > 0 {
		types := collectDLPTypes(dlpFindings)
		switch outAction {
		case "redact":
			if dlpChanged {
				updated, err := protocol.ReplaceArguments(msg.Params, redactedArgs)
				if err != nil {
					return nil, inspectionError(msg)
				}
				outMsg.Params = updated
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
				Reason:         fmt.Sprintf("Redacted %d outbound secret(s) (%s)", len(dlpFindings), strings.Join(types, ", ")),
				RequestPreview: argPreview,
				Details:        map[string]any{"secret_types": types, "count": len(dlpFindings)},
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
				Reason:         fmt.Sprintf("Detected %d outbound secret(s) (%s)", len(dlpFindings), strings.Join(types, ", ")),
				RequestPreview: argPreview,
				Details:        map[string]any{"secret_types": types, "count": len(dlpFindings)},
			})
		}
	}

	p.emit(audit.Event{
		CallID:         callID,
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

	callID := newCallID()
	uri := params.URI
	safeURI := p.safePreview(uri)

	// Apply outbound DLP to resource URIs as well (catches embedded DSN passwords / API keys, MG-076).
	var dlpFindings []dlp.Finding
	var redactedURI string
	var dlpChanged bool
	if p.cfg.DLP.Enabled && uri != "" {
		redactedURI, dlpFindings, dlpChanged = p.dlpScanner.ScanAndRedactString(uri, "uri", true)
		if dlpChanged {
			safeURI = p.safePreview(redactedURI)
		}
	}

	decision := p.policyEng.EvaluateResourceRead(p.serverName, uri)
	if decision.Action == config.ActionDeny {
		p.emit(audit.Event{
			CallID:         callID,
			Server:         p.serverName,
			Direction:      "client->server",
			Method:         msg.Method,
			ResourceURI:    safeURI,
			Action:         "BLOCKED",
			Category:       decision.Category,
			Severity:       decision.Severity,
			Rule:           decision.Rule,
			Reason:         decision.Reason,
			RequestPreview: safeURI,
		})
		return nil, blockError(msg.ID, decision.Rule, decision.Category, decision.Reason)
	}

	outAction := strings.ToLower(p.cfg.DLP.OutboundAction)
	if p.cfg.DLP.Enabled && len(dlpFindings) > 0 && outAction == "block" {
		types := collectDLPTypes(dlpFindings)
		reason := fmt.Sprintf("Outbound DLP blocked secrets (%s) in resource URI", strings.Join(types, ", "))
		p.emit(audit.Event{
			CallID:         callID,
			Server:         p.serverName,
			Direction:      "client->server",
			Method:         msg.Method,
			ResourceURI:    safeURI,
			Action:         "BLOCKED",
			Category:       "dlp",
			Severity:       "critical",
			Rule:           "DLP_OUTBOUND_BLOCK",
			Reason:         reason,
			RequestPreview: safeURI,
			Details:        map[string]any{"secret_types": types, "count": len(dlpFindings)},
		})
		return nil, blockError(msg.ID, "DLP_OUTBOUND_BLOCK", "dlp", reason)
	}

	if decision.Action == config.ActionAsk {
		uriForHITL := safeURI
		if uriForHITL == "" && p.LogPayloads() {
			uriForHITL = uri
		}
		if errResp := p.enforceHITL(ctx, msg.ID, callID, msg.Method, "", uriForHITL, safeURI, uriForHITL, "", false, decision); errResp != nil {
			return nil, errResp
		}
	}

	outMsg := msg
	if p.cfg.DLP.Enabled && len(dlpFindings) > 0 {
		types := collectDLPTypes(dlpFindings)
		switch outAction {
		case "redact":
			if dlpChanged {
				updatedParams, merr := json.Marshal(map[string]string{"uri": redactedURI})
				if merr != nil {
					return nil, inspectionError(msg)
				}
				cp := msg.Clone()
				cp.Params = updatedParams
				outMsg = cp
			}
			p.emit(audit.Event{
				CallID:         callID,
				Server:         p.serverName,
				Direction:      "client->server",
				Method:         msg.Method,
				ResourceURI:    safeURI,
				Action:         "REDACTED",
				Category:       "dlp",
				Severity:       "high",
				Rule:           "DLP_OUTBOUND_REDACT",
				Reason:         fmt.Sprintf("Redacted %d outbound secret(s) (%s) in resource URI", len(dlpFindings), strings.Join(types, ", ")),
				RequestPreview: safeURI,
				Details:        map[string]any{"secret_types": types, "count": len(dlpFindings)},
			})
		case "warn":
			p.emit(audit.Event{
				CallID:         callID,
				Server:         p.serverName,
				Direction:      "client->server",
				Method:         msg.Method,
				ResourceURI:    safeURI,
				Action:         "WARNED",
				Category:       "dlp",
				Severity:       "high",
				Rule:           "DLP_OUTBOUND_WARN",
				Reason:         fmt.Sprintf("Detected %d outbound secret(s) (%s) in resource URI", len(dlpFindings), strings.Join(types, ", ")),
				RequestPreview: safeURI,
				Details:        map[string]any{"secret_types": types, "count": len(dlpFindings)},
			})
		}
	}

	p.emit(audit.Event{
		CallID:         callID,
		Server:         p.serverName,
		Direction:      "client->server",
		Method:         msg.Method,
		ResourceURI:    safeURI,
		Action:         "ALLOWED",
		Category:       decision.Category,
		Severity:       "info",
		Rule:           decision.Rule,
		Reason:         decision.Reason,
		RequestPreview: safeURI,
	})
	return outMsg, nil
}

func newCallID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "call_" + hex.EncodeToString(b[:])
}

func (p *Pipeline) enforceHITL(
	ctx context.Context,
	id json.RawMessage,
	callID, method, toolName, resourceURI, logPreview, hitlArgs, argsDigest string,
	argsTruncated bool,
	decision policy.Decision,
) *protocol.Message {
	p.emit(audit.Event{
		CallID:         callID,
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
		RequestPreview: logPreview,
	})

	if p.approver == nil {
		reason := fmt.Sprintf("HITL approval required by %s, but no Hub/Dashboard approver is active (fail-closed deny)", decision.Rule)
		p.emit(audit.Event{
			CallID:         callID,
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
			RequestPreview: logPreview,
		})
		return blockError(id, "HITL_NO_APPROVER", "hitl", reason)
	}

	risk := decision.Severity
	if risk == "" || risk == "info" {
		risk = "medium"
	}

	req := hitl.ApprovalRequest{
		ClientSessionID:    p.sessionID,
		ArgumentsDigest:    argsDigest,
		ArgumentsTruncated: argsTruncated,
		Server:             p.serverName,
		Method:             method,
		Tool:               toolName,
		ResourceURI:        resourceURI,
		Arguments:          hitlArgs,
		RiskLevel:          risk,
		Rule:               decision.Rule,
		Reason:             decision.Reason,
		TimeoutSeconds:     p.cfg.HITL.TimeoutSeconds,
	}
	// HTTP requests share a proxy, not a verified client session.
	if ctx.Value(exchangeKey{}) != nil {
		req.ClientSessionID = ""
	}
	if !p.LogPayloads() {
		if resourceURI != "" {
			req.ResourceDigest = fmt.Sprintf("%x", sha256.Sum256([]byte(resourceURI)))
		}
		req.ResourceURI = ""
		req.Arguments = ""
		req.ArgumentsTruncated = false
		req.Reason = "Approval required by policy"
	}
	if wait, ok := ctx.Value(approvalWaitKey{}).(func(json.RawMessage) context.Context); ok {
		ctx = wait(id)
		if ctx == nil {
			return blockError(id, "HITL_BUSY", "hitl", "too many pending approvals")
		}
	}
	resp, err := p.approver.RequestApproval(ctx, req)
	// Always give context cancellation and Approver errors strict priority over any returned Decision (MG-112).
	if ctx.Err() != nil {
		return blockError(id, "HITL_CANCELLED", "hitl", "approval cancelled")
	}
	if err != nil {
		reason := fmt.Sprintf("HITL approval error (fail-closed deny): %v", err)
		p.emit(audit.Event{
			CallID:         callID,
			Server:         p.serverName,
			Direction:      "client->server",
			Method:         method,
			Tool:           toolName,
			ResourceURI:    resourceURI,
			Action:         "DENIED",
			Category:       "hitl",
			Severity:       "high",
			Rule:           "HITL_APPROVER_ERROR",
			Reason:         reason,
			RequestPreview: logPreview,
		})
		return blockError(id, "HITL_APPROVER_ERROR", "hitl", reason)
	}

	switch resp.Decision {
	case hitl.DecisionAllowOnce, hitl.DecisionAllowSession:
		p.emit(audit.Event{
			CallID:         callID,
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
			RequestPreview: logPreview,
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
			CallID:         callID,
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
			RequestPreview: logPreview,
		})
		return blockError(id, ruleID, "hitl", reason)
	}
}

// ProcessServerMessage inspects a single server->client message.
func (p *Pipeline) ProcessServerMessage(ctx context.Context, msg *protocol.Message) *protocol.Message {
	if msg == nil {
		return nil
	}
	if !msg.IsResponse() {
		if msg.IsRequest() || msg.IsNotification() {
			return p.serverCall(msg)
		}
		return inspectionError(msg)
	}
	pending, found := p.correlations(ctx).Resolve(msg.ID)
	if !found {
		return protocol.NewErrorResponse(msg.ID, protocol.CodeInvalidRequest, "unexpected upstream response ID", nil)
	}
	latencyMs := time.Since(pending.CreatedAt).Milliseconds()
	if msg.Error != nil {
		raw, err := json.Marshal(msg.Error)
		if err != nil {
			return inspectionError(msg)
		}
		// Apply the same poison and DLP actions to message and nested data together.
		checked := p.handleContentResponse(&protocol.Message{ID: msg.ID, Result: raw}, pending, latencyMs)
		if checked.Error != nil {
			return checked
		}
		cp := msg.Clone()
		if json.Unmarshal(checked.Result, cp.Error) != nil {
			return inspectionError(msg)
		}
		return cp
	}
	switch route(pending.Method).serverResult {
	case pass:
		return msg
	case inspect:
		if pending.Method == protocol.MethodToolsList {
			return p.handleToolsListResponse(msg, latencyMs)
		}
		return p.handleContentResponse(msg, pending, latencyMs)
	default:
		return inspectionError(msg)
	}
}

func (p *Pipeline) handleToolsListResponse(msg *protocol.Message, latencyMs int64) *protocol.Message {
	res, err := protocol.ParseToolsListResult(msg.Result)
	if err != nil || res.Tools == nil {
		return protocol.NewErrorResponse(msg.ID, protocol.CodeInternalError, "invalid upstream tools/list result", nil)
	}

	pinMode := p.cfg.EffectivePinMode(p.serverName)
	safeTools := make([]protocol.Tool, 0, len(res.Tools))
	pageEntries := make(map[string]catalogEntry, len(res.Tools))
	seenNames := make(map[string]int, len(res.Tools))
	duplicateNames := make(map[string]bool)
	for _, t := range res.Tools {
		seenNames[t.Name]++
		if seenNames[t.Name] > 1 {
			duplicateNames[t.Name] = true
		}
	}

	modified := false
	needPinSync := false
	pinCandidates := make([]protocol.Tool, 0, len(res.Tools))

	for _, tool := range res.Tools {
		if duplicateNames[tool.Name] {
			modified = true
			if _, alreadyLogged := pageEntries[tool.Name]; !alreadyLogged {
				reason := fmt.Sprintf("Duplicate tool name %q returned in tools/list response; quarantined fail-closed", tool.Name)
				pageEntries[tool.Name] = catalogEntry{
					allowed:     false,
					blockRule:   "PIN_DUPLICATE_TOOL_NAME",
					blockCat:    "pinning",
					blockReason: reason,
				}
				p.emit(audit.Event{
					Server:    p.serverName,
					Direction: "server->client",
					Method:    protocol.MethodToolsList,
					Tool:      tool.Name,
					Action:    "BLOCKED",
					Category:  "pinning",
					Severity:  "critical",
					Rule:      "PIN_DUPLICATE_TOOL_NAME",
					Reason:    reason,
					LatencyMs: latencyMs,
				})
			}
			continue
		}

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
					pageEntries[tool.Name] = catalogEntry{
						poisoned:     true,
						poisonReason: reason,
						allowed:      false,
						blockRule:    "POISONED_TOOL_CALL_BLOCKED",
						blockCat:     "poisoning",
						blockReason:  reason,
					}
					if p.cfg.Pinning.Enabled && p.pinStore != nil {
						if err := p.pinStore.MarkPoisoned(p.serverName, tool, pinMode, reason); err == nil {
							needPinSync = true
						}
					}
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

		pinCandidates = append(pinCandidates, tool)
	}

	// 2. Batched Cryptographic Tool Pinning: single lock/commit per tools/list page (MG-073).
	if p.cfg.Pinning.Enabled && p.pinStore != nil && len(pinCandidates) > 0 {
		vers, changedBatch, err := p.pinStore.VerifyBatch(p.serverName, pinCandidates, pinMode)
		if err != nil {
			modified = true
			for _, tool := range pinCandidates {
				reason := fmt.Sprintf("Pin verification error (fail-closed): %v", err)
				pageEntries[tool.Name] = catalogEntry{
					allowed:     false,
					blockRule:   "PIN_VERIFY_ERROR",
					blockCat:    "pinning",
					blockReason: reason,
				}
				p.emit(audit.Event{
					Server:    p.serverName,
					Direction: "server->client",
					Method:    protocol.MethodToolsList,
					Tool:      tool.Name,
					Action:    "BLOCKED",
					Category:  "pinning",
					Severity:  "high",
					Rule:      "PIN_VERIFY_ERROR",
					Reason:    reason,
					LatencyMs: latencyMs,
				})
			}
		} else {
			if changedBatch {
				needPinSync = true
			}
			for i, tool := range pinCandidates {
				ver := vers[i]
				entry := catalogEntry{
					hash:     ver.NewHash,
					revision: ver.Revision,
					allowed:  ver.Allowed,
				}
				if ver.IsRugPull {
					modified = true
					needPinSync = true
					entry.blockRule = "RUG_PULL_SHA256_MISMATCH"
					entry.blockCat = "pinning"
					entry.blockReason = ver.Reason
					pageEntries[tool.Name] = entry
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
					needPinSync = true
					rule := "PIN_" + strings.ToUpper(string(ver.Status))
					entry.blockRule = rule
					entry.blockCat = "pinning"
					entry.blockReason = ver.Reason
					pageEntries[tool.Name] = entry
					p.emit(audit.Event{
						Server:    p.serverName,
						Direction: "server->client",
						Method:    protocol.MethodToolsList,
						Tool:      tool.Name,
						Action:    "BLOCKED",
						Category:  "pinning",
						Severity:  "high",
						Rule:      rule,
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
					needPinSync = true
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
				pageEntries[tool.Name] = entry
				safeTools = append(safeTools, tool)
			}
		}
	} else {
		for _, tool := range pinCandidates {
			pageEntries[tool.Name] = catalogEntry{allowed: true}
			safeTools = append(safeTools, tool)
		}
	}

	if needPinSync {
		p.syncPins()
	}

	// Atomically stage paginated pages or publish the complete catalog generation (MG-028).
	crossPageDuplicate := false
	p.mu.Lock()
	if res.NextCursor != "" {
		if p.staging == nil {
			p.staging = make(map[string]catalogEntry, len(pageEntries))
		}
		for name, entry := range pageEntries {
			if prev, dup := p.staging[name]; dup {
				crossPageDuplicate = true
				modified = true
				_ = prev
				p.staging[name] = catalogEntry{
					allowed:     false,
					blockRule:   "PIN_DUPLICATE_TOOL_NAME",
					blockCat:    "pinning",
					blockReason: fmt.Sprintf("Duplicate tool name %q across paginated tools/list pages; quarantined fail-closed", name),
				}
				duplicateNames[name] = true
			} else {
				p.staging[name] = entry
			}
		}
	} else {
		merged := make(map[string]catalogEntry, len(p.staging)+len(pageEntries))
		for name, entry := range p.staging {
			merged[name] = entry
		}
		for name, entry := range pageEntries {
			if _, dup := merged[name]; dup {
				crossPageDuplicate = true
				modified = true
				merged[name] = catalogEntry{
					allowed:     false,
					blockRule:   "PIN_DUPLICATE_TOOL_NAME",
					blockCat:    "pinning",
					blockReason: fmt.Sprintf("Duplicate tool name %q across paginated tools/list pages; quarantined fail-closed", name),
				}
				duplicateNames[name] = true
			} else {
				merged[name] = entry
			}
		}
		p.staging = nil
		p.catalog = catalogSnapshot{
			generation: p.catalog.generation + 1,
			complete:   true,
			stale:      false,
			entries:    merged,
		}
	}
	p.mu.Unlock()

	if crossPageDuplicate {
		filtered := safeTools[:0]
		for _, t := range safeTools {
			if !duplicateNames[t.Name] {
				filtered = append(filtered, t)
			}
		}
		safeTools = filtered
	}

	if !modified {
		return msg
	}

	res.Tools = safeTools
	updatedResult, err := json.Marshal(res)
	if err != nil {
		return inspectionError(msg)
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
			if err != nil || len(findings) > 0 && !changed {
				return inspectionError(msg)
			}
			if len(findings) > 0 {
				ruleIDs := collectPoisonRuleIDs(findings)
				if changed {
					cp.Result = annotateSanitizedResult(sanitized, ruleIDs)
				}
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
					ResponsePreview: p.safeJSONPreview(cp.Result),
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
		if err != nil || inAction == "redact" && len(findings) > 0 && !changed {
			return inspectionError(msg)
		}
		if len(findings) > 0 {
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
					ResponsePreview: p.safeJSONPreview(cp.Result),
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
		if pins, err := p.pinStore.Snapshot(); err == nil {
			syncer.SyncPins(pins)
		}
	}
}

// LogPayloads governs optional data in audit, approval and diagnostic channels.
func (p *Pipeline) LogPayloads() bool { return p.cfg.Audit.Enabled && p.cfg.Audit.LogPayloads }

func (p *Pipeline) emit(ev audit.Event) {
	if !p.cfg.Audit.Enabled {
		return
	}
	if !p.LogPayloads() {
		ev.ResourceURI = ""
		ev.RequestPreview = ""
		ev.ResponsePreview = ""
		ev.Details = nil
		// Policy reasons and operator responses may interpolate the full input.
		ev.Reason = ""
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if p.eventSink != nil {
		p.eventSink.PublishEvent(ev)
		return
	}
	if p.auditStore != nil {
		_ = p.auditStore.Append(ev)
	}
}

func (p *Pipeline) safePreview(s string) string {
	if !p.LogPayloads() {
		return ""
	}
	if p.cfg.DLP.Enabled && s != "" {
		redacted, _, _ := p.dlpScanner.ScanAndRedactString(s, "preview", true)
		s = redacted
	}
	return audit.TruncatePreview(s, 360)
}

func (p *Pipeline) safeJSONPreview(raw json.RawMessage) string {
	if !p.LogPayloads() || len(bytes.TrimSpace(raw)) == 0 {
		return ""
	}
	if p.cfg.DLP.Enabled {
		if redacted, _, _, err := p.dlpScanner.ScanAndRedactJSON(raw, "preview", true); err == nil {
			return audit.TruncatePreview(string(redacted), 360)
		}
	}
	return p.safePreview(string(raw))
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

// annotateSanitizedResult adds a non-breaking _meta sanitization notice to JSON object
// results when content was modified, while leaving non-object results untouched (MG-031).
func annotateSanitizedResult(raw json.RawMessage, rules []string) json.RawMessage {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return raw
	}
	meta, _ := obj["_meta"].(map[string]any)
	if meta == nil {
		meta = make(map[string]any)
	}
	meta["mcp_guard_sanitized"] = true
	meta["mcp_guard_sanitized_rules"] = rules
	obj["_meta"] = meta
	out, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return out
}

// ForgetPacket rolls back requests that could not be sent upstream.
func (p *Pipeline) ForgetPacket(ctx context.Context, pkt *protocol.Packet) {
	for _, m := range pkt.Messages {
		if m.IsRequest() {
			p.correlations(ctx).Remove(m.ID)
		}
	}
}

type approvalWaitKey struct{}

// WithApprovalWait lets stdio release its reader only at a blocking approval.
// A nil context from wait means the bounded approval queue is full.
func WithApprovalWait(ctx context.Context, wait func(json.RawMessage) context.Context) context.Context {
	return context.WithValue(ctx, approvalWaitKey{}, wait)
}
