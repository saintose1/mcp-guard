package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/saintose1/mcp-guard/internal/config"
)

// Decision is the result of evaluating a request against the policy engine.
type Decision struct {
	Action   config.Action `json:"action"`
	Category string        `json:"category"`
	Rule     string        `json:"rule"`
	Severity string        `json:"severity"`
	Reason   string        `json:"reason"`
}

// Engine evaluates MCP tools/call and resources/read requests against YAML policies.
type Engine struct {
	cfg     *config.Config
	limiter *Limiter
}

// NewEngine creates a policy engine backed by cfg.
func NewEngine(cfg *config.Config) *Engine {
	return &Engine{
		cfg:     cfg,
		limiter: NewLimiter(),
	}
}

// EvaluateToolCall checks a tools/call invocation against rate limits, tool allow/deny/ask rules,
// and argument security guards (Filesystem, Shell, SQL, Network/SSRF).
func (e *Engine) EvaluateToolCall(server, toolName string, rawArgs json.RawMessage) Decision {
	effective := e.effectiveRuleSet(server)

	// 1. Rate Limit & Loop Circuit-Breaker.
	if v := e.limiter.Check(effective.RateLimit, server, toolName, rawArgs); v != nil {
		return Decision{
			Action:   v.Action,
			Category: v.Category,
			Rule:     v.Rule,
			Severity: v.Severity,
			Reason:   v.Reason,
		}
	}

	// 2. Explicit tool denylist (glob).
	for _, pat := range effective.DenyTools {
		if MatchGlob(pat, toolName, true) {
			return Decision{
				Action:   config.ActionDeny,
				Category: "policy",
				Rule:     "TOOL_DENYLIST",
				Severity: "high",
				Reason:   fmt.Sprintf("Tool %q blocked by deny_tools pattern %q", toolName, pat),
			}
		}
	}

	// 3. Explicit per-tool rules (server rules precede global rules).
	var explicitRule *config.ToolRule
	for i := range effective.ToolRules {
		r := &effective.ToolRules[i]
		if MatchGlob(r.Tool, toolName, true) {
			explicitRule = r
			break
		}
	}
	if explicitRule != nil && explicitRule.Action == config.ActionDeny {
		reason := explicitRule.Reason
		if reason == "" {
			reason = fmt.Sprintf("Tool %q denied by tool_rules (%q)", toolName, explicitRule.Tool)
		}
		return Decision{
			Action:   config.ActionDeny,
			Category: "policy",
			Rule:     "TOOL_RULE_DENY",
			Severity: "high",
			Reason:   reason,
		}
	}

	// Parse arguments map for content guards.
	argsMap := decodeArgsMap(rawArgs)

	// 4. Content & Argument Security Guards (always run even if tool is allowlisted!).
	if v := CheckFilesystem(effective.Filesystem, argsMap, ""); v != nil {
		return violationToDecision(v)
	}
	if v := CheckShell(effective.Shell, argsMap); v != nil {
		return violationToDecision(v)
	}
	if v := CheckSQL(effective.SQL, argsMap); v != nil {
		return violationToDecision(v)
	}
	if v := CheckNetwork(effective.Network, argsMap, ""); v != nil {
		return violationToDecision(v)
	}

	// 5. Explicit tool_rule (allow / ask / redact).
	if explicitRule != nil {
		reason := explicitRule.Reason
		if reason == "" {
			reason = fmt.Sprintf("Matched tool_rules entry %q -> %s", explicitRule.Tool, explicitRule.Action)
		}
		sev := "info"
		if explicitRule.Action == config.ActionAsk {
			sev = "medium"
		}
		return Decision{
			Action:   explicitRule.Action,
			Category: "policy",
			Rule:     "TOOL_RULE_" + strings.ToUpper(string(explicitRule.Action)),
			Severity: sev,
			Reason:   reason,
		}
	}

	// 6. Explicit ask_tools (HITL).
	for _, pat := range effective.AskTools {
		if MatchGlob(pat, toolName, true) {
			return Decision{
				Action:   config.ActionAsk,
				Category: "policy",
				Rule:     "TOOL_ASK_LIST",
				Severity: "medium",
				Reason:   fmt.Sprintf("Tool %q requires Human-in-the-Loop approval (matched %q)", toolName, pat),
			}
		}
	}

	// 7. Explicit allow_tools allowlist (when non-empty, tools outside it are blocked/asked).
	if len(effective.AllowTools) > 0 {
		for _, pat := range effective.AllowTools {
			if MatchGlob(pat, toolName, true) {
				return Decision{
					Action:   config.ActionAllow,
					Category: "policy",
					Rule:     "TOOL_ALLOWLIST",
					Severity: "info",
					Reason:   fmt.Sprintf("Tool %q permitted by allow_tools (%q)", toolName, pat),
				}
			}
		}
		defAction := e.effectiveDefaultAction(server)
		if defAction == config.ActionAsk {
			return Decision{
				Action:   config.ActionAsk,
				Category: "policy",
				Rule:     "TOOL_NOT_IN_ALLOWLIST",
				Severity: "medium",
				Reason:   fmt.Sprintf("Tool %q is not in allow_tools; requires approval", toolName),
			}
		}
		return Decision{
			Action:   config.ActionDeny,
			Category: "policy",
			Rule:     "TOOL_NOT_IN_ALLOWLIST",
			Severity: "high",
			Reason:   fmt.Sprintf("Tool %q is not in allow_tools allowlist", toolName),
		}
	}

	// 8. Default action.
	defAction := e.effectiveDefaultAction(server)
	sev := "info"
	if defAction == config.ActionDeny {
		sev = "high"
	} else if defAction == config.ActionAsk {
		sev = "medium"
	}
	return Decision{
		Action:   defAction,
		Category: "policy",
		Rule:     "DEFAULT_ACTION",
		Severity: sev,
		Reason:   fmt.Sprintf("Applied default_action=%s for %s/%s", defAction, server, toolName),
	}
}

// EvaluateResourceRead checks a resources/read URI against Filesystem and Network/SSRF guards.
func (e *Engine) EvaluateResourceRead(server, uri string) Decision {
	effective := e.effectiveRuleSet(server)

	rawURI, _ := json.Marshal(map[string]string{"uri": uri})
	if v := e.limiter.Check(effective.RateLimit, server, "resources/read", rawURI); v != nil {
		return violationToDecision(v)
	}
	if v := CheckFilesystem(effective.Filesystem, nil, uri); v != nil {
		return violationToDecision(v)
	}
	if v := CheckNetwork(effective.Network, nil, uri); v != nil {
		return violationToDecision(v)
	}

	defAction := e.effectiveDefaultAction(server)
	return Decision{
		Action:   defAction,
		Category: "policy",
		Rule:     "RESOURCE_READ_POLICY",
		Severity: "info",
		Reason:   fmt.Sprintf("Resource read %q evaluated with default_action=%s", uri, defAction),
	}
}

func (e *Engine) effectiveDefaultAction(server string) config.Action {
	if sp, ok := e.cfg.Servers[server]; ok && sp.DefaultAction != "" {
		return sp.DefaultAction
	}
	return e.cfg.DefaultAction
}

func (e *Engine) effectiveRuleSet(server string) config.RuleSet {
	g := e.cfg.Global
	sp, exists := e.cfg.Servers[server]
	if !exists {
		return g
	}
	s := sp.RuleSet
	merged := config.RuleSet{
		AllowTools: append(append([]string{}, s.AllowTools...), g.AllowTools...),
		DenyTools:  append(append([]string{}, s.DenyTools...), g.DenyTools...),
		AskTools:   append(append([]string{}, s.AskTools...), g.AskTools...),
		ToolRules:  append(append([]config.ToolRule{}, s.ToolRules...), g.ToolRules...),
		Filesystem: mergeFilesystem(g.Filesystem, s.Filesystem),
		Shell:      mergeShell(g.Shell, s.Shell),
		SQL:        mergeSQL(g.SQL, s.SQL),
		Network:    mergeNetwork(g.Network, s.Network),
		RateLimit:  mergeRateLimit(g.RateLimit, s.RateLimit),
	}
	return merged
}

func mergeFilesystem(g, s config.FilesystemConfig) config.FilesystemConfig {
	out := g
	if s.Enabled {
		out.Enabled = true
	}
	if s.Action != "" {
		out.Action = s.Action
	}
	if len(s.AllowedPaths) > 0 {
		out.AllowedPaths = append([]string{}, s.AllowedPaths...)
	}
	if len(s.DeniedPaths) > 0 {
		out.DeniedPaths = append(append([]string{}, g.DeniedPaths...), s.DeniedPaths...)
	}
	if s.BlockTraversal {
		out.BlockTraversal = true
	}
	if s.ResolveSymlink {
		out.ResolveSymlink = true
	}
	return out
}

func mergeShell(g, s config.ShellConfig) config.ShellConfig {
	out := g
	if s.Enabled {
		out.Enabled = true
	}
	if s.Action != "" {
		out.Action = s.Action
	}
	if len(s.DeniedPatterns) > 0 {
		out.DeniedPatterns = append(append([]string{}, g.DeniedPatterns...), s.DeniedPatterns...)
	}
	return out
}

func mergeSQL(g, s config.SQLConfig) config.SQLConfig {
	out := g
	if s.Enabled {
		out.Enabled = true
	}
	if s.Action != "" {
		out.Action = s.Action
	}
	if s.AllowDestructive {
		out.AllowDestructive = true
	}
	if s.RequireWhereOnWrite {
		out.RequireWhereOnWrite = true
	}
	return out
}

func mergeNetwork(g, s config.NetworkConfig) config.NetworkConfig {
	out := g
	if s.Enabled {
		out.Enabled = true
	}
	if s.Action != "" {
		out.Action = s.Action
	}
	if s.BlockMetadata {
		out.BlockMetadata = true
	}
	if s.BlockPrivateIPs {
		out.BlockPrivateIPs = true
	}
	if len(s.AllowedDomains) > 0 {
		out.AllowedDomains = append([]string{}, s.AllowedDomains...)
	}
	if len(s.DeniedDomains) > 0 {
		out.DeniedDomains = append(append([]string{}, g.DeniedDomains...), s.DeniedDomains...)
	}
	return out
}

func mergeRateLimit(g, s config.RateLimitConfig) config.RateLimitConfig {
	out := g
	if s.Enabled {
		out.Enabled = true
	}
	if s.MaxCallsPerMinute > 0 {
		out.MaxCallsPerMinute = s.MaxCallsPerMinute
	}
	if s.LoopThreshold > 0 {
		out.LoopThreshold = s.LoopThreshold
	}
	if s.LoopWindowSeconds > 0 {
		out.LoopWindowSeconds = s.LoopWindowSeconds
	}
	if s.CooldownSeconds > 0 {
		out.CooldownSeconds = s.CooldownSeconds
	}
	return out
}

func decodeArgsMap(raw json.RawMessage) map[string]any {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return m
}

func violationToDecision(v *Violation) Decision {
	return Decision{
		Action:   v.Action,
		Category: v.Category,
		Rule:     v.Rule,
		Severity: v.Severity,
		Reason:   v.Reason,
	}
}
