package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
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
	cfg           *config.Config
	limiter       *Limiter
	shellPatterns map[string]*regexp.Regexp
}

// NewEngine creates a policy engine backed by cfg and pre-compiles configured shell patterns (MG-032).
func NewEngine(cfg *config.Config) *Engine {
	compiled := make(map[string]*regexp.Regexp)
	compilePatterns := func(pats []string) {
		for _, pat := range pats {
			if _, seen := compiled[pat]; seen || strings.TrimSpace(pat) == "" {
				continue
			}
			if re, err := regexp.Compile(pat); err == nil {
				compiled[pat] = re
			}
		}
	}
	if cfg != nil {
		compilePatterns(cfg.Global.Shell.DeniedPatterns)
		for name := range cfg.Servers {
			eff := cfg.EffectiveRuleSet(name)
			compilePatterns(eff.Shell.DeniedPatterns)
		}
	}
	return &Engine{
		cfg:           cfg,
		limiter:       NewLimiter(),
		shellPatterns: compiled,
	}
}

// EvaluateToolCall checks a tools/call invocation against rate limits, tool allow/deny/ask rules,
// and argument security guards (Filesystem, Shell, SQL, Network/SSRF).
// Mandatory checks enforce strict precedence: deny > ask > allow (MG-034).
func (e *Engine) EvaluateToolCall(server, toolName string, rawArgs json.RawMessage) Decision {
	effective := e.effectiveRuleSet(server)

	// 1. Rate Limit & Loop Circuit-Breaker (always unconditional deny on violation).
	if v := e.limiter.Check(effective.RateLimit, server, toolName, rawArgs); v != nil {
		return violationToDecision(v)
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

	// 4. Content & Argument Security Guards (always evaluate all mandatory guards; deny > ask).
	var pendingAsk *Decision
	recordGuard := func(v *Violation) *Decision {
		if v == nil {
			return nil
		}
		d := violationToDecision(v)
		if d.Action == config.ActionDeny {
			return &d
		}
		if d.Action == config.ActionAsk && pendingAsk == nil {
			pendingAsk = &d
		}
		return nil
	}

	if d := recordGuard(CheckFilesystem(effective.Filesystem, argsMap, "")); d != nil {
		return *d
	}
	if d := recordGuard(CheckShellForTool(effective.Shell, toolName, argsMap, e.shellPatterns)); d != nil {
		return *d
	}
	if d := recordGuard(CheckSQLForTool(effective.SQL, toolName, argsMap)); d != nil {
		return *d
	}
	if d := recordGuard(CheckNetwork(effective.Network, argsMap, "")); d != nil {
		return *d
	}

	// 5. Evaluate tool-level policy verdict so an unconditional deny still overrides a guard ask.
	toolDecision := e.evaluateToolPolicy(server, toolName, effective, explicitRule)
	if toolDecision.Action == config.ActionDeny {
		return toolDecision
	}
	if pendingAsk != nil {
		return *pendingAsk
	}
	return toolDecision
}

func (e *Engine) evaluateToolPolicy(server, toolName string, effective config.RuleSet, explicitRule *config.ToolRule) Decision {
	// Explicit tool_rule (allow / ask).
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

	// Explicit ask_tools (HITL).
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

	// Explicit allow_tools allowlist (when non-empty, tools outside it are blocked/asked).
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

	// Default action.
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

// EvaluateResourceRead checks a resources/read URI against Filesystem and Network/SSRF guards
// with strict deny > ask > allow precedence (MG-034).
func (e *Engine) EvaluateResourceRead(server, uri string) Decision {
	effective := e.effectiveRuleSet(server)

	rawURI, _ := json.Marshal(map[string]string{"uri": uri})
	if v := e.limiter.Check(effective.RateLimit, server, "resources/read", rawURI); v != nil {
		return violationToDecision(v)
	}

	var pendingAsk *Decision
	if v := CheckFilesystem(effective.Filesystem, nil, uri); v != nil {
		d := violationToDecision(v)
		if d.Action == config.ActionDeny {
			return d
		}
		if d.Action == config.ActionAsk {
			pendingAsk = &d
		}
	}
	if v := CheckNetwork(effective.Network, nil, uri); v != nil {
		d := violationToDecision(v)
		if d.Action == config.ActionDeny {
			return d
		}
		if d.Action == config.ActionAsk && pendingAsk == nil {
			pendingAsk = &d
		}
	}

	defAction := e.effectiveDefaultAction(server)
	if defAction == config.ActionDeny {
		return Decision{
			Action:   config.ActionDeny,
			Category: "policy",
			Rule:     "RESOURCE_READ_POLICY",
			Severity: "high",
			Reason:   fmt.Sprintf("Resource read %q denied by default_action=deny", uri),
		}
	}
	if pendingAsk != nil {
		return *pendingAsk
	}

	sev := "info"
	if defAction == config.ActionAsk {
		sev = "medium"
	}
	return Decision{
		Action:   defAction,
		Category: "policy",
		Rule:     "RESOURCE_READ_POLICY",
		Severity: sev,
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
	return e.cfg.EffectiveRuleSet(server)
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
