package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Action represents a policy enforcement verdict.
type Action string

const (
	ActionAllow  Action = "allow"
	ActionDeny   Action = "deny"
	ActionAsk    Action = "ask"
	ActionRedact Action = "redact"
)

// Optional tracks presence and explicit YAML null vs a concrete value so overrides
// distinguish omitted fields, null (inherit), and explicit zero/false values (MG-033).
type Optional[T any] struct {
	Set    bool
	IsNull bool
	Value  T
}

// UnmarshalYAML decodes an optional scalar value while recording omitted vs null vs explicit value.
func (o *Optional[T]) UnmarshalYAML(node *yaml.Node) error {
	o.Set = true
	if node.Kind == yaml.ScalarNode && node.Tag == "!!null" {
		o.IsNull = true
		var zero T
		o.Value = zero
		return nil
	}
	o.IsNull = false
	var v T
	if err := node.Decode(&v); err != nil {
		return err
	}
	o.Value = v
	return nil
}

// OptionalSlice tracks presence and explicit YAML null vs empty [] vs populated slice.
type OptionalSlice[T any] struct {
	Set    bool
	IsNull bool
	Value  []T
}

// UnmarshalYAML decodes an optional YAML sequence while distinguishing omitted, null, and [].
func (o *OptionalSlice[T]) UnmarshalYAML(node *yaml.Node) error {
	o.Set = true
	if node.Kind == yaml.ScalarNode && node.Tag == "!!null" {
		o.IsNull = true
		o.Value = nil
		return nil
	}
	o.IsNull = false
	var v []T
	if err := node.Decode(&v); err != nil {
		return err
	}
	if v == nil {
		v = []T{}
	}
	o.Value = v
	return nil
}

// Config is the root configuration for MCP-Guard.
type Config struct {
	Version       string                  `yaml:"version" json:"version"`
	Preset        string                  `yaml:"preset" json:"preset"`
	DefaultAction Action                  `yaml:"default_action" json:"default_action"`
	Pinning       PinningConfig           `yaml:"pinning" json:"pinning"`
	Poisoning     PoisoningConfig         `yaml:"poisoning" json:"poisoning"`
	DLP           DLPConfig               `yaml:"dlp" json:"dlp"`
	HITL          HITLConfig              `yaml:"hitl" json:"hitl"`
	Hub           HubConfig               `yaml:"hub" json:"hub"`
	Audit         AuditConfig             `yaml:"audit" json:"audit"`
	Global        RuleSet                 `yaml:"global" json:"global"`
	Servers       map[string]ServerPolicy `yaml:"servers,omitempty" json:"servers,omitempty"`
}

// PinningConfig controls cryptographic SHA-256 tool pinning (Rug Pull defense).
type PinningConfig struct {
	Enabled   bool   `yaml:"enabled" json:"enabled"`
	Mode      string `yaml:"mode" json:"mode"` // tofu | quarantine | strict
	StorePath string `yaml:"store_path" json:"store_path"`
}

// PoisoningConfig controls Tool Poisoning and Indirect Prompt Injection detection.
type PoisoningConfig struct {
	Enabled           bool   `yaml:"enabled" json:"enabled"`
	BlockOnToolList   bool   `yaml:"block_on_tool_list" json:"block_on_tool_list"`
	ResponseAction    string `yaml:"response_action" json:"response_action"` // warn | sanitize | block
	CheckUnicode      bool   `yaml:"check_unicode" json:"check_unicode"`
	CheckCrossTool    bool   `yaml:"check_cross_tool" json:"check_cross_tool"`
	CheckExfiltration bool   `yaml:"check_exfiltration" json:"check_exfiltration"`
}

// CustomDLPPattern defines an additional user-supplied regex secret detector.
type CustomDLPPattern struct {
	Name     string `yaml:"name" json:"name"`
	Pattern  string `yaml:"pattern" json:"pattern"`
	Severity string `yaml:"severity,omitempty" json:"severity,omitempty"`
}

// DLPConfig controls bidirectional secret detection and redaction.
type DLPConfig struct {
	Enabled          bool               `yaml:"enabled" json:"enabled"`
	OutboundAction   string             `yaml:"outbound_action" json:"outbound_action"` // redact | block | warn
	InboundAction    string             `yaml:"inbound_action" json:"inbound_action"`   // redact | block | warn
	EntropyThreshold float64            `yaml:"entropy_threshold" json:"entropy_threshold"`
	DisabledRules    []string           `yaml:"disabled_rules,omitempty" json:"disabled_rules,omitempty"`
	CustomPatterns   []CustomDLPPattern `yaml:"custom_patterns,omitempty" json:"custom_patterns,omitempty"`
}

// HITLConfig controls Human-in-the-Loop approval prompts.
type HITLConfig struct {
	TimeoutSeconds int  `yaml:"timeout_seconds" json:"timeout_seconds"`
	FailClosed     bool `yaml:"fail_closed" json:"fail_closed"`
}

// HubConfig controls the shared local multi-instance Hub and Dashboard server.
type HubConfig struct {
	ListenAddr string `yaml:"listen_addr" json:"listen_addr"`
	TokenPath  string `yaml:"token_path" json:"token_path"`
}

// AuditConfig controls local JSONL audit logging.
type AuditConfig struct {
	Enabled     bool   `yaml:"enabled" json:"enabled"`
	LogPath     string `yaml:"log_path" json:"log_path"`
	LogPayloads bool   `yaml:"log_payloads" json:"log_payloads"`
}

// ToolRule applies an explicit action to tools matching a glob pattern.
type ToolRule struct {
	Tool   string `yaml:"tool" json:"tool"`
	Action Action `yaml:"action" json:"action"`
	Reason string `yaml:"reason,omitempty" json:"reason,omitempty"`
}

// FilesystemConfig controls path traversal and file sandbox enforcement.
type FilesystemConfig struct {
	Enabled        bool     `yaml:"enabled" json:"enabled"`
	Action         Action   `yaml:"action" json:"action"` // deny | ask
	AllowedPaths   []string `yaml:"allowed_paths,omitempty" json:"allowed_paths,omitempty"`
	DeniedPaths    []string `yaml:"denied_paths,omitempty" json:"denied_paths,omitempty"`
	BlockTraversal bool     `yaml:"block_traversal" json:"block_traversal"`
	ResolveSymlink bool     `yaml:"resolve_symlinks" json:"resolve_symlinks"`
}

// ShellConfig controls command injection and destructive shell pattern guards.
type ShellConfig struct {
	Enabled        bool     `yaml:"enabled" json:"enabled"`
	Action         Action   `yaml:"action" json:"action"` // deny | ask
	DeniedPatterns []string `yaml:"denied_patterns,omitempty" json:"denied_patterns,omitempty"`
}

// SQLConfig controls destructive SQL statement guards.
type SQLConfig struct {
	Enabled             bool   `yaml:"enabled" json:"enabled"`
	Action              Action `yaml:"action" json:"action"` // deny | ask
	AllowDestructive    bool   `yaml:"allow_destructive" json:"allow_destructive"`
	RequireWhereOnWrite bool   `yaml:"require_where_on_write" json:"require_where_on_write"`
}

// NetworkConfig controls URL and SSRF protection.
type NetworkConfig struct {
	Enabled         bool     `yaml:"enabled" json:"enabled"`
	Action          Action   `yaml:"action" json:"action"` // deny | ask
	BlockMetadata   bool     `yaml:"block_metadata" json:"block_metadata"`
	BlockPrivateIPs bool     `yaml:"block_private_ips" json:"block_private_ips"`
	AllowedDomains  []string `yaml:"allowed_domains,omitempty" json:"allowed_domains,omitempty"`
	DeniedDomains   []string `yaml:"denied_domains,omitempty" json:"denied_domains,omitempty"`
}

// RateLimitConfig controls per-tool rate limits and identical-call loop circuit-breaking.
type RateLimitConfig struct {
	Enabled           bool `yaml:"enabled" json:"enabled"`
	MaxCallsPerMinute int  `yaml:"max_calls_per_minute" json:"max_calls_per_minute"`
	LoopThreshold     int  `yaml:"loop_threshold" json:"loop_threshold"`
	LoopWindowSeconds int  `yaml:"loop_window_seconds" json:"loop_window_seconds"`
	CooldownSeconds   int  `yaml:"cooldown_seconds" json:"cooldown_seconds"`
}

// RuleSet contains all declarative policy rules for global or per-server evaluation.
type RuleSet struct {
	AllowTools []string         `yaml:"allow_tools,omitempty" json:"allow_tools,omitempty"`
	DenyTools  []string         `yaml:"deny_tools,omitempty" json:"deny_tools,omitempty"`
	AskTools   []string         `yaml:"ask_tools,omitempty" json:"ask_tools,omitempty"`
	ToolRules  []ToolRule       `yaml:"tool_rules,omitempty" json:"tool_rules,omitempty"`
	Filesystem FilesystemConfig `yaml:"filesystem" json:"filesystem"`
	Shell      ShellConfig      `yaml:"shell" json:"shell"`
	SQL        SQLConfig        `yaml:"sql" json:"sql"`
	Network    NetworkConfig    `yaml:"network" json:"network"`
	RateLimit  RateLimitConfig  `yaml:"rate_limit" json:"rate_limit"`
}

// FilesystemOverride captures presence-aware YAML overrides for FilesystemConfig.
type FilesystemOverride struct {
	Enabled        Optional[bool]        `yaml:"enabled"`
	Action         Optional[Action]      `yaml:"action"`
	AllowedPaths   OptionalSlice[string] `yaml:"allowed_paths"`
	DeniedPaths    OptionalSlice[string] `yaml:"denied_paths"`
	BlockTraversal Optional[bool]        `yaml:"block_traversal"`
	ResolveSymlink Optional[bool]        `yaml:"resolve_symlinks"`
}

// ShellOverride captures presence-aware YAML overrides for ShellConfig.
type ShellOverride struct {
	Enabled        Optional[bool]        `yaml:"enabled"`
	Action         Optional[Action]      `yaml:"action"`
	DeniedPatterns OptionalSlice[string] `yaml:"denied_patterns"`
}

// SQLOverride captures presence-aware YAML overrides for SQLConfig.
type SQLOverride struct {
	Enabled             Optional[bool]   `yaml:"enabled"`
	Action              Optional[Action] `yaml:"action"`
	AllowDestructive    Optional[bool]   `yaml:"allow_destructive"`
	RequireWhereOnWrite Optional[bool]   `yaml:"require_where_on_write"`
}

// NetworkOverride captures presence-aware YAML overrides for NetworkConfig.
type NetworkOverride struct {
	Enabled         Optional[bool]        `yaml:"enabled"`
	Action          Optional[Action]      `yaml:"action"`
	BlockMetadata   Optional[bool]        `yaml:"block_metadata"`
	BlockPrivateIPs Optional[bool]        `yaml:"block_private_ips"`
	AllowedDomains  OptionalSlice[string] `yaml:"allowed_domains"`
	DeniedDomains   OptionalSlice[string] `yaml:"denied_domains"`
}

// RateLimitOverride captures presence-aware YAML overrides for RateLimitConfig.
type RateLimitOverride struct {
	Enabled           Optional[bool] `yaml:"enabled"`
	MaxCallsPerMinute Optional[int]  `yaml:"max_calls_per_minute"`
	LoopThreshold     Optional[int]  `yaml:"loop_threshold"`
	LoopWindowSeconds Optional[int]  `yaml:"loop_window_seconds"`
	CooldownSeconds   Optional[int]  `yaml:"cooldown_seconds"`
}

// RuleSetOverride captures presence-aware YAML overrides for RuleSet (MG-033).
type RuleSetOverride struct {
	AllowTools OptionalSlice[string]   `yaml:"allow_tools"`
	DenyTools  OptionalSlice[string]   `yaml:"deny_tools"`
	AskTools   OptionalSlice[string]   `yaml:"ask_tools"`
	ToolRules  OptionalSlice[ToolRule] `yaml:"tool_rules"`
	Filesystem *FilesystemOverride     `yaml:"filesystem"`
	Shell      *ShellOverride          `yaml:"shell"`
	SQL        *SQLOverride            `yaml:"sql"`
	Network    *NetworkOverride        `yaml:"network"`
	RateLimit  *RateLimitOverride      `yaml:"rate_limit"`
}

// ServerPolicy defines overrides and additional rules for a specific MCP server name.
type ServerPolicy struct {
	DefaultAction Action           `yaml:"default_action,omitempty" json:"default_action,omitempty"`
	PinMode       string           `yaml:"pin_mode,omitempty" json:"pin_mode,omitempty"`
	RuleSet       RuleSet          `yaml:",inline" json:",inline"`
	Override      *RuleSetOverride `yaml:"-" json:"-"`
}

type rawPinningConfig struct {
	Enabled   Optional[bool]   `yaml:"enabled"`
	Mode      Optional[string] `yaml:"mode"`
	StorePath Optional[string] `yaml:"store_path"`
}

type rawPoisoningConfig struct {
	Enabled           Optional[bool]   `yaml:"enabled"`
	BlockOnToolList   Optional[bool]   `yaml:"block_on_tool_list"`
	ResponseAction    Optional[string] `yaml:"response_action"`
	CheckUnicode      Optional[bool]   `yaml:"check_unicode"`
	CheckCrossTool    Optional[bool]   `yaml:"check_cross_tool"`
	CheckExfiltration Optional[bool]   `yaml:"check_exfiltration"`
}

type rawDLPConfig struct {
	Enabled          Optional[bool]                  `yaml:"enabled"`
	OutboundAction   Optional[string]                `yaml:"outbound_action"`
	InboundAction    Optional[string]                `yaml:"inbound_action"`
	EntropyThreshold Optional[float64]               `yaml:"entropy_threshold"`
	DisabledRules    OptionalSlice[string]           `yaml:"disabled_rules"`
	CustomPatterns   OptionalSlice[CustomDLPPattern] `yaml:"custom_patterns"`
}

type rawHITLConfig struct {
	TimeoutSeconds Optional[int]  `yaml:"timeout_seconds"`
	FailClosed     Optional[bool] `yaml:"fail_closed"`
}

type rawHubConfig struct {
	ListenAddr Optional[string] `yaml:"listen_addr"`
	TokenPath  Optional[string] `yaml:"token_path"`
}

type rawAuditConfig struct {
	Enabled     Optional[bool]   `yaml:"enabled"`
	LogPath     Optional[string] `yaml:"log_path"`
	LogPayloads Optional[bool]   `yaml:"log_payloads"`
}

type rawServerPolicy struct {
	DefaultAction Optional[Action] `yaml:"default_action"`
	PinMode       Optional[string] `yaml:"pin_mode"`
	RuleSet       RuleSetOverride  `yaml:",inline"`
}

type rawYAMLConfig struct {
	Version       Optional[string]            `yaml:"version"`
	Preset        Optional[string]            `yaml:"preset"`
	DefaultAction Optional[Action]            `yaml:"default_action"`
	Pinning       *rawPinningConfig           `yaml:"pinning"`
	Poisoning     *rawPoisoningConfig         `yaml:"poisoning"`
	DLP           *rawDLPConfig               `yaml:"dlp"`
	HITL          *rawHITLConfig              `yaml:"hitl"`
	Hub           *rawHubConfig               `yaml:"hub"`
	Audit         *rawAuditConfig             `yaml:"audit"`
	Global        *RuleSetOverride            `yaml:"global"`
	Servers       map[string]*rawServerPolicy `yaml:"servers"`
}

// DefaultStateDir returns the MCP-Guard state directory (~/.mcp-guard or $MCP_GUARD_HOME).
func DefaultStateDir() string {
	if custom := strings.TrimSpace(os.Getenv("MCP_GUARD_HOME")); custom != "" {
		return filepath.Clean(custom)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Clean(".mcp-guard")
	}
	return filepath.Join(home, ".mcp-guard")
}

// ExpandPath resolves leading "~/" or "~\" to the user home directory.
func ExpandPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// Load reads a YAML configuration file strictly (KnownFields, single document EOF,
// presence-aware preset -> global -> server merging, and full validation).
// If path is empty, it returns the requested preset (defaulting to "developer").
func Load(path string, presetOverride string) (*Config, error) {
	if path == "" {
		preset := presetOverride
		if preset == "" {
			preset = "developer"
		}
		cfg, err := FromPreset(preset)
		if err != nil {
			return nil, err
		}
		cfg.Normalize()
		return cfg, cfg.Validate()
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	var parsed rawYAMLConfig
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&parsed); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		var trailing any
		if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
			if err == nil {
				return nil, fmt.Errorf("parse config %q: multiple YAML documents are not supported", path)
			}
			return nil, fmt.Errorf("parse config %q: trailing document error: %w", path, err)
		}
	}

	// Reject explicit negative/out-of-range numeric overrides before Normalize fills defaults.
	if err := validateRawOverrides(&parsed); err != nil {
		return nil, fmt.Errorf("validate config %q: %w", path, err)
	}

	basePreset := ""
	if parsed.Preset.Set && !parsed.Preset.IsNull {
		basePreset = parsed.Preset.Value
	}
	if presetOverride != "" {
		basePreset = presetOverride
	}
	if basePreset == "" {
		basePreset = "developer"
	}

	cfg, err := FromPreset(basePreset)
	if err != nil {
		return nil, err
	}

	applyRawConfig(cfg, &parsed)
	if presetOverride != "" {
		cfg.Preset = presetOverride
	}

	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func validateRawOverrides(raw *rawYAMLConfig) error {
	if raw.DLP != nil && raw.DLP.EntropyThreshold.Set && !raw.DLP.EntropyThreshold.IsNull {
		v := raw.DLP.EntropyThreshold.Value
		if v <= 0 || v > 8.0 {
			return fmt.Errorf("invalid dlp.entropy_threshold %v (expected > 0 and <= 8.0)", v)
		}
	}
	if raw.HITL != nil && raw.HITL.TimeoutSeconds.Set && !raw.HITL.TimeoutSeconds.IsNull {
		if raw.HITL.TimeoutSeconds.Value <= 0 {
			return fmt.Errorf("invalid hitl.timeout_seconds %d (expected > 0)", raw.HITL.TimeoutSeconds.Value)
		}
	}
	if raw.Global != nil {
		if err := validateRuleSetOverride("global", raw.Global); err != nil {
			return err
		}
	}
	for name, sp := range raw.Servers {
		if sp == nil {
			continue
		}
		if err := validateRuleSetOverride(fmt.Sprintf("servers.%s", name), &sp.RuleSet); err != nil {
			return err
		}
	}
	return nil
}

func validateRuleSetOverride(scope string, ov *RuleSetOverride) error {
	if ov == nil {
		return nil
	}
	if ov.ToolRules.Set && !ov.ToolRules.IsNull {
		for i, r := range ov.ToolRules.Value {
			if strings.TrimSpace(r.Tool) == "" {
				return fmt.Errorf("%s.tool_rules[%d]: tool pattern is required", scope, i)
			}
			if !isValidPolicyAction(r.Action) {
				return fmt.Errorf("%s.tool_rules[%d]: invalid action %q (expected allow, deny, or ask)", scope, i, r.Action)
			}
		}
	}
	if ov.Filesystem != nil && ov.Filesystem.Action.Set && !ov.Filesystem.Action.IsNull {
		if !isValidGuardAction(ov.Filesystem.Action.Value) {
			return fmt.Errorf("%s.filesystem.action: invalid action %q (expected deny or ask)", scope, ov.Filesystem.Action.Value)
		}
	}
	if ov.Shell != nil {
		if ov.Shell.Action.Set && !ov.Shell.Action.IsNull && !isValidGuardAction(ov.Shell.Action.Value) {
			return fmt.Errorf("%s.shell.action: invalid action %q (expected deny or ask)", scope, ov.Shell.Action.Value)
		}
		if ov.Shell.DeniedPatterns.Set && !ov.Shell.DeniedPatterns.IsNull {
			for i, pat := range ov.Shell.DeniedPatterns.Value {
				if strings.TrimSpace(pat) == "" {
					return fmt.Errorf("%s.shell.denied_patterns[%d]: pattern must not be empty", scope, i)
				}
				if _, err := regexp.Compile(pat); err != nil {
					return fmt.Errorf("%s.shell.denied_patterns[%d]: invalid regex %q: %w", scope, i, pat, err)
				}
			}
		}
	}
	if ov.SQL != nil && ov.SQL.Action.Set && !ov.SQL.Action.IsNull {
		if !isValidGuardAction(ov.SQL.Action.Value) {
			return fmt.Errorf("%s.sql.action: invalid action %q (expected deny or ask)", scope, ov.SQL.Action.Value)
		}
	}
	if ov.Network != nil && ov.Network.Action.Set && !ov.Network.Action.IsNull {
		if !isValidGuardAction(ov.Network.Action.Value) {
			return fmt.Errorf("%s.network.action: invalid action %q (expected deny or ask)", scope, ov.Network.Action.Value)
		}
	}
	if ov.RateLimit != nil {
		rl := ov.RateLimit
		if rl.MaxCallsPerMinute.Set && !rl.MaxCallsPerMinute.IsNull && rl.MaxCallsPerMinute.Value < 0 {
			return fmt.Errorf("%s.rate_limit.max_calls_per_minute: must be >= 0", scope)
		}
		if rl.LoopThreshold.Set && !rl.LoopThreshold.IsNull && rl.LoopThreshold.Value < 0 {
			return fmt.Errorf("%s.rate_limit.loop_threshold: must be >= 0", scope)
		}
		if rl.LoopWindowSeconds.Set && !rl.LoopWindowSeconds.IsNull && rl.LoopWindowSeconds.Value < 0 {
			return fmt.Errorf("%s.rate_limit.loop_window_seconds: must be >= 0", scope)
		}
		if rl.CooldownSeconds.Set && !rl.CooldownSeconds.IsNull && rl.CooldownSeconds.Value < 0 {
			return fmt.Errorf("%s.rate_limit.cooldown_seconds: must be >= 0", scope)
		}
	}
	return nil
}

func applyRawConfig(cfg *Config, raw *rawYAMLConfig) {
	if raw.Version.Set && !raw.Version.IsNull {
		cfg.Version = raw.Version.Value
	}
	if raw.Preset.Set && !raw.Preset.IsNull {
		cfg.Preset = raw.Preset.Value
	}
	if raw.DefaultAction.Set && !raw.DefaultAction.IsNull {
		cfg.DefaultAction = raw.DefaultAction.Value
	}
	if raw.Pinning != nil {
		if raw.Pinning.Enabled.Set && !raw.Pinning.Enabled.IsNull {
			cfg.Pinning.Enabled = raw.Pinning.Enabled.Value
		}
		if raw.Pinning.Mode.Set && !raw.Pinning.Mode.IsNull {
			cfg.Pinning.Mode = raw.Pinning.Mode.Value
		}
		if raw.Pinning.StorePath.Set && !raw.Pinning.StorePath.IsNull {
			cfg.Pinning.StorePath = raw.Pinning.StorePath.Value
		}
	}
	if raw.Poisoning != nil {
		if raw.Poisoning.Enabled.Set && !raw.Poisoning.Enabled.IsNull {
			cfg.Poisoning.Enabled = raw.Poisoning.Enabled.Value
		}
		if raw.Poisoning.BlockOnToolList.Set && !raw.Poisoning.BlockOnToolList.IsNull {
			cfg.Poisoning.BlockOnToolList = raw.Poisoning.BlockOnToolList.Value
		}
		if raw.Poisoning.ResponseAction.Set && !raw.Poisoning.ResponseAction.IsNull {
			cfg.Poisoning.ResponseAction = raw.Poisoning.ResponseAction.Value
		}
		if raw.Poisoning.CheckUnicode.Set && !raw.Poisoning.CheckUnicode.IsNull {
			cfg.Poisoning.CheckUnicode = raw.Poisoning.CheckUnicode.Value
		}
		if raw.Poisoning.CheckCrossTool.Set && !raw.Poisoning.CheckCrossTool.IsNull {
			cfg.Poisoning.CheckCrossTool = raw.Poisoning.CheckCrossTool.Value
		}
		if raw.Poisoning.CheckExfiltration.Set && !raw.Poisoning.CheckExfiltration.IsNull {
			cfg.Poisoning.CheckExfiltration = raw.Poisoning.CheckExfiltration.Value
		}
	}
	if raw.DLP != nil {
		if raw.DLP.Enabled.Set && !raw.DLP.Enabled.IsNull {
			cfg.DLP.Enabled = raw.DLP.Enabled.Value
		}
		if raw.DLP.OutboundAction.Set && !raw.DLP.OutboundAction.IsNull {
			cfg.DLP.OutboundAction = raw.DLP.OutboundAction.Value
		}
		if raw.DLP.InboundAction.Set && !raw.DLP.InboundAction.IsNull {
			cfg.DLP.InboundAction = raw.DLP.InboundAction.Value
		}
		if raw.DLP.EntropyThreshold.Set && !raw.DLP.EntropyThreshold.IsNull {
			cfg.DLP.EntropyThreshold = raw.DLP.EntropyThreshold.Value
		}
		if raw.DLP.DisabledRules.Set && !raw.DLP.DisabledRules.IsNull {
			cfg.DLP.DisabledRules = append([]string{}, raw.DLP.DisabledRules.Value...)
		}
		if raw.DLP.CustomPatterns.Set && !raw.DLP.CustomPatterns.IsNull {
			cfg.DLP.CustomPatterns = append([]CustomDLPPattern{}, raw.DLP.CustomPatterns.Value...)
		}
	}
	if raw.HITL != nil {
		if raw.HITL.TimeoutSeconds.Set && !raw.HITL.TimeoutSeconds.IsNull {
			cfg.HITL.TimeoutSeconds = raw.HITL.TimeoutSeconds.Value
		}
		if raw.HITL.FailClosed.Set && !raw.HITL.FailClosed.IsNull {
			cfg.HITL.FailClosed = raw.HITL.FailClosed.Value
		}
	}
	if raw.Hub != nil {
		if raw.Hub.ListenAddr.Set && !raw.Hub.ListenAddr.IsNull {
			cfg.Hub.ListenAddr = raw.Hub.ListenAddr.Value
		}
		if raw.Hub.TokenPath.Set && !raw.Hub.TokenPath.IsNull {
			cfg.Hub.TokenPath = raw.Hub.TokenPath.Value
		}
	}
	if raw.Audit != nil {
		if raw.Audit.Enabled.Set && !raw.Audit.Enabled.IsNull {
			cfg.Audit.Enabled = raw.Audit.Enabled.Value
		}
		if raw.Audit.LogPath.Set && !raw.Audit.LogPath.IsNull {
			cfg.Audit.LogPath = raw.Audit.LogPath.Value
		}
		if raw.Audit.LogPayloads.Set && !raw.Audit.LogPayloads.IsNull {
			cfg.Audit.LogPayloads = raw.Audit.LogPayloads.Value
		}
	}
	if raw.Global != nil {
		cfg.Global = ApplyRuleSetOverride(cfg.Global, raw.Global, false)
	}
	if cfg.Servers == nil {
		cfg.Servers = map[string]ServerPolicy{}
	}
	for name, rsp := range raw.Servers {
		if rsp == nil {
			cfg.Servers[name] = ServerPolicy{Override: &RuleSetOverride{}}
			continue
		}
		ov := rsp.RuleSet
		sp := ServerPolicy{
			Override: &ov,
		}
		if rsp.DefaultAction.Set && !rsp.DefaultAction.IsNull {
			sp.DefaultAction = rsp.DefaultAction.Value
		}
		if rsp.PinMode.Set && !rsp.PinMode.IsNull {
			sp.PinMode = rsp.PinMode.Value
		}
		// Populate concrete RuleSet fields for introspection without injecting defaults.
		sp.RuleSet = materializeOverride(ov)
		cfg.Servers[name] = sp
	}
}

func materializeOverride(ov RuleSetOverride) RuleSet {
	var rs RuleSet
	if ov.AllowTools.Set && !ov.AllowTools.IsNull {
		rs.AllowTools = append([]string{}, ov.AllowTools.Value...)
	}
	if ov.DenyTools.Set && !ov.DenyTools.IsNull {
		rs.DenyTools = append([]string{}, ov.DenyTools.Value...)
	}
	if ov.AskTools.Set && !ov.AskTools.IsNull {
		rs.AskTools = append([]string{}, ov.AskTools.Value...)
	}
	if ov.ToolRules.Set && !ov.ToolRules.IsNull {
		rs.ToolRules = append([]ToolRule{}, ov.ToolRules.Value...)
	}
	if ov.Filesystem != nil {
		if ov.Filesystem.Enabled.Set && !ov.Filesystem.Enabled.IsNull {
			rs.Filesystem.Enabled = ov.Filesystem.Enabled.Value
		}
		if ov.Filesystem.Action.Set && !ov.Filesystem.Action.IsNull {
			rs.Filesystem.Action = ov.Filesystem.Action.Value
		}
		if ov.Filesystem.AllowedPaths.Set && !ov.Filesystem.AllowedPaths.IsNull {
			rs.Filesystem.AllowedPaths = append([]string{}, ov.Filesystem.AllowedPaths.Value...)
		}
		if ov.Filesystem.DeniedPaths.Set && !ov.Filesystem.DeniedPaths.IsNull {
			rs.Filesystem.DeniedPaths = append([]string{}, ov.Filesystem.DeniedPaths.Value...)
		}
		if ov.Filesystem.BlockTraversal.Set && !ov.Filesystem.BlockTraversal.IsNull {
			rs.Filesystem.BlockTraversal = ov.Filesystem.BlockTraversal.Value
		}
		if ov.Filesystem.ResolveSymlink.Set && !ov.Filesystem.ResolveSymlink.IsNull {
			rs.Filesystem.ResolveSymlink = ov.Filesystem.ResolveSymlink.Value
		}
	}
	if ov.Shell != nil {
		if ov.Shell.Enabled.Set && !ov.Shell.Enabled.IsNull {
			rs.Shell.Enabled = ov.Shell.Enabled.Value
		}
		if ov.Shell.Action.Set && !ov.Shell.Action.IsNull {
			rs.Shell.Action = ov.Shell.Action.Value
		}
		if ov.Shell.DeniedPatterns.Set && !ov.Shell.DeniedPatterns.IsNull {
			rs.Shell.DeniedPatterns = append([]string{}, ov.Shell.DeniedPatterns.Value...)
		}
	}
	if ov.SQL != nil {
		if ov.SQL.Enabled.Set && !ov.SQL.Enabled.IsNull {
			rs.SQL.Enabled = ov.SQL.Enabled.Value
		}
		if ov.SQL.Action.Set && !ov.SQL.Action.IsNull {
			rs.SQL.Action = ov.SQL.Action.Value
		}
		if ov.SQL.AllowDestructive.Set && !ov.SQL.AllowDestructive.IsNull {
			rs.SQL.AllowDestructive = ov.SQL.AllowDestructive.Value
		}
		if ov.SQL.RequireWhereOnWrite.Set && !ov.SQL.RequireWhereOnWrite.IsNull {
			rs.SQL.RequireWhereOnWrite = ov.SQL.RequireWhereOnWrite.Value
		}
	}
	if ov.Network != nil {
		if ov.Network.Enabled.Set && !ov.Network.Enabled.IsNull {
			rs.Network.Enabled = ov.Network.Enabled.Value
		}
		if ov.Network.Action.Set && !ov.Network.Action.IsNull {
			rs.Network.Action = ov.Network.Action.Value
		}
		if ov.Network.BlockMetadata.Set && !ov.Network.BlockMetadata.IsNull {
			rs.Network.BlockMetadata = ov.Network.BlockMetadata.Value
		}
		if ov.Network.BlockPrivateIPs.Set && !ov.Network.BlockPrivateIPs.IsNull {
			rs.Network.BlockPrivateIPs = ov.Network.BlockPrivateIPs.Value
		}
		if ov.Network.AllowedDomains.Set && !ov.Network.AllowedDomains.IsNull {
			rs.Network.AllowedDomains = append([]string{}, ov.Network.AllowedDomains.Value...)
		}
		if ov.Network.DeniedDomains.Set && !ov.Network.DeniedDomains.IsNull {
			rs.Network.DeniedDomains = append([]string{}, ov.Network.DeniedDomains.Value...)
		}
	}
	if ov.RateLimit != nil {
		if ov.RateLimit.Enabled.Set && !ov.RateLimit.Enabled.IsNull {
			rs.RateLimit.Enabled = ov.RateLimit.Enabled.Value
		}
		if ov.RateLimit.MaxCallsPerMinute.Set && !ov.RateLimit.MaxCallsPerMinute.IsNull {
			rs.RateLimit.MaxCallsPerMinute = ov.RateLimit.MaxCallsPerMinute.Value
		}
		if ov.RateLimit.LoopThreshold.Set && !ov.RateLimit.LoopThreshold.IsNull {
			rs.RateLimit.LoopThreshold = ov.RateLimit.LoopThreshold.Value
		}
		if ov.RateLimit.LoopWindowSeconds.Set && !ov.RateLimit.LoopWindowSeconds.IsNull {
			rs.RateLimit.LoopWindowSeconds = ov.RateLimit.LoopWindowSeconds.Value
		}
		if ov.RateLimit.CooldownSeconds.Set && !ov.RateLimit.CooldownSeconds.IsNull {
			rs.RateLimit.CooldownSeconds = ov.RateLimit.CooldownSeconds.Value
		}
	}
	return rs
}

// ApplyRuleSetOverride merges presence-aware overrides onto base.
// When additiveDeny is true (server over global), non-empty deny/ask/tool_rules lists
// extend the base list while an explicit empty list [] clears it. When additiveDeny is
// false (global over preset), explicit lists replace the preset list cleanly.
func ApplyRuleSetOverride(base RuleSet, ov *RuleSetOverride, additiveDeny bool) RuleSet {
	out := cloneRuleSet(base)
	if ov == nil {
		return out
	}
	if ov.AllowTools.Set && !ov.AllowTools.IsNull {
		out.AllowTools = append([]string{}, ov.AllowTools.Value...)
	}
	if ov.DenyTools.Set && !ov.DenyTools.IsNull {
		if len(ov.DenyTools.Value) == 0 || !additiveDeny {
			out.DenyTools = append([]string{}, ov.DenyTools.Value...)
		} else {
			out.DenyTools = append(append([]string{}, ov.DenyTools.Value...), base.DenyTools...)
		}
	}
	if ov.AskTools.Set && !ov.AskTools.IsNull {
		if len(ov.AskTools.Value) == 0 || !additiveDeny {
			out.AskTools = append([]string{}, ov.AskTools.Value...)
		} else {
			out.AskTools = append(append([]string{}, ov.AskTools.Value...), base.AskTools...)
		}
	}
	if ov.ToolRules.Set && !ov.ToolRules.IsNull {
		if len(ov.ToolRules.Value) == 0 || !additiveDeny {
			out.ToolRules = append([]ToolRule{}, ov.ToolRules.Value...)
		} else {
			out.ToolRules = append(append([]ToolRule{}, ov.ToolRules.Value...), base.ToolRules...)
		}
	}

	if ov.Filesystem != nil {
		f := ov.Filesystem
		if f.Enabled.Set && !f.Enabled.IsNull {
			out.Filesystem.Enabled = f.Enabled.Value
		}
		if f.Action.Set && !f.Action.IsNull {
			out.Filesystem.Action = f.Action.Value
		}
		if f.AllowedPaths.Set && !f.AllowedPaths.IsNull {
			out.Filesystem.AllowedPaths = append([]string{}, f.AllowedPaths.Value...)
		}
		if f.DeniedPaths.Set && !f.DeniedPaths.IsNull {
			if len(f.DeniedPaths.Value) == 0 || !additiveDeny {
				out.Filesystem.DeniedPaths = append([]string{}, f.DeniedPaths.Value...)
			} else {
				out.Filesystem.DeniedPaths = append(append([]string{}, base.Filesystem.DeniedPaths...), f.DeniedPaths.Value...)
			}
		}
		if f.BlockTraversal.Set && !f.BlockTraversal.IsNull {
			out.Filesystem.BlockTraversal = f.BlockTraversal.Value
		}
		if f.ResolveSymlink.Set && !f.ResolveSymlink.IsNull {
			out.Filesystem.ResolveSymlink = f.ResolveSymlink.Value
		}
	}

	if ov.Shell != nil {
		s := ov.Shell
		if s.Enabled.Set && !s.Enabled.IsNull {
			out.Shell.Enabled = s.Enabled.Value
		}
		if s.Action.Set && !s.Action.IsNull {
			out.Shell.Action = s.Action.Value
		}
		if s.DeniedPatterns.Set && !s.DeniedPatterns.IsNull {
			if len(s.DeniedPatterns.Value) == 0 || !additiveDeny {
				out.Shell.DeniedPatterns = append([]string{}, s.DeniedPatterns.Value...)
			} else {
				out.Shell.DeniedPatterns = append(append([]string{}, base.Shell.DeniedPatterns...), s.DeniedPatterns.Value...)
			}
		}
	}

	if ov.SQL != nil {
		q := ov.SQL
		if q.Enabled.Set && !q.Enabled.IsNull {
			out.SQL.Enabled = q.Enabled.Value
		}
		if q.Action.Set && !q.Action.IsNull {
			out.SQL.Action = q.Action.Value
		}
		if q.AllowDestructive.Set && !q.AllowDestructive.IsNull {
			out.SQL.AllowDestructive = q.AllowDestructive.Value
		}
		if q.RequireWhereOnWrite.Set && !q.RequireWhereOnWrite.IsNull {
			out.SQL.RequireWhereOnWrite = q.RequireWhereOnWrite.Value
		}
	}

	if ov.Network != nil {
		n := ov.Network
		if n.Enabled.Set && !n.Enabled.IsNull {
			out.Network.Enabled = n.Enabled.Value
		}
		if n.Action.Set && !n.Action.IsNull {
			out.Network.Action = n.Action.Value
		}
		if n.BlockMetadata.Set && !n.BlockMetadata.IsNull {
			out.Network.BlockMetadata = n.BlockMetadata.Value
		}
		if n.BlockPrivateIPs.Set && !n.BlockPrivateIPs.IsNull {
			out.Network.BlockPrivateIPs = n.BlockPrivateIPs.Value
		}
		if n.AllowedDomains.Set && !n.AllowedDomains.IsNull {
			out.Network.AllowedDomains = append([]string{}, n.AllowedDomains.Value...)
		}
		if n.DeniedDomains.Set && !n.DeniedDomains.IsNull {
			if len(n.DeniedDomains.Value) == 0 || !additiveDeny {
				out.Network.DeniedDomains = append([]string{}, n.DeniedDomains.Value...)
			} else {
				out.Network.DeniedDomains = append(append([]string{}, base.Network.DeniedDomains...), n.DeniedDomains.Value...)
			}
		}
	}

	if ov.RateLimit != nil {
		r := ov.RateLimit
		if r.Enabled.Set && !r.Enabled.IsNull {
			out.RateLimit.Enabled = r.Enabled.Value
		}
		if r.MaxCallsPerMinute.Set && !r.MaxCallsPerMinute.IsNull {
			out.RateLimit.MaxCallsPerMinute = r.MaxCallsPerMinute.Value
		}
		if r.LoopThreshold.Set && !r.LoopThreshold.IsNull {
			out.RateLimit.LoopThreshold = r.LoopThreshold.Value
		}
		if r.LoopWindowSeconds.Set && !r.LoopWindowSeconds.IsNull {
			out.RateLimit.LoopWindowSeconds = r.LoopWindowSeconds.Value
		}
		if r.CooldownSeconds.Set && !r.CooldownSeconds.IsNull {
			out.RateLimit.CooldownSeconds = r.CooldownSeconds.Value
		}
	}

	return out
}

func cloneRuleSet(rs RuleSet) RuleSet {
	out := rs
	if rs.AllowTools != nil {
		out.AllowTools = append([]string{}, rs.AllowTools...)
	}
	if rs.DenyTools != nil {
		out.DenyTools = append([]string{}, rs.DenyTools...)
	}
	if rs.AskTools != nil {
		out.AskTools = append([]string{}, rs.AskTools...)
	}
	if rs.ToolRules != nil {
		out.ToolRules = append([]ToolRule{}, rs.ToolRules...)
	}
	if rs.Filesystem.AllowedPaths != nil {
		out.Filesystem.AllowedPaths = append([]string{}, rs.Filesystem.AllowedPaths...)
	}
	if rs.Filesystem.DeniedPaths != nil {
		out.Filesystem.DeniedPaths = append([]string{}, rs.Filesystem.DeniedPaths...)
	}
	if rs.Shell.DeniedPatterns != nil {
		out.Shell.DeniedPatterns = append([]string{}, rs.Shell.DeniedPatterns...)
	}
	if rs.Network.AllowedDomains != nil {
		out.Network.AllowedDomains = append([]string{}, rs.Network.AllowedDomains...)
	}
	if rs.Network.DeniedDomains != nil {
		out.Network.DeniedDomains = append([]string{}, rs.Network.DeniedDomains...)
	}
	return out
}

// EffectiveRuleSet resolves preset -> global -> server -> defaults for server (MG-033).
func (c *Config) EffectiveRuleSet(server string) RuleSet {
	g := cloneRuleSet(c.Global)
	applyEffectiveDefaults(&g)

	sp, exists := c.Servers[server]
	if !exists {
		return g
	}

	var merged RuleSet
	if sp.Override != nil {
		merged = ApplyRuleSetOverride(g, sp.Override, true)
	} else {
		merged = mergeProgrammaticRuleSet(g, sp.RuleSet)
	}
	applyEffectiveDefaults(&merged)
	return merged
}

func mergeProgrammaticRuleSet(g, s RuleSet) RuleSet {
	out := cloneRuleSet(g)
	if len(s.AllowTools) > 0 {
		out.AllowTools = append([]string{}, s.AllowTools...)
	}
	if len(s.DenyTools) > 0 {
		out.DenyTools = append(append([]string{}, s.DenyTools...), g.DenyTools...)
	}
	if len(s.AskTools) > 0 {
		out.AskTools = append(append([]string{}, s.AskTools...), g.AskTools...)
	}
	if len(s.ToolRules) > 0 {
		out.ToolRules = append(append([]ToolRule{}, s.ToolRules...), g.ToolRules...)
	}

	if s.Filesystem.Enabled {
		out.Filesystem.Enabled = true
	}
	if s.Filesystem.Action != "" {
		out.Filesystem.Action = s.Filesystem.Action
	}
	if len(s.Filesystem.AllowedPaths) > 0 {
		out.Filesystem.AllowedPaths = append([]string{}, s.Filesystem.AllowedPaths...)
	}
	if len(s.Filesystem.DeniedPaths) > 0 {
		out.Filesystem.DeniedPaths = append(append([]string{}, g.Filesystem.DeniedPaths...), s.Filesystem.DeniedPaths...)
	}
	if s.Filesystem.BlockTraversal {
		out.Filesystem.BlockTraversal = true
	}
	if s.Filesystem.ResolveSymlink {
		out.Filesystem.ResolveSymlink = true
	}

	if s.Shell.Enabled {
		out.Shell.Enabled = true
	}
	if s.Shell.Action != "" {
		out.Shell.Action = s.Shell.Action
	}
	if len(s.Shell.DeniedPatterns) > 0 {
		out.Shell.DeniedPatterns = append(append([]string{}, g.Shell.DeniedPatterns...), s.Shell.DeniedPatterns...)
	}

	if s.SQL.Enabled {
		out.SQL.Enabled = true
	}
	if s.SQL.Action != "" {
		out.SQL.Action = s.SQL.Action
	}
	if s.SQL.AllowDestructive {
		out.SQL.AllowDestructive = true
	}
	if s.SQL.RequireWhereOnWrite {
		out.SQL.RequireWhereOnWrite = true
	}

	if s.Network.Enabled {
		out.Network.Enabled = true
	}
	if s.Network.Action != "" {
		out.Network.Action = s.Network.Action
	}
	if s.Network.BlockMetadata {
		out.Network.BlockMetadata = true
	}
	if s.Network.BlockPrivateIPs {
		out.Network.BlockPrivateIPs = true
	}
	if len(s.Network.AllowedDomains) > 0 {
		out.Network.AllowedDomains = append([]string{}, s.Network.AllowedDomains...)
	}
	if len(s.Network.DeniedDomains) > 0 {
		out.Network.DeniedDomains = append(append([]string{}, g.Network.DeniedDomains...), s.Network.DeniedDomains...)
	}

	if s.RateLimit.Enabled {
		out.RateLimit.Enabled = true
	}
	if s.RateLimit.MaxCallsPerMinute > 0 {
		out.RateLimit.MaxCallsPerMinute = s.RateLimit.MaxCallsPerMinute
	}
	if s.RateLimit.LoopThreshold > 0 {
		out.RateLimit.LoopThreshold = s.RateLimit.LoopThreshold
	}
	if s.RateLimit.LoopWindowSeconds > 0 {
		out.RateLimit.LoopWindowSeconds = s.RateLimit.LoopWindowSeconds
	}
	if s.RateLimit.CooldownSeconds > 0 {
		out.RateLimit.CooldownSeconds = s.RateLimit.CooldownSeconds
	}
	return out
}

// Normalize fills in default paths and enforces invariants on global defaults only.
// Server overrides are intentionally left un-defaulted until EffectiveRuleSet merges them (MG-033).
func (c *Config) Normalize() {
	stateDir := DefaultStateDir()
	if c.Version == "" {
		c.Version = "1"
	}
	if c.DefaultAction == "" {
		c.DefaultAction = ActionAllow
	}
	if c.Pinning.StorePath == "" {
		c.Pinning.StorePath = filepath.Join(stateDir, "pins.json")
	} else {
		c.Pinning.StorePath = ExpandPath(c.Pinning.StorePath)
	}
	if c.Pinning.Mode == "" {
		c.Pinning.Mode = "tofu"
	}
	if c.Poisoning.ResponseAction == "" {
		c.Poisoning.ResponseAction = "sanitize"
	}
	if c.DLP.OutboundAction == "" {
		c.DLP.OutboundAction = "redact"
	}
	if c.DLP.InboundAction == "" {
		c.DLP.InboundAction = "redact"
	}
	if c.DLP.EntropyThreshold == 0 {
		c.DLP.EntropyThreshold = 3.8
	}
	if c.HITL.TimeoutSeconds == 0 {
		c.HITL.TimeoutSeconds = 60
	}
	// Fail-closed is strictly enforced for HITL timeouts.
	c.HITL.FailClosed = true

	if c.Hub.ListenAddr == "" {
		c.Hub.ListenAddr = "127.0.0.1:4040"
	}
	if c.Hub.TokenPath == "" {
		c.Hub.TokenPath = filepath.Join(stateDir, "hub.token")
	} else {
		c.Hub.TokenPath = ExpandPath(c.Hub.TokenPath)
	}
	if c.Audit.LogPath == "" {
		c.Audit.LogPath = filepath.Join(stateDir, "audit.jsonl")
	} else {
		c.Audit.LogPath = ExpandPath(c.Audit.LogPath)
	}

	normalizeGlobalRuleSet(&c.Global)
}

func normalizeGlobalRuleSet(rs *RuleSet) {
	if rs.Filesystem.Action == "" {
		rs.Filesystem.Action = ActionDeny
	}
	if rs.Shell.Action == "" {
		rs.Shell.Action = ActionDeny
	}
	if rs.SQL.Action == "" {
		rs.SQL.Action = ActionDeny
	}
	if rs.Network.Action == "" {
		rs.Network.Action = ActionDeny
	}
	if rs.RateLimit.LoopWindowSeconds == 0 {
		rs.RateLimit.LoopWindowSeconds = 60
	}
	if rs.RateLimit.CooldownSeconds == 0 {
		rs.RateLimit.CooldownSeconds = 30
	}
}

func applyEffectiveDefaults(rs *RuleSet) {
	if rs.Filesystem.Action == "" {
		rs.Filesystem.Action = ActionDeny
	}
	if rs.Shell.Action == "" {
		rs.Shell.Action = ActionDeny
	}
	if rs.SQL.Action == "" {
		rs.SQL.Action = ActionDeny
	}
	if rs.Network.Action == "" {
		rs.Network.Action = ActionDeny
	}
}

// Validate checks configuration version, ranges, regex patterns, and context-specific actions (MG-032).
func (c *Config) Validate() error {
	if c.Version != "" && c.Version != "1" {
		return fmt.Errorf("unsupported config version %q (expected \"1\")", c.Version)
	}
	if !isValidPolicyAction(c.DefaultAction) {
		return fmt.Errorf("invalid default_action %q (expected allow, deny, or ask)", c.DefaultAction)
	}
	switch strings.ToLower(c.Pinning.Mode) {
	case "tofu", "quarantine", "strict":
	default:
		return fmt.Errorf("invalid pinning.mode %q (expected tofu, quarantine, or strict)", c.Pinning.Mode)
	}
	switch strings.ToLower(c.Poisoning.ResponseAction) {
	case "warn", "sanitize", "block":
	default:
		return fmt.Errorf("invalid poisoning.response_action %q (expected warn, sanitize, or block)", c.Poisoning.ResponseAction)
	}
	for _, act := range []string{c.DLP.OutboundAction, c.DLP.InboundAction} {
		switch strings.ToLower(act) {
		case "redact", "block", "warn":
		default:
			return fmt.Errorf("invalid dlp action %q (expected redact, block, or warn)", act)
		}
	}
	if c.DLP.EntropyThreshold <= 0 || c.DLP.EntropyThreshold > 8.0 {
		return fmt.Errorf("invalid dlp.entropy_threshold %v (expected > 0 and <= 8.0)", c.DLP.EntropyThreshold)
	}
	for i, cp := range c.DLP.CustomPatterns {
		if strings.TrimSpace(cp.Name) == "" {
			return fmt.Errorf("dlp.custom_patterns[%d]: name is required", i)
		}
		if strings.TrimSpace(cp.Pattern) == "" {
			return fmt.Errorf("dlp.custom_patterns[%d] (%s): pattern is required", i, cp.Name)
		}
		if _, err := regexp.Compile(cp.Pattern); err != nil {
			return fmt.Errorf("dlp.custom_patterns[%d] (%s): invalid regex: %w", i, cp.Name, err)
		}
		if cp.Severity != "" {
			switch strings.ToLower(cp.Severity) {
			case "low", "medium", "high", "critical":
			default:
				return fmt.Errorf("dlp.custom_patterns[%d] (%s): invalid severity %q", i, cp.Name, cp.Severity)
			}
		}
	}
	if c.HITL.TimeoutSeconds <= 0 {
		return fmt.Errorf("invalid hitl.timeout_seconds %d (expected > 0)", c.HITL.TimeoutSeconds)
	}

	if err := validateRuleSet("global", c.Global, true); err != nil {
		return err
	}

	for name, sp := range c.Servers {
		if sp.DefaultAction != "" && !isValidPolicyAction(sp.DefaultAction) {
			return fmt.Errorf("server %q: invalid default_action %q (expected allow, deny, or ask)", name, sp.DefaultAction)
		}
		if sp.PinMode != "" {
			switch strings.ToLower(sp.PinMode) {
			case "tofu", "quarantine", "strict":
			default:
				return fmt.Errorf("server %q: invalid pin_mode %q", name, sp.PinMode)
			}
		}
		if err := validateRuleSet(fmt.Sprintf("server %q", name), sp.RuleSet, false); err != nil {
			return err
		}
		if sp.Override != nil {
			if err := validateRuleSetOverride(fmt.Sprintf("server %q", name), sp.Override); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateRuleSet(scope string, rs RuleSet, requireGuardActions bool) error {
	for i, r := range rs.ToolRules {
		if strings.TrimSpace(r.Tool) == "" {
			return fmt.Errorf("%s tool_rules[%d]: tool pattern is required", scope, i)
		}
		if !isValidPolicyAction(r.Action) {
			return fmt.Errorf("%s tool_rules[%d]: invalid action %q (expected allow, deny, or ask)", scope, i, r.Action)
		}
	}
	checkGuardAction := func(name string, act Action) error {
		if act == "" && !requireGuardActions {
			return nil
		}
		if !isValidGuardAction(act) {
			return fmt.Errorf("%s %s.action: invalid action %q (expected deny or ask)", scope, name, act)
		}
		return nil
	}
	if err := checkGuardAction("filesystem", rs.Filesystem.Action); err != nil {
		return err
	}
	if err := checkGuardAction("shell", rs.Shell.Action); err != nil {
		return err
	}
	if err := checkGuardAction("sql", rs.SQL.Action); err != nil {
		return err
	}
	if err := checkGuardAction("network", rs.Network.Action); err != nil {
		return err
	}
	for i, pat := range rs.Shell.DeniedPatterns {
		if strings.TrimSpace(pat) == "" {
			return fmt.Errorf("%s shell.denied_patterns[%d]: pattern must not be empty", scope, i)
		}
		if _, err := regexp.Compile(pat); err != nil {
			return fmt.Errorf("%s shell.denied_patterns[%d]: invalid regex %q: %w", scope, i, pat, err)
		}
	}
	if rs.RateLimit.MaxCallsPerMinute < 0 || rs.RateLimit.LoopThreshold < 0 ||
		rs.RateLimit.LoopWindowSeconds < 0 || rs.RateLimit.CooldownSeconds < 0 {
		return fmt.Errorf("%s rate_limit: negative values are not allowed", scope)
	}
	return nil
}

func isValidPolicyAction(a Action) bool {
	switch a {
	case ActionAllow, ActionDeny, ActionAsk:
		return true
	default:
		return false
	}
}

func isValidGuardAction(a Action) bool {
	switch a {
	case ActionDeny, ActionAsk:
		return true
	default:
		return false
	}
}

// EffectivePinMode returns the pinning mode for a given server (server override or global).
func (c *Config) EffectivePinMode(serverName string) string {
	if sp, ok := c.Servers[serverName]; ok && sp.PinMode != "" {
		return strings.ToLower(sp.PinMode)
	}
	return strings.ToLower(c.Pinning.Mode)
}
