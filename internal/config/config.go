package config

import (
	"fmt"
	"os"
	"path/filepath"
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

// ServerPolicy defines overrides and additional rules for a specific MCP server name.
type ServerPolicy struct {
	DefaultAction Action  `yaml:"default_action,omitempty" json:"default_action,omitempty"`
	PinMode       string  `yaml:"pin_mode,omitempty" json:"pin_mode,omitempty"`
	RuleSet       RuleSet `yaml:",inline" json:",inline"`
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

// Load reads a YAML configuration file, merging it onto the selected preset baseline.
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

	// Peek preset first so YAML overrides apply cleanly on top of preset defaults.
	var meta struct {
		Preset string `yaml:"preset"`
	}
	if err := yaml.Unmarshal(raw, &meta); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}

	basePreset := meta.Preset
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

	if err := yaml.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("unmarshal config %q: %w", path, err)
	}
	if presetOverride != "" {
		cfg.Preset = presetOverride
	}

	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Normalize fills in default paths and enforces invariants.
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
	if c.DLP.EntropyThreshold <= 0 {
		c.DLP.EntropyThreshold = 3.8
	}
	if c.HITL.TimeoutSeconds <= 0 {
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

	normalizeRuleSet(&c.Global)
	for name, sp := range c.Servers {
		normalizeRuleSet(&sp.RuleSet)
		c.Servers[name] = sp
	}
}

func normalizeRuleSet(rs *RuleSet) {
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
	if rs.RateLimit.LoopWindowSeconds <= 0 {
		rs.RateLimit.LoopWindowSeconds = 60
	}
	if rs.RateLimit.CooldownSeconds <= 0 {
		rs.RateLimit.CooldownSeconds = 30
	}
}

// Validate checks configuration values for invalid modes or actions.
func (c *Config) Validate() error {
	if !isValidAction(c.DefaultAction) {
		return fmt.Errorf("invalid default_action %q", c.DefaultAction)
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
	for name, sp := range c.Servers {
		if sp.DefaultAction != "" && !isValidAction(sp.DefaultAction) {
			return fmt.Errorf("server %q: invalid default_action %q", name, sp.DefaultAction)
		}
		if sp.PinMode != "" {
			switch strings.ToLower(sp.PinMode) {
			case "tofu", "quarantine", "strict":
			default:
				return fmt.Errorf("server %q: invalid pin_mode %q", name, sp.PinMode)
			}
		}
	}
	return nil
}

func isValidAction(a Action) bool {
	switch a {
	case ActionAllow, ActionDeny, ActionAsk, ActionRedact:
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
