package config

import (
	"fmt"
	"strings"
)

// DefaultDeniedPaths returns high-sensitivity files and system directories
// blocked by default across all presets.
func DefaultDeniedPaths() []string {
	return []string{
		".env",
		".env.*",
		"*.pem",
		"*.key",
		"id_rsa",
		"id_ed25519",
		"~/.ssh",
		"~/.aws",
		"~/.gnupg",
		"~/.kube",
		"~/.npmrc",
		"~/.netrc",
		"~/.docker/config.json",
		"/etc/passwd",
		"/etc/shadow",
		"/etc/sudoers",
		"/etc/ssh",
		"/proc",
		"/sys",
		`C:\Windows\System32`,
		`C:\Windows\SysWOW64`,
		`C:\ProgramData`,
	}
}

// FromPreset constructs a complete configuration from one of the built-in presets:
// "strict", "developer", or "readonly".
func FromPreset(name string) (*Config, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "developer":
		return developerPreset(), nil
	case "strict":
		return strictPreset(), nil
	case "readonly":
		return readonlyPreset(), nil
	default:
		return nil, fmt.Errorf("unknown preset %q (expected strict, developer, or readonly)", name)
	}
}

func baseConfig(preset string) *Config {
	return &Config{
		Version: "1",
		Preset:  preset,
		Pinning: PinningConfig{
			Enabled: true,
			Mode:    "tofu",
		},
		Poisoning: PoisoningConfig{
			Enabled:           true,
			BlockOnToolList:   true,
			ResponseAction:    "sanitize",
			CheckUnicode:      true,
			CheckCrossTool:    true,
			CheckExfiltration: true,
		},
		DLP: DLPConfig{
			Enabled:          true,
			OutboundAction:   "redact",
			InboundAction:    "redact",
			EntropyThreshold: 3.8,
		},
		HITL: HITLConfig{
			TimeoutSeconds: 60,
			FailClosed:     true,
		},
		Hub: HubConfig{
			ListenAddr: "127.0.0.1:4040",
		},
		Audit: AuditConfig{
			Enabled:     true,
			LogPayloads: true,
		},
		Servers: map[string]ServerPolicy{},
	}
}

func developerPreset() *Config {
	cfg := baseConfig("developer")
	cfg.DefaultAction = ActionAllow
	cfg.Pinning.Mode = "tofu"
	cfg.Poisoning.ResponseAction = "sanitize"
	cfg.DLP.OutboundAction = "redact"
	cfg.DLP.InboundAction = "redact"
	cfg.Global = RuleSet{
		Filesystem: FilesystemConfig{
			Enabled:        true,
			Action:         ActionDeny,
			DeniedPaths:    DefaultDeniedPaths(),
			BlockTraversal: true,
			ResolveSymlink: true,
		},
		Shell: ShellConfig{
			Enabled: true,
			Action:  ActionDeny,
		},
		SQL: SQLConfig{
			Enabled:             true,
			Action:              ActionDeny,
			AllowDestructive:    false,
			RequireWhereOnWrite: true,
		},
		Network: NetworkConfig{
			Enabled:         true,
			Action:          ActionDeny,
			BlockMetadata:   true,
			BlockPrivateIPs: true,
		},
		RateLimit: RateLimitConfig{
			Enabled:           true,
			MaxCallsPerMinute: 60,
			LoopThreshold:     5,
			LoopWindowSeconds: 60,
			CooldownSeconds:   30,
		},
	}
	cfg.Normalize()
	return cfg
}

func strictPreset() *Config {
	cfg := baseConfig("strict")
	cfg.DefaultAction = ActionAsk
	cfg.Pinning.Mode = "quarantine"
	cfg.Poisoning.ResponseAction = "block"
	cfg.DLP.OutboundAction = "block"
	cfg.DLP.InboundAction = "redact"
	cfg.Global = RuleSet{
		Filesystem: FilesystemConfig{
			Enabled:        true,
			Action:         ActionDeny,
			DeniedPaths:    DefaultDeniedPaths(),
			BlockTraversal: true,
			ResolveSymlink: true,
		},
		Shell: ShellConfig{
			Enabled: true,
			Action:  ActionDeny,
		},
		SQL: SQLConfig{
			Enabled:             true,
			Action:              ActionDeny,
			AllowDestructive:    false,
			RequireWhereOnWrite: true,
		},
		Network: NetworkConfig{
			Enabled:         true,
			Action:          ActionDeny,
			BlockMetadata:   true,
			BlockPrivateIPs: true,
		},
		RateLimit: RateLimitConfig{
			Enabled:           true,
			MaxCallsPerMinute: 30,
			LoopThreshold:     3,
			LoopWindowSeconds: 60,
			CooldownSeconds:   60,
		},
	}
	cfg.Normalize()
	return cfg
}

func readonlyPreset() *Config {
	cfg := baseConfig("readonly")
	cfg.DefaultAction = ActionAllow
	cfg.Pinning.Mode = "strict"
	cfg.Poisoning.ResponseAction = "block"
	cfg.DLP.OutboundAction = "block"
	cfg.DLP.InboundAction = "redact"
	cfg.Global = RuleSet{
		DenyTools: []string{
			"*write*",
			"*edit*",
			"*delete*",
			"*remove*",
			"*create*",
			"*mkdir*",
			"*move*",
			"*rename*",
			"*exec*",
			"*shell*",
			"*bash*",
			"*cmd*",
			"*run_command*",
			"*drop*",
			"*update*",
			"*insert*",
			"*mutate*",
			"*push*",
			"*deploy*",
		},
		Filesystem: FilesystemConfig{
			Enabled:        true,
			Action:         ActionDeny,
			DeniedPaths:    DefaultDeniedPaths(),
			BlockTraversal: true,
			ResolveSymlink: true,
		},
		Shell: ShellConfig{
			Enabled: true,
			Action:  ActionDeny,
		},
		SQL: SQLConfig{
			Enabled:             true,
			Action:              ActionDeny,
			AllowDestructive:    false,
			RequireWhereOnWrite: true,
		},
		Network: NetworkConfig{
			Enabled:         true,
			Action:          ActionDeny,
			BlockMetadata:   true,
			BlockPrivateIPs: true,
		},
		RateLimit: RateLimitConfig{
			Enabled:           true,
			MaxCallsPerMinute: 60,
			LoopThreshold:     5,
			LoopWindowSeconds: 60,
			CooldownSeconds:   30,
		},
	}
	cfg.Normalize()
	return cfg
}
