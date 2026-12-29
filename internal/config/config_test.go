package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadYAMLAndPresets(t *testing.T) {
	for _, preset := range []string{"strict", "developer", "readonly"} {
		cfg, err := Load("", preset)
		if err != nil {
			t.Fatalf("preset %q failed: %v", preset, err)
		}
		if cfg.Preset != preset {
			t.Errorf("expected preset %q, got %q", preset, cfg.Preset)
		}
		if !cfg.HITL.FailClosed {
			t.Errorf("HITL must always enforce fail_closed=true")
		}
	}

	if _, err := Load("", "nonexistent"); err == nil {
		t.Fatalf("expected error for unknown preset")
	}

	yamlPath := filepath.Join(t.TempDir(), "mcp-guard.yaml")
	yamlContent := `version: "1"
preset: developer
default_action: allow
pinning:
  enabled: true
  mode: quarantine
dlp:
  enabled: true
  outbound_action: block
  inbound_action: redact
servers:
  prod-db:
    default_action: ask
    pin_mode: strict
    deny_tools:
      - "drop_*"
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(yamlPath, "")
	if err != nil {
		t.Fatalf("Load YAML failed: %v", err)
	}
	if cfg.Pinning.Mode != "quarantine" {
		t.Fatalf("expected pinning.mode=quarantine, got %q", cfg.Pinning.Mode)
	}
	if cfg.DLP.OutboundAction != "block" {
		t.Fatalf("expected dlp.outbound_action=block, got %q", cfg.DLP.OutboundAction)
	}
	if cfg.EffectivePinMode("prod-db") != "strict" {
		t.Fatalf("expected server override pin_mode=strict, got %q", cfg.EffectivePinMode("prod-db"))
	}
	if cfg.EffectivePinMode("other") != "quarantine" {
		t.Fatalf("expected fallback pin_mode=quarantine, got %q", cfg.EffectivePinMode("other"))
	}
}

// MG-032: Strict YAML decoding (KnownFields, single-doc EOF), action validation, and pre-compiled shell regexes.
func TestStrictYAMLValidationAndExampleConfig(t *testing.T) {
	// Shipped example YAML must load cleanly under strict KnownFields validation.
	examplePath := filepath.Join("..", "..", "mcp-guard.example.yaml")
	if _, err := Load(examplePath, ""); err != nil {
		t.Fatalf("mcp-guard.example.yaml failed strict Load: %v", err)
	}

	invalidYAML := map[string]string{
		"unknown_top_field":    "version: \"1\"\ndefualt_action: allow\n",
		"unknown_nested_field": "version: \"1\"\nglobal:\n  filesytem:\n    enabled: true\n",
		"multi_document":       "version: \"1\"\n---\nversion: \"1\"\n",
		"unsupported_version":  "version: \"2\"\n",
		"default_redact":       "version: \"1\"\ndefault_action: redact\n",
		"server_default_red":   "version: \"1\"\nservers:\n  s:\n    default_action: redact\n",
		"tool_rule_redact":     "version: \"1\"\nglobal:\n  tool_rules:\n    - tool: \"a\"\n      action: redact\n",
		"tool_rule_empty":      "version: \"1\"\nglobal:\n  tool_rules:\n    - tool: \"\"\n      action: deny\n",
		"guard_fs_allow":       "version: \"1\"\nglobal:\n  filesystem:\n    action: allow\n",
		"guard_shell_redact":   "version: \"1\"\nglobal:\n  shell:\n    action: redact\n",
		"guard_sql_bogus":      "version: \"1\"\nglobal:\n  sql:\n    action: block\n",
		"guard_net_allow":      "version: \"1\"\nglobal:\n  network:\n    action: allow\n",
		"bad_shell_regex":      "version: \"1\"\nglobal:\n  shell:\n    denied_patterns:\n      - \"[unclosed\"\n",
		"bad_srv_shell_regex":  "version: \"1\"\nservers:\n  s:\n    shell:\n      denied_patterns:\n        - \"(unclosed\"\n",
		"bad_dlp_regex":        "version: \"1\"\ndlp:\n  custom_patterns:\n    - name: BAD\n      pattern: \"[bad\"\n",
		"bad_entropy_high":     "version: \"1\"\ndlp:\n  entropy_threshold: 9.5\n",
		"bad_timeout_neg":      "version: \"1\"\nhitl:\n  timeout_seconds: -5\n",
		"bad_ratelimit_neg":    "version: \"1\"\nglobal:\n  rate_limit:\n    max_calls_per_minute: -1\n",
	}

	for name, body := range invalidYAML {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), name+".yaml")
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(p, ""); err == nil {
				t.Fatalf("expected strict Load to reject %s", name)
			}
		})
	}
}

// MG-033: Empty server overrides preserve global/preset settings; false, 0, [], and null behave accurately.
func TestPresenceAwareServerOverrides(t *testing.T) {
	yamlContent := `version: "1"
preset: strict
global:
  filesystem:
    action: ask
  deny_tools:
    - "global_bad_*"
servers:
  pin_only:
    pin_mode: strict
  disable_and_zero:
    shell:
      enabled: false
    sql:
      require_where_on_write: false
    filesystem:
      denied_paths: []
    deny_tools: []
    rate_limit:
      max_calls_per_minute: 0
      loop_threshold: 0
  null_inherits:
    filesystem:
      action: null
      denied_paths: null
    shell: null
  additive_server:
    deny_tools:
      - "srv_bad_*"
`
	p := filepath.Join(t.TempDir(), "override.yaml")
	if err := os.WriteFile(p, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p, "")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	// Empty server override inherits global filesystem.action=ask and strict cooldown_seconds=60.
	pinOnly := cfg.EffectiveRuleSet("pin_only")
	if pinOnly.Filesystem.Action != ActionAsk {
		t.Fatalf("expected pin_only to inherit filesystem.action=ask, got %q", pinOnly.Filesystem.Action)
	}
	if pinOnly.RateLimit.CooldownSeconds != 60 {
		t.Fatalf("expected pin_only to inherit strict cooldown_seconds=60, got %d", pinOnly.RateLimit.CooldownSeconds)
	}

	// Explicit false, [], and 0 override global true, non-empty lists, and positive ints.
	dis := cfg.EffectiveRuleSet("disable_and_zero")
	if dis.Shell.Enabled {
		t.Fatalf("expected shell.enabled=false to override global true")
	}
	if dis.SQL.RequireWhereOnWrite {
		t.Fatalf("expected sql.require_where_on_write=false to override global true")
	}
	if len(dis.Filesystem.DeniedPaths) != 0 {
		t.Fatalf("expected explicit denied_paths: [] to clear inherited list, got %v", dis.Filesystem.DeniedPaths)
	}
	if len(dis.DenyTools) != 0 {
		t.Fatalf("expected explicit deny_tools: [] to clear inherited list, got %v", dis.DenyTools)
	}
	if dis.RateLimit.MaxCallsPerMinute != 0 || dis.RateLimit.LoopThreshold != 0 {
		t.Fatalf("expected explicit 0 rate limits to override global, got %+v", dis.RateLimit)
	}

	// Explicit null inherits global values.
	nul := cfg.EffectiveRuleSet("null_inherits")
	if nul.Filesystem.Action != ActionAsk || len(nul.Filesystem.DeniedPaths) == 0 || !nul.Shell.Enabled {
		t.Fatalf("expected null fields to inherit global rules, got %+v", nul)
	}

	// Non-empty server deny_tools extends global deny_tools.
	add := cfg.EffectiveRuleSet("additive_server")
	if len(add.DenyTools) != 2 || add.DenyTools[0] != "srv_bad_*" || add.DenyTools[1] != "global_bad_*" {
		t.Fatalf("expected additive deny_tools [srv_bad_*, global_bad_*], got %v", add.DenyTools)
	}
}
