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
