package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/saintose1/mcp-guard/internal/buildinfo"
)

func TestScanRejectsSourceSARIF(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "config.json")
	alias := filepath.Join(dir, "alias.json")
	const data = `{"mcpServers":{}}`
	if err := os.WriteFile(src, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(src, alias); err != nil {
		t.Fatal(err)
	}
	for _, dst := range []string{src, alias} {
		err := cmdScan(context.Background(), []string{"--config", src, "--sarif", dst, "--fail-on", "none"})
		if b, e := os.ReadFile(src); err == nil || e != nil || string(b) != data {
			t.Fatalf("source not protected: %v %v", err, e)
		}
	}
}

func TestInitPolicyOverrides(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MCP_GUARD_HOME", dir)
	policy := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(policy, []byte("preset: readonly\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(cwd)
	for _, args := range [][]string{{"--preset", "strict"}, {"--preset", "readonly"}, {"--policy", "policy.yaml"}, {"--pin-mode", "bogus"}} {
		const original = `{"mcpServers":{"x":{"command":"node"}}}`
		if err := os.WriteFile("config.json", []byte(original), 0600); err != nil {
			t.Fatal(err)
		}
		err := cmdInit(append([]string{"--config", "config.json"}, args...))
		b, e := os.ReadFile("config.json")
		if e != nil {
			t.Fatal(e)
		}
		if args[1] == "bogus" {
			if err == nil || string(b) != original {
				t.Error("invalid mode committed")
			}
			continue
		}
		var doc struct {
			MCPServers map[string]struct{ Args []string }
		}
		if err != nil || json.Unmarshal(b, &doc) != nil {
			t.Fatal(err)
		}
		argv := doc.MCPServers["x"].Args
		if slices.Contains(argv, "--pin-mode") || !slices.Contains(argv, args[0]) || args[0] == "--policy" && (slices.Contains(argv, "--preset") || !slices.Contains(argv, policy)) {
			t.Errorf("unexpected overrides %v", argv)
		}
	}
}

func TestScanAllProtectsSecondaryConfig(t *testing.T) {
	home := t.TempDir()
	for _, key := range []string{"HOME", "USERPROFILE", "APPDATA", "XDG_CONFIG_HOME", "MCP_GUARD_HOME"} {
		t.Setenv(key, home)
	}
	dir := filepath.Join(home, ".config", "opencode")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const data = `{"mcp":{}}`
	for _, ext := range []string{"json", "jsonc"} {
		if err := os.WriteFile(filepath.Join(dir, "opencode."+ext), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	second := filepath.Join(dir, "opencode.jsonc")
	err := cmdScan(context.Background(), []string{"--all", "--sarif", second, "--fail-on", "none"})
	if b, e := os.ReadFile(second); err == nil || e != nil || string(b) != data {
		t.Fatalf("secondary input lost: %v %v", err, e)
	}
}

func TestCLIExclusiveFlagsEmptyAuditJSONAndYAMLListen(t *testing.T) {
	// MG-089: conflicting scan/bench flags return exit code 2.
	var exitErr *exitCodeError
	err := cmdScan(context.Background(), []string{"--all", "--config", "foo.json"})
	if !errors.As(err, &exitErr) || exitErr.code != 2 {
		t.Fatalf("expected exit code 2 for --all + --config, got %v", err)
	}
	err = cmdScan(context.Background(), []string{"--all", "--json", "--sarif", "-"})
	if !errors.As(err, &exitErr) || exitErr.code != 2 {
		t.Fatalf("expected exit code 2 for --json + --sarif -, got %v", err)
	}
	err = cmdBench(context.Background(), []string{"--json", "--markdown"})
	if !errors.As(err, &exitErr) || exitErr.code != 2 {
		t.Fatalf("expected exit code 2 for --json + --markdown, got %v", err)
	}

	// MG-089: audit --export json on missing file outputs valid empty JSON array [] without error.
	t.Setenv("MCP_GUARD_HOME", t.TempDir())
	if err := cmdAudit([]string{"--export", "json", "--log", filepath.Join(t.TempDir(), "missing.jsonl")}); err != nil {
		t.Fatalf("cmdAudit --export json on missing file failed: %v", err)
	}

	// MG-090: buildHubServer preserves YAML hub.listen_addr when listen override is empty and shares buildinfo.Version.
	buildinfo.Set(version)
	polPath := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(polPath, []byte("hub:\n  listen_addr: \"127.0.0.1:4999\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, cfg, err := buildHubServer("", polPath, "")
	if err != nil {
		t.Fatalf("buildHubServer failed: %v", err)
	}
	if cfg.Hub.ListenAddr != "127.0.0.1:4999" {
		t.Fatalf("YAML hub.listen_addr was overwritten: got %q", cfg.Hub.ListenAddr)
	}
}
