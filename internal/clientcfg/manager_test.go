package clientcfg

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWrapIdempotentBackupAndUnwrap(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "claude_desktop_config.json")

	original := `{
  "theme": "dark",
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"],
      "env": {"NODE_ENV": "production"}
    },
    "remote-http": {
      "url": "https://mcp.example.com/mcp"
    }
  }
}
`
	if err := os.WriteFile(cfgPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	target := ClientTarget{Client: HarnessClaudeDesktop, Path: cfgPath}

	// 1. Dry-run must not modify file or create backup.
	dryRes, err := WrapFile(target, WrapOptions{
		GuardBinary: "mcp-guard",
		Preset:      "developer",
		DryRun:      true,
	})
	if err != nil {
		t.Fatalf("dry-run WrapFile failed: %v", err)
	}
	if !dryRes.Changed || len(dryRes.WrappedServers) != 1 || dryRes.WrappedServers[0] != "filesystem" {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if dryRes.BackupPath != "" {
		t.Fatalf("dry-run should not write backup")
	}

	// 2. Real wrap modifies file and saves timestamped backup.
	res, err := WrapFile(target, WrapOptions{
		GuardBinary: "mcp-guard",
		Preset:      "strict",
		Dashboard:   true,
	})
	if err != nil {
		t.Fatalf("WrapFile failed: %v", err)
	}
	if !res.Changed || res.BackupPath == "" {
		t.Fatalf("expected changed=true and backup path, got %+v", res)
	}
	if _, err := os.Stat(res.BackupPath); err != nil {
		t.Fatalf("backup file missing: %v", err)
	}

	rawWrapped, _ := os.ReadFile(cfgPath)
	var parsed map[string]any
	if err := json.Unmarshal(rawWrapped, &parsed); err != nil {
		t.Fatalf("wrapped file invalid JSON: %v", err)
	}
	if parsed["theme"] != "dark" {
		t.Fatalf("unrelated top-level key lost")
	}
	servers := parsed["mcpServers"].(map[string]any)
	fsEntry := servers["filesystem"].(map[string]any)
	if fsEntry["command"] != "mcp-guard" {
		t.Fatalf("expected command=mcp-guard, got %v", fsEntry["command"])
	}

	// 3. Re-running wrap must be idempotent (no double-wrap).
	res2, err := WrapFile(target, WrapOptions{GuardBinary: "mcp-guard"})
	if err != nil {
		t.Fatal(err)
	}
	if res2.Changed {
		t.Fatalf("expected idempotent re-wrap with Changed=false")
	}

	// 4. Explicit restore is byte-exact and preserves the current version.
	saved, err := RestoreBackup(target.Path, res.BackupPath, false)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(saved); err != nil || string(b) != string(rawWrapped) {
		t.Fatal("missing pre-restore copy", err)
	}
	restored, _ := os.ReadFile(cfgPath)
	if string(restored) != original {
		t.Fatalf("restored config differs from original:\n%s", string(restored))
	}
}

func TestAntigravityEmptyFileAndNormalConfig(t *testing.T) {
	tmp := t.TempDir()

	// 1. 0-byte empty file edge-case must never fail.
	emptyPath := filepath.Join(tmp, "empty_mcp_config.json")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	servers, fmtDetected, err := InspectFile(emptyPath, FormatJSONMCPServers)
	if err != nil || len(servers) != 0 || fmtDetected != FormatJSONMCPServers {
		t.Fatalf("0-byte Antigravity inspect failed: servers=%v fmt=%s err=%v", servers, fmtDetected, err)
	}
	emptyTarget := ClientTarget{Client: HarnessAntigravity, Path: emptyPath, Format: FormatJSONMCPServers}
	if wrapRes, err := WrapFile(emptyTarget, WrapOptions{GuardBinary: "mcp-guard"}); err != nil || wrapRes.Changed {
		t.Fatalf("0-byte Antigravity wrap should cleanly no-op: res=%+v err=%v", wrapRes, err)
	}
	if unRes, err := UnwrapFile(emptyTarget, false); err != nil || unRes.Changed {
		t.Fatalf("0-byte Antigravity unwrap should cleanly no-op: res=%+v err=%v", unRes, err)
	}

	// 2. Populated Antigravity config wrap + idempotency + backup + unwrap.
	cfgPath := filepath.Join(tmp, "mcp_config.json")
	orig := `{"mcpServers":{"docs":{"command":"uvx","args":["mcp-docs-server"]}}}`
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	target := ClientTarget{Client: HarnessAntigravity, Path: cfgPath}
	res, err := WrapFile(target, WrapOptions{GuardBinary: "mcp-guard", Preset: "developer"})
	if err != nil || !res.Changed || len(res.WrappedServers) != 1 {
		t.Fatalf("Antigravity wrap failed: res=%+v err=%v", res, err)
	}
	if res2, err := WrapFile(target, WrapOptions{GuardBinary: "mcp-guard"}); err != nil || res2.Changed {
		t.Fatalf("Antigravity re-wrap must be idempotent: res=%+v err=%v", res2, err)
	}
	unRes, err := UnwrapFile(target, false)
	if err != nil || !unRes.Changed || unRes.RestoredFrom != "" {
		t.Fatalf("Antigravity unwrap failed: res=%+v err=%v", unRes, err)
	}
}

func TestCodexTOMLLosslessWrapBackupAndInPlaceUnwrap(t *testing.T) {
	tmp := t.TempDir()
	tomlPath := filepath.Join(tmp, "config.toml")

	original := `# Top-level Codex configuration comment
model = "o3"
approval_policy = "on-request"

[profiles.fast]
# Keep this comment intact
model = "o4-mini"

[mcp_servers.filesystem]
# Local workspace server
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "./workspace"]
enabled = true
startup_timeout_sec = 30
tool_timeout_sec = 60

[mcp_servers.filesystem.env]
NODE_ENV = "production"
LOG_LEVEL = "warn"

[mcp_servers.multiline_tool]
command = "node"
args = [
  "server.js",
  "--port=0",
]

[mcp_servers.remote_api]
url = "https://mcp.example.com/mcp"
`
	if err := os.WriteFile(tomlPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	target := ClientTarget{Client: HarnessCodex, Path: tomlPath, Format: FormatTOMLCodex}

	// Pass Windows-style path with backslashes to verify forward-slash normalization in TOML!
	res, err := WrapFile(target, WrapOptions{
		GuardBinary: `D:\MCPfirewall\mcp-guard.exe`,
		Preset:      "developer",
		PinMode:     "tofu",
		Dashboard:   true,
	})
	if err != nil {
		t.Fatalf("Codex WrapFile failed: %v", err)
	}
	if !res.Changed || len(res.WrappedServers) != 2 {
		t.Fatalf("expected 2 wrapped servers (filesystem, multiline_tool), got %+v", res)
	}
	if len(res.SkippedServers) != 1 || !strings.Contains(res.SkippedServers[0], "remote_api") {
		t.Fatalf("expected remote_api skipped, got %v", res.SkippedServers)
	}
	if !strings.HasSuffix(res.BackupPath, ".toml") {
		t.Fatalf("expected .toml backup extension, got %q", res.BackupPath)
	}

	wrappedBytes, _ := os.ReadFile(tomlPath)
	wrappedStr := string(wrappedBytes)

	// Verify ALL comments, unrelated tables, and .env subtable are untouched!
	for _, mustKeep := range []string{
		"# Top-level Codex configuration comment",
		`model = "o3"`,
		"[profiles.fast]",
		"# Keep this comment intact",
		"# Local workspace server",
		"startup_timeout_sec = 30",
		"tool_timeout_sec = 60",
		"[mcp_servers.filesystem.env]",
		`NODE_ENV = "production"`,
		`LOG_LEVEL = "warn"`,
		`url = "https://mcp.example.com/mcp"`,
		`command = "D:/MCPfirewall/mcp-guard.exe"`,
	} {
		if !strings.Contains(wrappedStr, mustKeep) {
			t.Errorf("Codex TOML lost expected line %q:\n%s", mustKeep, wrappedStr)
		}
	}
	// Must never emit unescaped Windows backslash path in command.
	if strings.Contains(wrappedStr, `D:\MCPfirewall`) {
		t.Errorf("Codex TOML contains raw backslash Windows path:\n%s", wrappedStr)
	}

	// Verify InspectFile sees wrapped servers with original unwrapped command/args & env!
	inspected, fmtDetected, err := InspectFile(tomlPath, "")
	if err != nil || fmtDetected != FormatTOMLCodex || len(inspected) != 3 {
		t.Fatalf("InspectFile on wrapped Codex TOML failed: len=%d fmt=%s err=%v", len(inspected), fmtDetected, err)
	}
	for _, srv := range inspected {
		if srv.Name == "filesystem" {
			if !srv.Wrapped || srv.Command != "npx" || srv.Env["NODE_ENV"] != "production" {
				t.Fatalf("unexpected inspected filesystem server: %+v", srv)
			}
		}
		if srv.Name == "remote_api" && srv.Transport != "remote" {
			t.Fatalf("expected remote_api transport=remote, got %+v", srv)
		}
	}

	// Verify idempotency on second wrap.
	res2, err := WrapFile(target, WrapOptions{GuardBinary: `D:\MCPfirewall\mcp-guard.exe`})
	if err != nil || res2.Changed {
		t.Fatalf("Codex re-wrap must be idempotent: res=%+v err=%v", res2, err)
	}

	// Remove backup to test IN-PLACE TOML unwrapping!
	if err := os.Remove(res.BackupPath); err != nil {
		t.Fatal(err)
	}
	unRes, err := UnwrapFile(target, false)
	if err != nil || !unRes.Changed || len(unRes.Unwrapped) != 2 {
		t.Fatalf("Codex in-place unwrap failed: res=%+v err=%v", unRes, err)
	}
	unwrappedBytes, _ := os.ReadFile(tomlPath)
	unwrappedStr := string(unwrappedBytes)
	if !strings.Contains(unwrappedStr, `command = "npx"`) ||
		!strings.Contains(unwrappedStr, "# Top-level Codex configuration comment") ||
		!strings.Contains(unwrappedStr, "[mcp_servers.filesystem.env]") {
		t.Fatalf("Codex in-place unwrap did not cleanly restore TOML:\n%s", unwrappedStr)
	}
	if strings.Contains(unwrappedStr, "mcp-guard.exe") {
		t.Fatalf("Codex in-place unwrap left mcp-guard behind:\n%s", unwrappedStr)
	}
}

func TestOpenCodeJSONCStripperWrapAndUnwrap(t *testing.T) {
	tmp := t.TempDir()
	ocPath := filepath.Join(tmp, "opencode.jsonc")

	jsonc := `{
  // Schema URL contains // and must survive JSONC stripping intact!
  "$schema": "https://opencode.ai/config.json",
  /* Multi-line block comment */
  "theme": "graphite",
  "mcp": {
    "servers": {
      "workspace": {
        "type": "local",
        "command": ["npx", "-y", "@modelcontextprotocol/server-filesystem", "./src",],
        "environment": {
          "NODE_ENV": "development",
        },
        "timeout": 30000,
      },
      "cloud": {
        "type": "remote",
        "url": "https://mcp.opencode.example/sse",
      },
    },
  },
}
`
	if err := os.WriteFile(ocPath, []byte(jsonc), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify StripJSONC preserves https:// inside strings while removing comments & trailing commas.
	stripped := StripJSONC([]byte(jsonc))
	if !strings.Contains(string(stripped), `"https://opencode.ai/config.json"`) {
		t.Fatalf("StripJSONC damaged URL inside string:\n%s", string(stripped))
	}

	servers, fmtDetected, err := InspectFile(ocPath, "")
	if err != nil || fmtDetected != FormatJSONCOpenCode || len(servers) != 2 {
		t.Fatalf("OpenCode InspectFile failed: len=%d fmt=%s err=%v", len(servers), fmtDetected, err)
	}

	target := ClientTarget{Client: HarnessOpenCode, Path: ocPath, Format: FormatJSONCOpenCode}
	res, err := WrapFile(target, WrapOptions{GuardBinary: "mcp-guard", Preset: "developer"})
	if err != nil || !res.Changed || len(res.WrappedServers) != 1 || res.WrappedServers[0] != "workspace" {
		t.Fatalf("OpenCode WrapFile failed: res=%+v err=%v", res, err)
	}

	// Verify wrapped OpenCode config keeps JSONC comments, command as a string array, type, environment, timeout, $schema!
	rawWrapped, _ := os.ReadFile(ocPath)
	if !strings.Contains(string(rawWrapped), "// Schema URL contains //") || !strings.Contains(string(rawWrapped), "/* Multi-line block comment */") {
		t.Fatalf("WrapFile stripped JSONC comments:\n%s", string(rawWrapped))
	}
	var root map[string]any
	if err := json.Unmarshal(StripJSONC(rawWrapped), &root); err != nil {
		t.Fatalf("wrapped OpenCode JSONC invalid: %v\n%s", err, string(rawWrapped))
	}
	if root["$schema"] != "https://opencode.ai/config.json" {
		t.Fatalf("$schema lost: %v", root["$schema"])
	}
	ws := root["mcp"].(map[string]any)["servers"].(map[string]any)["workspace"].(map[string]any)
	if ws["type"] != "local" {
		t.Fatalf("expected type=local preserved, got %v", ws["type"])
	}
	cmdArr := toStringSlice(ws["command"])
	if len(cmdArr) < 6 || cmdArr[0] != "mcp-guard" || cmdArr[1] != "wrap" {
		t.Fatalf("expected wrapped OpenCode command array, got %v", cmdArr)
	}
	envMap := extractStringMap(ws["environment"])
	if envMap["NODE_ENV"] != "development" {
		t.Fatalf("OpenCode environment map lost: %v", envMap)
	}

	// Remove backup and test in-place unwrap on OpenCode command array.
	_ = os.Remove(res.BackupPath)
	unRes, err := UnwrapFile(target, false)
	if err != nil || !unRes.Changed || len(unRes.Unwrapped) != 1 {
		t.Fatalf("OpenCode in-place unwrap failed: res=%+v err=%v", unRes, err)
	}
	rawUnwrapped, _ := os.ReadFile(ocPath)
	if !strings.Contains(string(rawUnwrapped), "// Schema URL contains //") {
		t.Fatalf("UnwrapFile stripped JSONC comments:\n%s", string(rawUnwrapped))
	}
	var rootAfter map[string]any
	if err := json.Unmarshal(StripJSONC(rawUnwrapped), &rootAfter); err != nil {
		t.Fatalf("unwrapped OpenCode JSONC invalid: %v", err)
	}
	wsAfter := rootAfter["mcp"].(map[string]any)["servers"].(map[string]any)["workspace"].(map[string]any)
	restoredCmd := toStringSlice(wsAfter["command"])
	if len(restoredCmd) != 4 || restoredCmd[0] != "npx" || restoredCmd[3] != "./src" {
		t.Fatalf("expected restored OpenCode command array, got %v", restoredCmd)
	}
}

func TestClaudeCodeGlobalAndProjectPreservesOtherKeys(t *testing.T) {
	tmp := t.TempDir()
	claudeJSON := filepath.Join(tmp, ".claude.json")
	orig := `{
  "numStartups": 42,
  "hasCompletedOnboarding": true,
  "projects": {"/work": {"allowedTools": ["Read"]}},
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"]
    }
  }
}`
	if err := os.WriteFile(claudeJSON, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	target := ClientTarget{Client: HarnessClaudeCode, Path: claudeJSON}
	res, err := WrapFile(target, WrapOptions{GuardBinary: "mcp-guard"})
	if err != nil || !res.Changed {
		t.Fatalf("Claude Code wrap failed: res=%+v err=%v", res, err)
	}
	raw, _ := os.ReadFile(claudeJSON)
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["numStartups"] != float64(42) || parsed["hasCompletedOnboarding"] != true {
		t.Fatalf("unrelated Claude Code fields were clobbered: %+v", parsed)
	}

	// Project-local .mcp.json discovery test.
	projDir := t.TempDir()
	projMCP := filepath.Join(projDir, ".mcp.json")
	if err := os.WriteFile(projMCP, []byte(`{"mcpServers":{"local":{"command":"node","args":["index.js"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	targets, err := DiscoverTargetsWithScope(HarnessClaudeCode, true, projDir)
	if err != nil || len(targets) != 1 || targets[0].Path != projMCP {
		t.Fatalf("expected project .mcp.json discovery, got %+v err=%v", targets, err)
	}
}

func TestUnwrapPreservesEdits(t *testing.T) {
	target := ClientTarget{Path: filepath.Join(t.TempDir(), "config.json")}
	write := func(data string) {
		if err := os.WriteFile(target.Path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"mcpServers":{"one":{"command":"node"}}}`)
	if _, err := WrapFile(target, WrapOptions{}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(target.Path)
	write(strings.Replace(strings.Replace(string(data), "{", `{"theme":"custom",`, 1), `"one":`, `"two":{"command":"extra"},"one":`, 1))
	for _, want := range []bool{true, false} {
		r, err := UnwrapFile(target, false)
		if err != nil || r.Changed != want {
			t.Fatal(r, err)
		}
		b, _ := os.ReadFile(target.Path)
		if !strings.Contains(string(b), "custom") || !strings.Contains(string(b), "extra") || strings.Contains(string(b), "mcp-guard") {
			t.Fatalf("edits lost: %s", b)
		}
	}
}
func TestPrivateWrapSummary(t *testing.T) {
	for _, tc := range []struct {
		a    Adapter
		body string
	}{
		{jsonMCPServersAdapter{}, `{"theme":"MARK","mcpServers":{"x":{"command":"node","env":{"x":"MARK"}}}}`},
		{jsoncOpenCodeAdapter{}, `{"theme":"MARK","mcp":{"x":{"type":"local","command":["node"],"environment":{"x":"MARK"}}}}`},
		{tomlCodexAdapter{}, `theme="MARK"
[mcp_servers.x]
command="node"
env={x="MARK"}`},
	} {
		_, r, err := tc.a.Wrap([]byte(tc.body), WrapOptions{DryRun: true})
		if err != nil || !r.Changed || r.Diff == "" || strings.Contains(r.Diff, "MARK") {
			t.Errorf("%T leaked or failed: %v %+v", tc.a, err, r)
		}
	}
}
func TestCodexBoundariesAndInvalidArgs(t *testing.T) {
	a := tomlCodexAdapter{}
	for _, q := range []string{`"""`, "'''"} {
		prefix := "\uFEFF# comment\r\ndoc=" + q + "\n[mcp_servers.fake]\ncommand='fake'\n" + q + "\n"
		tail := "[[other]]\ncommand='other'\r\n\n"
		b, r, err := a.Wrap([]byte(prefix+"[mcp_servers.real]\ncommand='real'\n"+tail), WrapOptions{})
		if err != nil || len(r.WrappedServers) != 1 || !strings.HasPrefix(string(b), prefix) || !strings.HasSuffix(string(b), tail) {
			t.Errorf("wrong edit: %s %v", b, err)
		}
	}
	for _, args := range []string{`["one",2]`, `["a",,"b"]`, `["a" "b"]`, `['x' 'y']`, `"""text"""`, `["a"`, `["\z"]`} {
		raw := "[mcp_servers.x]\ncommand='node'\nargs=" + args
		b, r, err := a.Wrap([]byte(raw), WrapOptions{})
		if err == nil || r.Changed || string(b) != raw {
			t.Errorf("accepted %s", args)
		}
	}
}
func TestWrapAtomicBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	alias := path + ".original"
	const data = `{"mcpServers":{"x":{"command":"node"}}}`
	if err := os.WriteFile(path, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, alias); err != nil {
		t.Fatal(err)
	}
	target := ClientTarget{Path: path}
	a, err := WrapFile(target, WrapOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(alias); string(b) != data {
		t.Error("original inode truncated")
	}
	if _, err := UnwrapFile(target, false); err != nil {
		t.Fatal(err)
	}
	b, err := WrapFile(target, WrapOptions{})
	if err != nil || a.BackupPath == b.BackupPath {
		t.Fatal("backup collision", err)
	}
}

func TestUnwrapKeepsJSONCComments(t *testing.T) {
	raw := []byte(`{ // added later
 "n":9007199254740993, "mcp":{"x":{"command":["mcp-guard","wrap","--","node"],},},}`)
	out, _, ok, err := (jsoncOpenCodeAdapter{}).UnwrapInPlace(raw)
	if err != nil || !ok || string(out) != strings.Replace(string(raw), `"mcp-guard","wrap","--",`, "", 1) {
		t.Fatalf("%s %v", out, err)
	}
}
func TestConfigConflict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.json")
	if err := os.WriteFile(path, []byte("external"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := commitConfig(path, "", []byte("old"), []byte("new")); err == nil {
		t.Fatal("lost edit")
	}
	if b, _ := os.ReadFile(path); string(b) != "external" {
		t.Fatal(string(b))
	}
}

func TestCodexUnsupportedSectionUntouched(t *testing.T) {
	for _, field := range []string{"env={A='one',bad}", "other=[1,'x']", "other='''text'''", "args=['a',42]", "command='duplicate'"} {
		path := filepath.Join(t.TempDir(), "config.toml")
		data := "[mcp_servers.valid]\ncommand='true'\n[mcp_servers.x]\ncommand='node'\n" + field
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		r, err := WrapFile(ClientTarget{Path: path}, WrapOptions{})
		if err == nil || r == nil || r.Changed {
			t.Errorf("accepted %q", field)
		}
		if b, e := os.ReadFile(path); e != nil || string(b) != data {
			t.Fatal("file modified", e)
		}
	}
}

func TestSurgicalJSONWrapPreservesNumbersAndRejectsInvalid(t *testing.T) {
	// MG-049: large integer 9007199254740993 and unrelated formatting stay byte-for-byte identical.
	orig := "{\n  \"unrelatedId\": 9007199254740993,\n  \"mcpServers\": {\n    \"s1\": {\"command\": \"node\", \"args\": [\"app.js\"]}\n  }\n}\n"
	wrapped, res, err := (jsonMCPServersAdapter{}).Wrap([]byte(orig), WrapOptions{GuardBinary: "mcp-guard"})
	if err != nil || !res.Changed {
		t.Fatalf("Wrap failed: res=%+v err=%v", res, err)
	}
	if !strings.Contains(string(wrapped), `"unrelatedId": 9007199254740993,`) {
		t.Fatalf("large integer literal was altered:\n%s", string(wrapped))
	}

	// Reject duplicate keys in JSON/JSONC.
	dupJSON := `{"mcpServers":{"a":{"command":"node"},"a":{"command":"python"}}}`
	if _, _, err := (jsonMCPServersAdapter{}).Wrap([]byte(dupJSON), WrapOptions{}); err == nil {
		t.Fatalf("expected error on duplicate JSON keys")
	}

	// Reject non-string entries in args instead of silently dropping them.
	badArgs := `{"mcpServers":{"a":{"command":"node","args":["ok", 123]}}}`
	if _, _, err := (jsonMCPServersAdapter{}).Wrap([]byte(badArgs), WrapOptions{}); err == nil {
		t.Fatalf("expected error on non-string args entry")
	}
	badOC := `{"mcp":{"a":{"type":"local","command":["node", 42]}}}`
	if _, _, err := (jsoncOpenCodeAdapter{}).Wrap([]byte(badOC), WrapOptions{}); err == nil {
		t.Fatalf("expected error on non-string OpenCode command element")
	}
}

func TestDiscoverAllHarnessesProvenanceOverridesAndErrors(t *testing.T) {
	// MG-050 & MG-055: project overrides global, provenance recorded per server, parse error surfaced, URL sanitized.
	home := t.TempDir()
	proj := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))

	globalClaude := filepath.Join(home, ".claude.json")
	if err := os.WriteFile(globalClaude, []byte(`{
		"mcpServers": {
			"shared": {"command": "node", "args": ["global.js"]},
			"remote": {"url": "https://user:secret@api.example.com/mcp?token=LEAK123"}
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	projClaude := filepath.Join(proj, ".mcp.json")
	if err := os.WriteFile(projClaude, []byte(`{
		"mcpServers": {
			"shared": {"command": "python", "args": ["project.py"]}
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Broken Cursor project config must be reported in Errors and NOT counted as ScannedSources.
	if err := os.MkdirAll(filepath.Join(proj, ".cursor"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, ".cursor", "mcp.json"), []byte(`{not valid json`), 0o600); err != nil {
		t.Fatal(err)
	}

	statuses := DiscoverAllHarnessesWithObserved(proj, nil, map[string]bool{"shared": true})
	var claudeSt, cursorSt *HarnessStatus
	for i := range statuses {
		switch statuses[i].ID {
		case HarnessClaudeCode:
			claudeSt = &statuses[i]
		case HarnessCursor:
			cursorSt = &statuses[i]
		}
	}
	if claudeSt == nil || claudeSt.ScannedSources != 2 {
		t.Fatalf("expected 2 scanned sources for Claude Code, got %+v", claudeSt)
	}
	if claudeSt.ActiveInHub || !claudeSt.RecentlyObserved {
		t.Fatalf("expected ActiveInHub=false and RecentlyObserved=true, got %+v", claudeSt)
	}
	foundShared := false
	for _, s := range claudeSt.Servers {
		if s.Name == "shared" {
			foundShared = true
			if s.Scope != "project" || s.ConfigPath != projClaude || s.Command != "python" {
				t.Fatalf("project config did not override global with provenance: %+v", s)
			}
		}
		if s.Name == "remote" {
			if strings.Contains(s.URL, "secret") || strings.Contains(s.URL, "LEAK123") {
				t.Fatalf("remote URL leaked credentials/query: %q", s.URL)
			}
			if s.URL != "https://api.example.com/mcp" {
				t.Fatalf("unexpected sanitized URL: %q", s.URL)
			}
		}
	}
	if !foundShared {
		t.Fatalf("missing shared server in Claude Code status")
	}
	if cursorSt == nil || cursorSt.Installed || cursorSt.ScannedSources != 0 || len(cursorSt.Errors) == 0 {
		t.Fatalf("expected broken Cursor config to surface error with Installed=false and ScannedSources=0, got %+v", cursorSt)
	}
}
