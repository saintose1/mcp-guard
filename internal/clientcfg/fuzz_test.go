package clientcfg

import (
	"bytes"
	"strings"
	"testing"
)

func TestRenamedBinaryWrapGrammarAndJSONCStrict(t *testing.T) {
	// MG-113: renamed guard binary must NOT be double-wrapped on repeated Wrap calls.
	orig := `{"mcpServers":{"fs":{"command":"npx","args":["-y","pkg@1.0.0"]}}}`
	w1, r1, err := (jsonMCPServersAdapter{}).Wrap([]byte(orig), WrapOptions{GuardBinary: `/opt/bin/guard-dev`})
	if err != nil || !r1.Changed {
		t.Fatalf("first wrap failed: res=%+v err=%v", r1, err)
	}
	w2, r2, err := (jsonMCPServersAdapter{}).Wrap(w1, WrapOptions{GuardBinary: `/opt/bin/guard-dev`})
	if err != nil || r2.Changed || string(w2) != string(w1) {
		t.Fatalf("renamed binary was double-wrapped: res=%+v err=%v out=%s", r2, err, string(w2))
	}
	// Corrupted wrap argv without "-- <target>" must NOT be treated as wrapped.
	if isAlreadyWrapped("mcp-guard", []string{"wrap", "--server", "fs"}) {
		t.Fatalf("corrupted wrap argv without '-- <cmd>' falsely marked as wrapped")
	}

	// MG-088: comment between two tokens must NOT merge tokens (1/*note*/2 must NOT become 12).
	stripped, err := StripJSONCStrict([]byte(`{"n":1/*note*/2}`))
	if err != nil {
		t.Fatalf("unexpected strip error: %v", err)
	}
	if bytes.Contains(stripped, []byte("12")) {
		t.Fatalf("StripJSONCStrict merged adjacent tokens across block comment: %q", string(stripped))
	}
	// Unterminated block comment must return explicit lexer error.
	if _, err := StripJSONCStrict([]byte(`{"n": 1 /* unterminated`)); err == nil {
		t.Fatalf("expected error on unterminated JSONC block comment")
	}
	// Double commas and leading commas must NOT be silently repaired and must be idempotent.
	for _, malformed := range []string{`,,}`, `[,]`, `{"a":1,,}`, `{"a":,}`} {
		s1, err1 := StripJSONCStrict([]byte(malformed))
		if err1 != nil {
			t.Fatalf("unexpected strip error for %q: %v", malformed, err1)
		}
		if string(s1) != malformed {
			t.Fatalf("malformed JSONC %q was silently altered to %q", malformed, string(s1))
		}
		s2, err2 := StripJSONCStrict(s1)
		if err2 != nil || string(s2) != string(s1) {
			t.Fatalf("StripJSONCStrict not idempotent on %q", malformed)
		}
	}

	// MG-087: UTF-8 BOM preserved across Codex TOML Wrap.
	bomDoc := "\xEF\xBB\xBF[mcp_servers.fs]\ncommand = \"node\"\nargs = [\"a.js\"]\n"
	outTOML, resTOML, err := (tomlCodexAdapter{}).Wrap([]byte(bomDoc), WrapOptions{GuardBinary: "mcp-guard"})
	if err != nil || !resTOML.Changed || !strings.HasPrefix(string(outTOML), "\xEF\xBB\xBF") {
		t.Fatalf("Codex TOML wrap lost UTF-8 BOM: err=%v out=%q", err, string(outTOML))
	}
}

func FuzzJSONCStripAndPatch(f *testing.F) {
	f.Add([]byte(`{"$schema":"https://opencode.ai/config.json",/* c */"mcp":{"x":{"type":"local","command":["node"],},}}`))
	f.Add([]byte(`{"n":1/*note*/2}`))
	f.Add([]byte(`{"a":"/* not a comment */","b":"// url"}`))
	f.Add([]byte(`,,}`))
	f.Add([]byte(`[,]`))
	f.Add([]byte(`{"a":1,,}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			return
		}
		clean1, err := StripJSONCStrict(data)
		if err != nil {
			return
		}
		clean2, err2 := StripJSONCStrict(clean1)
		if err2 != nil {
			t.Fatalf("second StripJSONCStrict failed: %v", err2)
		}
		if !bytes.Equal(clean1, clean2) {
			t.Fatalf("StripJSONCStrict not idempotent")
		}
	})
}

func FuzzCodexTOMLRoundTrip(f *testing.F) {
	f.Add([]byte("[mcp_servers.fs]\ncommand = \"node\"\nargs = [\"app.js\"]\n"))
	f.Add([]byte("\xEF\xBB\xBF# comment\r\n[mcp_servers.\"my.srv\"]\r\ncommand = \"npx\"\r\nargs = [\"-y\", \"pkg@1.0.0\"]\r\n"))
	a := tomlCodexAdapter{}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			return
		}
		wrapped, res, err := a.Wrap(data, WrapOptions{GuardBinary: "mcp-guard"})
		if err != nil {
			if !bytes.Equal(wrapped, data) {
				t.Fatalf("failed Wrap altered input bytes")
			}
			return
		}
		if res.Changed {
			// Re-wrapping must be idempotent.
			wrapped2, res2, err2 := a.Wrap(wrapped, WrapOptions{GuardBinary: "mcp-guard"})
			if err2 != nil || res2.Changed || !bytes.Equal(wrapped2, wrapped) {
				t.Fatalf("Codex Wrap not idempotent: err=%v changed=%v", err2, res2.Changed)
			}
		}
	})
}
