package pinning

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/saintose1/mcp-guard/internal/protocol"
)

func TestPinKeyInjectivityAndVerifyBatch(t *testing.T) {
	// MG-072: ("a::b", "c") and ("a", "b::c") must NEVER collide!
	if pinKey("a::b", "c") == pinKey("a", "b::c") {
		t.Fatalf("pinKey collision: %q", pinKey("a::b", "c"))
	}
	if pinKey("a", "b") != "a::b" {
		t.Fatalf("expected standard backward-compatible key 'a::b', got %q", pinKey("a", "b"))
	}

	// MG-073: VerifyBatch handles 100 tools cleanly in a single lockfile commit.
	path := filepath.Join(t.TempDir(), "pins.json")
	st, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	tools := make([]protocol.Tool, 100)
	for i := range tools {
		tools[i] = protocol.Tool{
			Name:        fmt.Sprintf("tool_%03d", i),
			Description: "Safe tool",
			InputSchema: json.RawMessage(`{"type":"object"}`),
		}
	}
	res1, changed1, err := st.VerifyBatch("srv::one", tools, "tofu")
	if err != nil || !changed1 || len(res1) != 100 {
		t.Fatalf("VerifyBatch first pass failed: len=%d changed=%v err=%v", len(res1), changed1, err)
	}
	// Second pass with identical tools should not report state changes.
	res2, changed2, err := st.VerifyBatch("srv::one", tools, "tofu")
	if err != nil || changed2 || len(res2) != 100 {
		t.Fatalf("VerifyBatch repeat pass failed: len=%d changed=%v err=%v", len(res2), changed2, err)
	}
	// Reload from disk to verify v2 key persistence and strict validation.
	reloaded, err := NewStore(path)
	if err != nil {
		t.Fatalf("reload after VerifyBatch with '::' server name failed: %v", err)
	}
	if len(reloaded.List()) != 100 {
		t.Fatalf("expected 100 persisted records, got %d", len(reloaded.List()))
	}
}

func FuzzToolSnapshot(f *testing.F) {
	f.Add([]byte(`{"type":"object","properties":{"b":{"type":"string"},"a":{"type":"number","default":9223372036854775808}}}`),
		[]byte(`{"type":"object","properties":{"a":{"default":9223372036854775808,"type":"number"},"b":{"type":"string"}}}`))
	f.Fuzz(func(t *testing.T, s1, s2 []byte) {
		if len(s1) > 4096 || len(s2) > 4096 {
			return
		}
		h1, _, err1 := ComputeHash(protocol.Tool{Name: "t", InputSchema: s1})
		h2, _, err2 := ComputeHash(protocol.Tool{Name: "t", InputSchema: s1})
		if err1 == nil && err2 == nil && h1 != h2 {
			t.Fatalf("non-deterministic hash: %s vs %s", h1, h2)
		}
		_, _, _ = ComputeHash(protocol.Tool{Name: "t", InputSchema: s2, OutputSchema: s1})
	})
}
