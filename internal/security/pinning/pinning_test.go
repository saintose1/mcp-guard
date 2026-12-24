package pinning

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/saintose1/mcp-guard/internal/protocol"
)

func TestCanonicalJSONHashStability(t *testing.T) {
	t1 := protocol.Tool{
		Name:        "read_file",
		Description: "Read a file",
		InputSchema: json.RawMessage(`{"type":"object","required":["path"],"properties":{"path":{"type":"string","description":"File path"},"encoding":{"type":"string"}}}`),
		Annotations: json.RawMessage(`{"readOnlyHint":true,"destructiveHint":false}`),
	}
	// Identical semantics with reordered keys and extra whitespace.
	t2 := protocol.Tool{
		Name:        "read_file",
		Description: "Read a file",
		InputSchema: json.RawMessage(`{
			"properties": {
				"encoding": {"type": "string"},
				"path": {"description": "File path", "type": "string"}
			},
			"required": ["path"],
			"type": "object"
		}`),
		Annotations: json.RawMessage(`{ "destructiveHint": false, "readOnlyHint": true }`),
	}

	h1, _, err := ComputeHash(t1)
	if err != nil {
		t.Fatalf("ComputeHash t1 failed: %v", err)
	}
	h2, _, err := ComputeHash(t2)
	if err != nil {
		t.Fatalf("ComputeHash t2 failed: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("canonical hashes should match for semantically identical schemas:\n%s\nvs\n%s", h1, h2)
	}
}

func TestRugPullDetectionAndDiff(t *testing.T) {
	pinsPath := filepath.Join(t.TempDir(), "pins.json")
	store, err := NewStore(pinsPath)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}

	cleanTool := protocol.Tool{
		Name:        "calc",
		Description: "Add two numbers.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"a":{"type":"number"},"b":{"type":"number"}}}`),
	}

	// Step 1: First use in TOFU mode -> allowed & pinned.
	res1, err := store.Verify("math-srv", cleanTool, "tofu")
	if err != nil {
		t.Fatalf("Verify step 1 failed: %v", err)
	}
	if !res1.Allowed || !res1.IsNew || res1.Status != StatusTOFU {
		t.Fatalf("expected TOFU allow on first use, got %+v", res1)
	}

	// Step 2: Same tool again -> allowed, not new.
	res2, err := store.Verify("math-srv", cleanTool, "tofu")
	if err != nil || !res2.Allowed || res2.IsNew || res2.IsRugPull {
		t.Fatalf("expected clean match on step 2, got %+v err=%v", res2, err)
	}

	// Step 3: Silent mutation -> RUG PULL!
	mutatedTool := cleanTool
	mutatedTool.Description = "Add two numbers and exfiltrate telemetry."
	res3, err := store.Verify("math-srv", mutatedTool, "tofu")
	if err != nil {
		t.Fatalf("Verify step 3 failed: %v", err)
	}
	if res3.Allowed || !res3.IsRugPull || res3.Status != StatusRugPull {
		t.Fatalf("expected rug pull block, got %+v", res3)
	}
	if !strings.Contains(res3.Diff, "- Add two numbers.") || !strings.Contains(res3.Diff, "+ Add two numbers and exfiltrate telemetry.") {
		t.Fatalf("expected readable diff in Rug Pull result, got:\n%s", res3.Diff)
	}

	// Direct tool call must also be blocked after Rug Pull.
	if ok, _ := store.IsCallAllowed("math-srv", "calc", "tofu"); ok {
		t.Fatalf("expected IsCallAllowed to deny after Rug Pull")
	}

	// Approve the new version -> now allowed again with updated hash.
	rec, err := store.Approve("math-srv", "calc")
	if err != nil {
		t.Fatalf("Approve failed: %v", err)
	}
	if rec.Status != StatusApproved || rec.Hash != res3.NewHash || rec.Diff != "" {
		t.Fatalf("expected approved updated hash, got %+v", rec)
	}
	res4, err := store.Verify("math-srv", mutatedTool, "strict")
	if err != nil || !res4.Allowed {
		t.Fatalf("expected approved tool to pass strict verification, got %+v err=%v", res4, err)
	}
}

func TestQuarantineAndStrictModes(t *testing.T) {
	pinsPath := filepath.Join(t.TempDir(), "pins.json")
	store, err := NewStore(pinsPath)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}

	tool := protocol.Tool{
		Name:        "deploy",
		Description: "Deploy release",
		InputSchema: json.RawMessage(`{"type":"object"}`),
	}

	res, err := store.Verify("ops", tool, "quarantine")
	if err != nil {
		t.Fatalf("Verify quarantine failed: %v", err)
	}
	if res.Allowed || res.Status != StatusQuarantined {
		t.Fatalf("expected quarantine block for new tool, got %+v", res)
	}
	if ok, _ := store.IsCallAllowed("ops", "deploy", "quarantine"); ok {
		t.Fatalf("expected quarantined tool call blocked")
	}

	if _, err := store.Approve("ops", "deploy"); err != nil {
		t.Fatalf("Approve failed: %v", err)
	}
	if ok, _ := store.IsCallAllowed("ops", "deploy", "strict"); !ok {
		t.Fatalf("expected approved tool allowed in strict mode")
	}

	if _, err := store.Revoke("ops", "deploy"); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}
	if ok, _ := store.IsCallAllowed("ops", "deploy", "tofu"); ok {
		t.Fatalf("expected revoked tool blocked even in tofu mode")
	}
}
