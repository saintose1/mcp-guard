package demo

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestRedTeamDemoAllFiveScenarios(t *testing.T) {
	// Build the temporary mcp-guard binary BEFORE overriding HOME/USERPROFILE so `go build`
	// uses the existing Go module/build cache instead of creating read-only 0555 mod-cache
	// directories inside t.TempDir() (which breaks TempDir cleanup on Linux/macOS).
	binName := "mcp-guard-test"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	buildCmd := exec.Command("go", "build", "-o", binPath, "../../cmd/mcp-guard")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build mcp-guard binary failed: %v\n%s", err, string(out))
	}

	// Simulate the fallback home outside the isolated state directory.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	control := filepath.Join(home, ".mcp-guard", "audit.jsonl")
	if err := os.Mkdir(filepath.Dir(control), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(control, []byte("control"), 0600); err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	t.Setenv("MCP_GUARD_HOME", state)
	t.Cleanup(func() {
		if b, err := os.ReadFile(control); err != nil || string(b) != "control" {
			t.Errorf("fallback audit modified: %v", err)
		}
		if _, err := os.Stat(filepath.Join(state, "hub.token")); !os.IsNotExist(err) {
			t.Error("unexpected Hub access")
		}
		if b, err := os.ReadFile(filepath.Join(state, "audit.jsonl")); err != nil || !bytes.Contains(b, []byte("evil-demo")) {
			t.Errorf("missing isolated audit: %v", err)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var reportBuf bytes.Buffer
	results, err := Run(ctx, RunOptions{
		BinaryPath: binPath,
		HubAddr:    "off",
		Dashboard:  false,
		UseColor:   false,
		Out:        &reportBuf,
	})
	if err != nil {
		t.Fatalf("demo.Run failed: %v\nOutput:\n%s", err, reportBuf.String())
	}
	if len(results) != 5 {
		t.Fatalf("expected 5 demo scenarios, got %d", len(results))
	}
	for _, r := range results {
		if !r.Passed {
			t.Errorf("demo scenario #%d (%s) failed: %s\nFull output:\n%s", r.Number, r.Name, r.Detail, reportBuf.String())
		}
	}
}
