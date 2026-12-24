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
	// Build a temporary real mcp-guard binary so demo.Run tests the full real CLI wrap pipeline.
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

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var reportBuf bytes.Buffer
	results, err := Run(ctx, RunOptions{
		BinaryPath: binPath,
		HubAddr:    "127.0.0.1:49999", // unused port so standalone/isolated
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
