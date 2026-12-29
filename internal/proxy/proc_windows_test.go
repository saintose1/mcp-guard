//go:build windows

package proxy

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestJobAssignmentFallback(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestSupervisorChild$")
	cmd.Env = append(os.Environ(), "GUARD_SUPERVISOR_CHILD=silent")
	var log strings.Builder
	stop, err := startWindowsChild(cmd, func(format string, args ...any) { fmt.Fprintf(&log, format, args...) }, func(uint32) (syscall.Handle, error) { return 0, syscall.ERROR_ACCESS_DENIED })
	if err != nil {
		t.Fatal(err)
	}
	stop()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-time.After(4 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("direct child not stopped")
	case err := <-done:
		if err == nil || !strings.Contains(log.String(), "Job Object assignment failed") {
			t.Fatalf("missing fallback: %v %q", err, log.String())
		}
	}
}
