//go:build windows

package proxy

import (
	"os/exec"
)

func configureChildProc(cmd *exec.Cmd) {
	// Default process attributes on Windows keep inherited stderr and pipes clean.
}

func terminateChildProc(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}
