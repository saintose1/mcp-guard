//go:build !windows

package tray

import "os/exec"

func hideWindowIfNeeded(_ *exec.Cmd) {}
