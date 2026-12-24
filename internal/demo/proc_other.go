//go:build !windows

package demo

import "os/exec"

func configureDemoCmd(_ *exec.Cmd) {}
