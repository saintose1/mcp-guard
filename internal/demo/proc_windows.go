//go:build windows

package demo

import (
	"os/exec"
	"syscall"
)

func configureDemoCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW so tray demo never flashes a console window
	}
}
