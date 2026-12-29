//go:build !windows

package proxy

import (
	"os/exec"
	"syscall"
	"time"
)

func startChild(cmd *exec.Cmd, logf func(string, ...any)) (func(), error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	group := -cmd.Process.Pid
	return func() {
		// The leader may already be reaped while descendants still hold pipes.
		if err := syscall.Kill(group, syscall.SIGTERM); err == syscall.ESRCH {
			return
		}
		timer := time.NewTimer(250 * time.Millisecond)
		defer timer.Stop()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				if syscall.Kill(group, 0) == syscall.ESRCH {
					return
				}
			case <-timer.C:
				if err := syscall.Kill(group, syscall.SIGKILL); err != nil && err != syscall.ESRCH {
					logf("terminate process group: %v", err)
				}
				return
			}
		}
	}, nil
}
