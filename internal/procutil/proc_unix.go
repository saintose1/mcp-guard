//go:build !windows

package procutil

import (
	"os/exec"
	"syscall"
	"time"
)

// StartProcessTree starts cmd in its own process group so Stop terminates
// both the direct child and any descendant holding inherited stdio pipes.
func StartProcessTree(cmd *exec.Cmd, _ bool, logf func(string, ...any)) (*ProcessHandle, error) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true

	if err := cmd.Start(); err != nil {
		return nil, err
	}
	group := -cmd.Process.Pid
	stop := func() {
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
				if err := syscall.Kill(group, syscall.SIGKILL); err != nil && err != syscall.ESRCH && logf != nil {
					logf("terminate process group: %v", err)
				}
				return
			}
		}
	}
	return &ProcessHandle{
		cmd:    cmd,
		stopFn: stop,
	}, nil
}
