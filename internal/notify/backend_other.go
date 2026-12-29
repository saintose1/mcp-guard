//go:build !windows && !darwin

package notify

import (
	"context"
	"os/exec"
)

type linuxBackend struct{}

func newDefaultOSBackend() Backend {
	return linuxBackend{}
}

// Send passes "--" before title/body to prevent flag injection and reaps notify-send
// via the bounded worker with a timeout (MG-060, MG-099).
func (linuxBackend) Send(n Notification) error {
	path, err := exec.LookPath("notify-send")
	if err != nil {
		// Graceful no-op when libnotify / notify-send is not installed.
		return nil
	}
	urgency := "normal"
	if n.Level == LevelError {
		urgency = "critical"
	}
	title := sanitizeNotifyText(n.Title)
	msg := sanitizeNotifyText(n.Message)
	return defaultHelperRunner.Enqueue(func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, path, "-a", "MCP-Guard", "-u", urgency, "--", title, msg)
	})
}
