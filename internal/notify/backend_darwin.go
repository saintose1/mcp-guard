//go:build darwin

package notify

import (
	"context"
	"os/exec"
)

type darwinBackend struct{}

func newDefaultOSBackend() Backend {
	return darwinBackend{}
}

// Send passes message and title through argv rather than interpolating user/tool
// strings into AppleScript source, and reaps osascript via the bounded worker (MG-060, MG-099).
func (darwinBackend) Send(n Notification) error {
	msg := sanitizeNotifyText(n.Message)
	title := sanitizeNotifyText(n.Title)
	return defaultHelperRunner.Enqueue(func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(
			ctx,
			"osascript",
			"-e", "on run argv",
			"-e", "display notification (item 1 of argv) with title (item 2 of argv)",
			"-e", "end run",
			"--", msg, title,
		)
	})
}
