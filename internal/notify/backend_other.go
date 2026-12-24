//go:build !windows && !darwin

package notify

import "os/exec"

type linuxBackend struct{}

func newDefaultOSBackend() Backend {
	return linuxBackend{}
}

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
	return exec.Command(path, "-a", "MCP-Guard", "-u", urgency, n.Title, n.Message).Start()
}
