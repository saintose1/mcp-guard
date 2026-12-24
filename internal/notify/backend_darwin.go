//go:build darwin

package notify

import (
	"fmt"
	"os/exec"
	"strings"
)

type darwinBackend struct{}

func newDefaultOSBackend() Backend {
	return darwinBackend{}
}

func (darwinBackend) Send(n Notification) error {
	script := fmt.Sprintf(`display notification %s with title %s`, appleScriptQuote(n.Message), appleScriptQuote(n.Title))
	return exec.Command("osascript", "-e", script).Start()
}

func appleScriptQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}
