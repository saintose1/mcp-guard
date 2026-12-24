//go:build windows

package notify

import (
	"fmt"
	"os/exec"
	"strings"
	"syscall"
)

type windowsFallbackBackend struct{}

func newDefaultOSBackend() Backend {
	return windowsFallbackBackend{}
}

// Send uses a hidden-window WinForms/Toast invocation ONLY as a fallback when no
// Win32 tray Shell_NotifyIconW backend is attached. Inside `mcp-guard tray` and
// `mcp-guard-tray.exe`, the tray wires its direct pure-Go Shell_NotifyIconW(NIF_INFO)
// backend via Dispatcher.SetBackend so zero child processes are ever spawned.
func (windowsFallbackBackend) Send(n Notification) error {
	title := psEscape(n.Title)
	msg := psEscape(n.Message)
	script := fmt.Sprintf(
		`Add-Type -AssemblyName System.Windows.Forms; $n = New-Object System.Windows.Forms.NotifyIcon; $n.Icon = [System.Drawing.SystemIcons]::Shield; $n.Visible = $true; $n.ShowBalloonTip(5000, '%s', '%s', [System.Windows.Forms.ToolTipIcon]::Warning); Start-Sleep -Milliseconds 300; $n.Dispose()`,
		title, msg,
	)
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	return cmd.Start()
}

func psEscape(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}
