//go:build windows

package notify

import (
	"context"
	"os"
	"os/exec"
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
// Title and body are passed via environment variables (zero script interpolation)
// and executed on the bounded helper worker so every process is reaped (MG-060, MG-099).
func (windowsFallbackBackend) Send(n Notification) error {
	title := sanitizeNotifyText(n.Title)
	msg := sanitizeNotifyText(n.Message)
	const script = `Add-Type -AssemblyName System.Windows.Forms; $n = New-Object System.Windows.Forms.NotifyIcon; $n.Icon = [System.Drawing.SystemIcons]::Shield; $n.Visible = $true; $n.ShowBalloonTip(5000, $env:MCP_GUARD_NOTIFY_TITLE, $env:MCP_GUARD_NOTIFY_MSG, [System.Windows.Forms.ToolTipIcon]::Warning); Start-Sleep -Milliseconds 300; $n.Dispose()`
	return defaultHelperRunner.Enqueue(func(ctx context.Context) *exec.Cmd {
		cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
		cmd.Env = append(os.Environ(),
			"MCP_GUARD_NOTIFY_TITLE="+title,
			"MCP_GUARD_NOTIFY_MSG="+msg,
		)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: 0x08000000, // CREATE_NO_WINDOW
		}
		return cmd
	})
}
