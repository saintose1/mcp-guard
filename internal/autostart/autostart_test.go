package autostart

import (
	"strings"
	"testing"
)

func TestRenderLaunchAgentPlistAndDesktopEntry(t *testing.T) {
	plist := RenderLaunchAgentPlist("/usr/local/bin/mcp-guard", []string{"tray", "--listen", "127.0.0.1:4040"})
	for _, want := range []string{
		"<?xml version=\"1.0\"",
		"<string>io.mcpguard.tray</string>",
		"<string>/usr/local/bin/mcp-guard</string>",
		"<string>tray</string>",
		"<key>RunAtLoad</key>",
		"<true/>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("LaunchAgent plist missing %q:\n%s", want, plist)
		}
	}

	desktop := RenderDesktopEntry("/opt/My Tools/mcp-guard", []string{"tray"})
	for _, want := range []string{
		"[Desktop Entry]",
		"Type=Application",
		"Name=MCP-Guard",
		`Exec="/opt/My Tools/mcp-guard" tray`,
		"Terminal=false",
		"X-GNOME-Autostart-enabled=true",
	} {
		if !strings.Contains(desktop, want) {
			t.Errorf("XDG desktop entry missing %q:\n%s", want, desktop)
		}
	}

	winCmd := FormatWindowsCommandLine(`C:\Program Files\MCP-Guard\mcp-guard-tray.exe`, nil)
	if winCmd != `"C:\Program Files\MCP-Guard\mcp-guard-tray.exe"` {
		t.Fatalf("unexpected Windows command line: %q", winCmd)
	}
	winFallback := FormatWindowsCommandLine(`D:\MCPfirewall\mcp-guard.exe`, []string{"tray"})
	if winFallback != `"D:\MCPfirewall\mcp-guard.exe" tray` {
		t.Fatalf("unexpected Windows fallback command line: %q", winFallback)
	}
}

func TestGetStatusSafeReadOnly(t *testing.T) {
	st, err := GetStatus()
	if err != nil {
		t.Fatalf("GetStatus returned unexpected error: %v", err)
	}
	if st.Platform == "" || st.Location == "" {
		t.Fatalf("expected non-empty Platform and Location, got %+v", st)
	}
}

func TestDesktopExecEscapingAndWindowsArgQuoting(t *testing.T) {
	// MG-102: reserved chars (&, $, `, %) in XDG Desktop Entry Exec are properly escaped.
	entry := RenderDesktopEntry("/opt/A&B/100%/mcp-guard", []string{"tray"})
	if !strings.Contains(entry, `Exec="/opt/A&B/100%%/mcp-guard" tray`) {
		t.Fatalf("unexpected XDG Exec escaping:\n%s", entry)
	}
	// MG-103: Windows CommandLineToArgvW handles trailing backslashes before quotes accurately.
	cmd := FormatWindowsCommandLine(`C:\Program Files\MCP Guard\mcp-guard.exe`, []string{`--dir`, `C:\My Path\`})
	if cmd != `"C:\Program Files\MCP Guard\mcp-guard.exe" --dir "C:\My Path\\"` {
		t.Fatalf("unexpected Windows command line quoting: %q", cmd)
	}
	if parsed := parseFirstExecutable(cmd); parsed != `C:\Program Files\MCP Guard\mcp-guard.exe` {
		t.Fatalf("parseFirstExecutable got %q", parsed)
	}
}
