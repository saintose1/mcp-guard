package autostart

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	AppName        = "MCPGuard"
	LaunchAgentID  = "io.mcpguard.tray"
	DesktopFile    = "mcp-guard.desktop"
)

// Status describes the current OS autostart configuration for MCP-Guard.
type Status struct {
	Enabled  bool   `json:"enabled"`
	Platform string `json:"platform"`
	Command  string `json:"command,omitempty"`
	Location string `json:"location"`
}

// ResolveTrayCommand determines the best binary and arguments for OS autostart.
// On Windows it prefers `mcp-guard-tray.exe` in the same directory as the running
// binary (GUI subsystem, zero console window) and falls back to `<exe> tray`.
func ResolveTrayCommand() (exePath string, args []string, err error) {
	exe, err := os.Executable()
	if err != nil {
		return "", nil, fmt.Errorf("locate executable: %w", err)
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		return "", nil, err
	}

	if runtime.GOOS == "windows" {
		base := strings.ToLower(filepath.Base(exe))
		if base == "mcp-guard-tray.exe" {
			return exe, nil, nil
		}
		sibling := filepath.Join(filepath.Dir(exe), "mcp-guard-tray.exe")
		if fi, statErr := os.Stat(sibling); statErr == nil && !fi.IsDir() {
			return sibling, nil, nil
		}
		return exe, []string{"tray"}, nil
	}

	return exe, []string{"tray"}, nil
}

// RenderLaunchAgentPlist produces a valid macOS LaunchAgent property list for ~/Library/LaunchAgents.
func RenderLaunchAgentPlist(exePath string, args []string) string {
	allArgs := append([]string{exePath}, args...)
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	sb.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	sb.WriteString(`<plist version="1.0">` + "\n")
	sb.WriteString(`<dict>` + "\n")
	sb.WriteString("  <key>Label</key>\n")
	sb.WriteString("  <string>" + LaunchAgentID + "</string>\n")
	sb.WriteString("  <key>ProgramArguments</key>\n")
	sb.WriteString("  <array>\n")
	for _, a := range allArgs {
		sb.WriteString("    <string>" + xmlEscape(a) + "</string>\n")
	}
	sb.WriteString("  </array>\n")
	sb.WriteString("  <key>RunAtLoad</key>\n")
	sb.WriteString("  <true/>\n")
	sb.WriteString("  <key>KeepAlive</key>\n")
	sb.WriteString("  <false/>\n")
	sb.WriteString("</dict>\n")
	sb.WriteString("</plist>\n")
	return sb.String()
}

// RenderDesktopEntry produces an XDG autostart `.desktop` entry for Linux (~/.config/autostart/).
func RenderDesktopEntry(exePath string, args []string) string {
	execLine := quoteDesktopArg(exePath)
	for _, a := range args {
		execLine += " " + quoteDesktopArg(a)
	}
	var sb strings.Builder
	sb.WriteString("[Desktop Entry]\n")
	sb.WriteString("Type=Application\n")
	sb.WriteString("Name=MCP-Guard\n")
	sb.WriteString("Comment=Local Zero-Trust MCP Firewall & Security Console\n")
	sb.WriteString("Exec=" + execLine + "\n")
	sb.WriteString("Terminal=false\n")
	sb.WriteString("X-GNOME-Autostart-enabled=true\n")
	return sb.String()
}

// FormatWindowsCommandLine formats an executable path and optional args for HKCU Run.
func FormatWindowsCommandLine(exePath string, args []string) string {
	parts := []string{`"` + strings.ReplaceAll(exePath, `"`, `\"`) + `"`}
	for _, a := range args {
		if strings.ContainsAny(a, " \t\"") {
			parts = append(parts, `"`+strings.ReplaceAll(a, `"`, `\"`)+`"`)
		} else {
			parts = append(parts, a)
		}
	}
	return strings.Join(parts, " ")
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}

func quoteDesktopArg(s string) string {
	if strings.ContainsAny(s, " \t\"'\\") {
		escaped := strings.ReplaceAll(s, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		return `"` + escaped + `"`
	}
	return s
}
