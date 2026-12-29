package autostart

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	AppName       = "MCPGuard"
	LaunchAgentID = "io.mcpguard.tray"
	DesktopFile   = "mcp-guard.desktop"
)

// Status describes the current OS autostart configuration for MCP-Guard.
// Registered indicates an entry exists in the OS autostart store; Valid indicates
// the registered command/executable passed syntax and existence checks (MG-103).
type Status struct {
	Enabled         bool   `json:"enabled"`
	Registered      bool   `json:"registered"`
	Valid           bool   `json:"valid"`
	ValidationError string `json:"validation_error,omitempty"`
	Platform        string `json:"platform"`
	Command         string `json:"command,omitempty"`
	Location        string `json:"location"`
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

// RenderDesktopEntry produces a Freedesktop-compliant XDG autostart `.desktop` entry
// for Linux (~/.config/autostart/), properly escaping all reserved Exec characters
// and field-code percent signs (MG-102).
func RenderDesktopEntry(exePath string, args []string) string {
	execLine, err := formatDesktopExec(exePath, args)
	if err != nil {
		// Fall back to stripping unrepresentable control bytes if called directly without error return.
		cleanExe := stripControlChars(exePath)
		cleanArgs := make([]string, len(args))
		for i, a := range args {
			cleanArgs[i] = stripControlChars(a)
		}
		execLine, _ = formatDesktopExec(cleanExe, cleanArgs)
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

func formatDesktopExec(exePath string, args []string) (string, error) {
	if strings.TrimSpace(exePath) == "" {
		return "", fmt.Errorf("empty executable path")
	}
	all := make([]string, 0, 1+len(args))
	all = append(all, exePath)
	all = append(all, args...)
	parts := make([]string, 0, len(all))
	for _, a := range all {
		if strings.ContainsAny(a, "\x00\r\n") {
			return "", fmt.Errorf("desktop Exec argument contains unrepresentable control character")
		}
		parts = append(parts, quoteDesktopArg(a))
	}
	return strings.Join(parts, " "), nil
}

// quoteDesktopArg implements the Freedesktop Desktop Entry Exec specification:
//  1. Literal '%' is doubled to '%%' so it is never interpreted as a field code.
//  2. Any argument containing reserved Exec characters or empty is double-quoted
//     with '"', '`', '$', and '\' escaped inside quotes.
//  3. String-value level escaping doubles backslashes in the desktop file representation (MG-102).
func quoteDesktopArg(s string) string {
	// Step 1: Escape '%' field codes -> '%%'.
	withPct := strings.ReplaceAll(s, "%", "%%")

	// Reserved characters in Desktop Entry Exec keys per Freedesktop spec:
	// space, tab, newline, ", ', \, >, <, ~, |, &, ;, $, *, ?, #, (, ), `
	const execReserved = " \t\n\"'\\><~|&;$*?#()`"
	needsQuote := withPct == "" || strings.ContainsAny(withPct, execReserved)
	if !needsQuote {
		return withPct
	}

	// Step 2: Inside double quotes, escape '"', '`', '$', and '\' with a backslash.
	// Step 3: Desktop Entry string value parsing interprets '\\' as a single '\', so
	// double backslashes in the serialized value (`\` -> `\\`, `\"` -> `\\"` etc.)
	// while keeping simple paths like "/opt/My Tools/mcp-guard" clean.
	var sb strings.Builder
	sb.WriteByte('"')
	for _, r := range withPct {
		switch r {
		case '\\':
			// Literal backslash requires two levels of escaping in Desktop Entry Exec.
			sb.WriteString(`\\\\`)
		case '"', '`', '$':
			sb.WriteString(`\\`)
			sb.WriteRune(r)
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteByte('"')
	return sb.String()
}

// FormatWindowsCommandLine formats an executable path and optional args for HKCU Run
// following Windows CommandLineToArgvW backslash-and-quote escaping rules (MG-103).
func FormatWindowsCommandLine(exePath string, args []string) string {
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, quoteWindowsArg(exePath, true))
	for _, a := range args {
		parts = append(parts, quoteWindowsArg(a, false))
	}
	return strings.Join(parts, " ")
}

func quoteWindowsArg(s string, forceQuote bool) string {
	if !forceQuote && s != "" && !strings.ContainsAny(s, " \t\"") {
		return s
	}
	var sb strings.Builder
	sb.WriteByte('"')
	backslashes := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' {
			backslashes++
			continue
		}
		if c == '"' {
			// Double all preceding backslashes, then escape the quote.
			for j := 0; j < backslashes*2+1; j++ {
				sb.WriteByte('\\')
			}
			sb.WriteByte('"')
			backslashes = 0
			continue
		}
		for j := 0; j < backslashes; j++ {
			sb.WriteByte('\\')
		}
		backslashes = 0
		sb.WriteByte(c)
	}
	// Double trailing backslashes before the closing quote.
	for j := 0; j < backslashes*2; j++ {
		sb.WriteByte('\\')
	}
	sb.WriteByte('"')
	return sb.String()
}

// parseFirstExecutable extracts the executable path from a Windows/Unix command line
// so GetStatus can verify the registered target actually exists on disk (MG-103).
func parseFirstExecutable(cmdLine string) string {
	s := strings.TrimSpace(cmdLine)
	if s == "" {
		return ""
	}
	if s[0] == '"' {
		var sb strings.Builder
		for i := 1; i < len(s); i++ {
			if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
				if s[i+1] == '"' {
					sb.WriteByte('"')
					i++
					continue
				}
			}
			if s[i] == '"' {
				return sb.String()
			}
			sb.WriteByte(s[i])
		}
		return sb.String()
	}
	if idx := strings.IndexAny(s, " \t"); idx >= 0 {
		return s[:idx]
	}
	return s
}

func validateTargetBinary(exePath string) error {
	if strings.TrimSpace(exePath) == "" {
		return fmt.Errorf("empty autostart executable path")
	}
	fi, err := os.Stat(exePath)
	if err != nil {
		return fmt.Errorf("registered binary not accessible: %w", err)
	}
	if fi.IsDir() {
		return fmt.Errorf("registered path is a directory, not an executable")
	}
	return nil
}

func stripControlChars(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if r == 0 || r == '\r' || r == '\n' {
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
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
