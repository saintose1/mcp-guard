//go:build !windows && !darwin

package autostart

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func desktopPath() (string, error) {
	// Per XDG Base Directory Specification, ignore relative XDG_CONFIG_HOME paths (MG-102).
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(xdg, "autostart", DesktopFile), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "autostart", DesktopFile), nil
}

// GetStatus checks whether the XDG autostart desktop entry exists and references
// a valid existing executable (MG-103).
func GetStatus() (Status, error) {
	p, err := desktopPath()
	if err != nil {
		return Status{}, err
	}
	st := Status{
		Platform: "linux",
		Location: p,
	}
	fi, statErr := os.Stat(p)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return st, nil
		}
		return st, fmt.Errorf("stat desktop entry %s: %w", p, statErr)
	}
	if fi.IsDir() {
		st.ValidationError = "autostart path is a directory"
		return st, nil
	}
	st.Registered = true
	raw, readErr := os.ReadFile(p)
	if readErr != nil {
		st.ValidationError = readErr.Error()
		return st, nil
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Exec=") {
			st.Command = strings.TrimSpace(strings.TrimPrefix(trimmed, "Exec="))
			break
		}
	}
	if st.Command == "" {
		st.ValidationError = "desktop entry missing Exec line"
		return st, nil
	}
	exePath := parseFirstExecutable(st.Command)
	if verr := validateTargetBinary(exePath); verr != nil {
		st.ValidationError = verr.Error()
		return st, nil
	}
	st.Valid = true
	st.Enabled = true
	return st, nil
}

// Enable writes ~/.config/autostart/mcp-guard.desktop.
func Enable() (Status, error) {
	exe, args, err := ResolveTrayCommand()
	if err != nil {
		return Status{}, err
	}
	if _, err := formatDesktopExec(exe, args); err != nil {
		return Status{}, err
	}
	p, err := desktopPath()
	if err != nil {
		return Status{}, err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return Status{}, fmt.Errorf("create autostart dir: %w", err)
	}
	content := RenderDesktopEntry(exe, args)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		return Status{}, fmt.Errorf("write desktop entry: %w", err)
	}
	return GetStatus()
}

// Disable removes ~/.config/autostart/mcp-guard.desktop.
func Disable() (Status, error) {
	p, err := desktopPath()
	if err != nil {
		return Status{}, err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Status{}, err
	}
	return GetStatus()
}
