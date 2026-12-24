//go:build !windows && !darwin

package autostart

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func desktopPath() (string, error) {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "autostart", DesktopFile), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "autostart", DesktopFile), nil
}

// GetStatus reports whether the XDG autostart desktop entry exists.
func GetStatus() (Status, error) {
	p, err := desktopPath()
	if err != nil {
		return Status{}, err
	}
	st := Status{
		Platform: "linux",
		Location: p,
	}
	if _, err := os.Stat(p); err == nil {
		st.Enabled = true
	}
	return st, nil
}

// Enable writes ~/.config/autostart/mcp-guard.desktop.
func Enable() (Status, error) {
	exe, args, err := ResolveTrayCommand()
	if err != nil {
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
	return Status{
		Enabled:  true,
		Platform: "linux",
		Command:  exe + " tray",
		Location: p,
	}, nil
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
