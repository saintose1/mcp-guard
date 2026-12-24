//go:build darwin

package autostart

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func plistPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", LaunchAgentID+".plist"), nil
}

// GetStatus reports whether the macOS LaunchAgent plist exists.
func GetStatus() (Status, error) {
	p, err := plistPath()
	if err != nil {
		return Status{}, err
	}
	st := Status{
		Platform: "darwin",
		Location: p,
	}
	if _, err := os.Stat(p); err == nil {
		st.Enabled = true
	}
	return st, nil
}

// Enable writes ~/Library/LaunchAgents/io.mcpguard.tray.plist.
func Enable() (Status, error) {
	exe, args, err := ResolveTrayCommand()
	if err != nil {
		return Status{}, err
	}
	p, err := plistPath()
	if err != nil {
		return Status{}, err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return Status{}, fmt.Errorf("create LaunchAgents dir: %w", err)
	}
	content := RenderLaunchAgentPlist(exe, args)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		return Status{}, fmt.Errorf("write LaunchAgent plist: %w", err)
	}
	return Status{
		Enabled:  true,
		Platform: "darwin",
		Command:  exe + " tray",
		Location: p,
	}, nil
}

// Disable removes the macOS LaunchAgent plist.
func Disable() (Status, error) {
	p, err := plistPath()
	if err != nil {
		return Status{}, err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Status{}, err
	}
	return GetStatus()
}
