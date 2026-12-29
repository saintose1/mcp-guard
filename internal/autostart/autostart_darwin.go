//go:build darwin

package autostart

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func plistPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", LaunchAgentID+".plist"), nil
}

// GetStatus reports whether the macOS LaunchAgent plist exists and points to a valid executable (MG-103).
func GetStatus() (Status, error) {
	p, err := plistPath()
	if err != nil {
		return Status{}, err
	}
	st := Status{
		Platform: "darwin",
		Location: p,
	}
	fi, statErr := os.Stat(p)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return st, nil
		}
		return st, fmt.Errorf("stat LaunchAgent plist %s: %w", p, statErr)
	}
	if fi.IsDir() {
		st.ValidationError = "LaunchAgent path is a directory"
		return st, nil
	}
	st.Registered = true
	raw, readErr := os.ReadFile(p)
	if readErr != nil {
		st.ValidationError = readErr.Error()
		return st, nil
	}
	progArgs := extractPlistProgramArguments(raw)
	if len(progArgs) == 0 {
		st.ValidationError = "LaunchAgent plist missing ProgramArguments"
		return st, nil
	}
	st.Command = strings.Join(progArgs, " ")
	if verr := validateTargetBinary(progArgs[0]); verr != nil {
		st.ValidationError = verr.Error()
		return st, nil
	}
	st.Valid = true
	st.Enabled = true
	return st, nil
}

func extractPlistProgramArguments(raw []byte) []string {
	dec := xml.NewDecoder(strings.NewReader(string(raw)))
	sawKey := false
	inArray := false
	var out []string
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil
		}
		switch el := tok.(type) {
		case xml.StartElement:
			switch el.Name.Local {
			case "key":
				var k string
				if dec.DecodeElement(&k, &el) == nil {
					sawKey = (k == "ProgramArguments")
				}
			case "array":
				if sawKey {
					inArray = true
				}
			case "string":
				if inArray {
					var s string
					if dec.DecodeElement(&s, &el) == nil {
						out = append(out, s)
					}
				}
			}
		case xml.EndElement:
			if el.Name.Local == "array" && inArray {
				return out
			}
		}
	}
	return out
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
	return GetStatus()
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
