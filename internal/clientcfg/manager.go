package clientcfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

type harnessSpec struct {
	ID           string
	Name         string
	Format       Format
	GlobalPaths  func(home, appData string) []string
	ProjectPaths func(workDir string) []string
}

func allHarnessSpecs() []harnessSpec {
	return []harnessSpec{
		{
			ID:     HarnessAntigravity,
			Name:   "Antigravity",
			Format: FormatJSONMCPServers,
			GlobalPaths: func(home, _ string) []string {
				return []string{filepath.Join(home, ".gemini", "config", "mcp_config.json")}
			},
			ProjectPaths: func(workDir string) []string {
				return []string{filepath.Join(workDir, ".agents", "mcp_config.json")}
			},
		},
		{
			ID:     HarnessCodex,
			Name:   "Codex",
			Format: FormatTOMLCodex,
			GlobalPaths: func(home, _ string) []string {
				return []string{filepath.Join(home, ".codex", "config.toml")}
			},
			ProjectPaths: func(workDir string) []string {
				return []string{filepath.Join(workDir, ".codex", "config.toml")}
			},
		},
		{
			ID:     HarnessOpenCode,
			Name:   "OpenCode",
			Format: FormatJSONCOpenCode,
			GlobalPaths: func(home, appData string) []string {
				paths := []string{
					filepath.Join(home, ".config", "opencode", "opencode.json"),
					filepath.Join(home, ".config", "opencode", "opencode.jsonc"),
				}
				if runtime.GOOS == "windows" && appData != "" {
					paths = append(paths,
						filepath.Join(appData, "opencode", "opencode.json"),
						filepath.Join(appData, "opencode", "opencode.jsonc"),
					)
				}
				return paths
			},
			ProjectPaths: func(workDir string) []string {
				return []string{
					filepath.Join(workDir, "opencode.json"),
					filepath.Join(workDir, "opencode.jsonc"),
					filepath.Join(workDir, ".opencode", "opencode.json"),
					filepath.Join(workDir, ".opencode", "opencode.jsonc"),
				}
			},
		},
		{
			ID:     HarnessClaudeCode,
			Name:   "Claude Code",
			Format: FormatJSONMCPServers,
			GlobalPaths: func(home, _ string) []string {
				return []string{filepath.Join(home, ".claude.json")}
			},
			ProjectPaths: func(workDir string) []string {
				return []string{filepath.Join(workDir, ".mcp.json")}
			},
		},
		{
			ID:     HarnessClaudeDesktop,
			Name:   "Claude Desktop",
			Format: FormatJSONMCPServers,
			GlobalPaths: func(home, appData string) []string {
				switch runtime.GOOS {
				case "windows":
					if appData == "" {
						appData = filepath.Join(home, "AppData", "Roaming")
					}
					return []string{filepath.Join(appData, "Claude", "claude_desktop_config.json")}
				case "darwin":
					return []string{filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")}
				default:
					return []string{filepath.Join(home, ".config", "Claude", "claude_desktop_config.json")}
				}
			},
			ProjectPaths: func(_ string) []string { return nil },
		},
		{
			ID:     HarnessCursor,
			Name:   "Cursor",
			Format: FormatJSONMCPServers,
			GlobalPaths: func(home, _ string) []string {
				return []string{filepath.Join(home, ".cursor", "mcp.json")}
			},
			ProjectPaths: func(workDir string) []string {
				return []string{filepath.Join(workDir, ".cursor", "mcp.json")}
			},
		},
	}
}

func adapterForFormat(f Format) Adapter {
	switch f {
	case FormatTOMLCodex:
		return tomlCodexAdapter{}
	case FormatJSONCOpenCode:
		return jsoncOpenCodeAdapter{}
	default:
		return jsonMCPServersAdapter{}
	}
}

// DetectFormat determines the configuration adapter format from file path and content.
func DetectFormat(path string, raw []byte) Format {
	ext := strings.ToLower(filepath.Ext(path))
	base := strings.ToLower(filepath.Base(path))
	if ext == ".toml" {
		return FormatTOMLCodex
	}
	if ext == ".jsonc" || strings.HasPrefix(base, "opencode.") {
		return FormatJSONCOpenCode
	}
	// Content-based heuristic for custom config paths.
	cleaned := bytes.TrimSpace(StripJSONC(raw))
	if len(cleaned) > 0 && cleaned[0] == '{' {
		var root map[string]any
		if err := json.Unmarshal(cleaned, &root); err == nil {
			if _, hasMCP := root["mcp"]; hasMCP {
				if _, hasStd := root["mcpServers"]; !hasStd {
					return FormatJSONCOpenCode
				}
			}
		}
	}
	return FormatJSONMCPServers
}

func resolveHomeAndAppData() (home, appData string, err error) {
	home, err = os.UserHomeDir()
	if err != nil {
		return "", "", fmt.Errorf("resolve home directory: %w", err)
	}
	appData = os.Getenv("APPDATA")
	if appData == "" && runtime.GOOS == "windows" {
		appData = filepath.Join(home, "AppData", "Roaming")
	}
	return home, appData, nil
}

func normalizeClientID(client string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(client)) {
	case "", "auto", "all":
		return "auto", nil
	case "antigravity", "google-antigravity":
		return HarnessAntigravity, nil
	case "codex", "openai-codex":
		return HarnessCodex, nil
	case "opencode", "open-code":
		return HarnessOpenCode, nil
	case "claude-code", "claudecode":
		return HarnessClaudeCode, nil
	case "claude", "claude-desktop":
		return HarnessClaudeDesktop, nil
	case "cursor":
		return HarnessCursor, nil
	default:
		return "", fmt.Errorf(
			"unknown client %q (expected auto, antigravity, codex, opencode, claude-code, claude, or cursor)",
			client,
		)
	}
}

// DiscoverTargets locates existing global MCP configuration files for the selected harness(es).
func DiscoverTargets(client string) ([]ClientTarget, error) {
	return DiscoverTargetsWithScope(client, false, "")
}

// DiscoverTargetsWithScope locates existing MCP configuration files across global paths
// or, when project is true, project-local paths under workDir (defaulting to os.Getwd()).
func DiscoverTargetsWithScope(client string, project bool, workDir string) ([]ClientTarget, error) {
	norm, err := normalizeClientID(client)
	if err != nil {
		return nil, err
	}
	home, appData, err := resolveHomeAndAppData()
	if err != nil {
		return nil, err
	}
	if project && workDir == "" {
		workDir, err = os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("resolve working directory: %w", err)
		}
	}

	var existing []ClientTarget
	seen := make(map[string]struct{})
	for _, spec := range allHarnessSpecs() {
		if norm != "auto" && spec.ID != norm {
			continue
		}
		var candidates []string
		if project {
			candidates = spec.ProjectPaths(workDir)
		} else {
			candidates = spec.GlobalPaths(home, appData)
		}
		for _, p := range candidates {
			if p == "" {
				continue
			}
			clean := filepath.Clean(p)
			key := strings.ToLower(clean)
			if _, dup := seen[key]; dup {
				continue
			}
			if fi, err := os.Stat(clean); err == nil && !fi.IsDir() {
				seen[key] = struct{}{}
				existing = append(existing, ClientTarget{
					Client: spec.ID,
					Name:   spec.Name,
					Path:   clean,
					Format: spec.Format,
				})
			}
		}
	}
	return existing, nil
}

// DiscoverAllHarnesses inspects all 6 supported AI harnesses (checking global configs and
// optionally project configs under workDir) and returns status for every harness.
func DiscoverAllHarnesses(workDir string, activeServers map[string]bool) []HarnessStatus {
	home, appData, err := resolveHomeAndAppData()
	if err != nil {
		home = ""
	}
	if workDir == "" {
		workDir, _ = os.Getwd()
	}

	specs := allHarnessSpecs()
	out := make([]HarnessStatus, 0, len(specs))

	for _, spec := range specs {
		status := HarnessStatus{
			ID:      spec.ID,
			Name:    spec.Name,
			Format:  spec.Format,
			Servers: []HarnessServerSummary{},
		}

		// Collect candidate paths (global first, then project-local).
		var candidates []string
		if home != "" {
			candidates = append(candidates, spec.GlobalPaths(home, appData)...)
		}
		if workDir != "" {
			candidates = append(candidates, spec.ProjectPaths(workDir)...)
		}

		seenPaths := make(map[string]struct{})
		seenServerNames := make(map[string]struct{})

		for _, p := range candidates {
			if p == "" {
				continue
			}
			clean := filepath.Clean(p)
			pKey := strings.ToLower(clean)
			if _, dup := seenPaths[pKey]; dup {
				continue
			}
			seenPaths[pKey] = struct{}{}

			fi, statErr := os.Stat(clean)
			if statErr != nil || fi.IsDir() {
				continue
			}
			status.Installed = true
			if status.ConfigPath == "" {
				status.ConfigPath = clean
			}

			servers, _, inspectErr := InspectFile(clean, spec.Format)
			if inspectErr != nil {
				continue
			}
			for _, srv := range servers {
				if _, dup := seenServerNames[srv.Name]; dup {
					continue
				}
				seenServerNames[srv.Name] = struct{}{}
				status.TotalServers++
				if srv.Transport == "remote" {
					status.RemoteServers++
				} else if srv.Wrapped {
					status.WrappedServers++
				} else {
					status.UnwrappedServers++
				}
				if activeServers != nil && activeServers[srv.Name] {
					status.ActiveInHub = true
				}
				status.Servers = append(status.Servers, HarnessServerSummary{
					Name:      srv.Name,
					Transport: srv.Transport,
					Wrapped:   srv.Wrapped,
					URL:       srv.URL,
					Command:   srv.Command,
				})
				status.DetailedServers = append(status.DetailedServers, srv)
			}
		}

		// Populate expected primary global path when not installed (helpful in CLI status output).
		if status.ConfigPath == "" && home != "" {
			if gp := spec.GlobalPaths(home, appData); len(gp) > 0 {
				status.ConfigPath = filepath.Clean(gp[0])
			}
		}
		out = append(out, status)
	}
	return out
}

// InspectFile parses an MCP harness configuration file using formatHint or auto-detection.
func InspectFile(path string, formatHint Format) ([]ServerInfo, Format, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("read %s: %w", path, err)
	}
	format := formatHint
	if format == "" {
		format = DetectFormat(path, raw)
	}
	servers, err := adapterForFormat(format).Inspect(raw)
	if err != nil {
		return nil, format, fmt.Errorf("%s: %w", path, err)
	}
	return servers, format, nil
}

// WrapFile safely wraps all stdio servers in a harness config file, saving a timestamped backup.
func WrapFile(target ClientTarget, opts WrapOptions) (*WrapResult, error) {
	raw, err := os.ReadFile(target.Path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", target.Path, err)
	}

	format := target.Format
	if format == "" {
		format = DetectFormat(target.Path, raw)
	}
	adapter := adapterForFormat(format)

	updated, res, err := adapter.Wrap(raw, opts)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", target.Path, err)
	}
	res.Client = target.Client
	res.Name = target.Name
	res.Path = target.Path
	res.Format = format

	if !res.Changed || opts.DryRun {
		return res, nil
	}

	ext := adapter.BackupExt()
	if strings.EqualFold(filepath.Ext(target.Path), ".jsonc") {
		ext = ".jsonc"
	}
	backupPath := fmt.Sprintf("%s.mcp-guard-backup-%s%s", target.Path, time.Now().UTC().Format("20060102-150405"), ext)
	if err := os.WriteFile(backupPath, raw, 0o600); err != nil {
		return nil, fmt.Errorf("create backup %s: %w", backupPath, err)
	}
	res.BackupPath = backupPath

	if err := os.WriteFile(target.Path, updated, 0o600); err != nil {
		return nil, fmt.Errorf("write updated config %s: %w", target.Path, err)
	}
	return res, nil
}

// UnwrapFile restores a harness config from its latest timestamped backup,
// or strips `mcp-guard wrap ... --` prefixes in-place if no backup is found.
func UnwrapFile(target ClientTarget, dryRun bool) (*UnwrapResult, error) {
	res := &UnwrapResult{
		Client: target.Client,
		Name:   target.Name,
		Path:   target.Path,
		Format: target.Format,
	}

	backup, err := findLatestBackup(target.Path)
	if err == nil && backup != "" {
		rawBackup, rerr := os.ReadFile(backup)
		if rerr != nil {
			return nil, fmt.Errorf("read backup %s: %w", backup, rerr)
		}
		res.RestoredFrom = backup
		res.Changed = true
		if !dryRun {
			if werr := os.WriteFile(target.Path, rawBackup, 0o600); werr != nil {
				return nil, fmt.Errorf("restore %s from backup: %w", target.Path, werr)
			}
		}
		return res, nil
	}

	raw, err := os.ReadFile(target.Path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", target.Path, err)
	}
	format := target.Format
	if format == "" {
		format = DetectFormat(target.Path, raw)
	}
	res.Format = format

	updated, unwrapped, changed, err := adapterForFormat(format).UnwrapInPlace(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", target.Path, err)
	}
	res.Unwrapped = unwrapped
	res.Changed = changed

	if changed && !dryRun {
		if err := os.WriteFile(target.Path, updated, 0o600); err != nil {
			return nil, fmt.Errorf("write unwrapped config %s: %w", target.Path, err)
		}
	}
	return res, nil
}

func findLatestBackup(configPath string) (string, error) {
	dir := filepath.Dir(configPath)
	prefix := filepath.Base(configPath) + ".mcp-guard-backup-"
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var backups []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), prefix) {
			continue
		}
		lower := strings.ToLower(e.Name())
		if strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".toml") || strings.HasSuffix(lower, ".jsonc") {
			backups = append(backups, filepath.Join(dir, e.Name()))
		}
	}
	if len(backups) == 0 {
		return "", errors.New("no backup found")
	}
	sort.Strings(backups)
	return backups[len(backups)-1], nil
}

func buildWrapArgs(serverName string, opts WrapOptions, origCmd string, origArgs []string) []string {
	newArgs := []string{"wrap", "--server", serverName}
	if opts.PolicyPath != "" {
		newArgs = append(newArgs, "--policy", opts.PolicyPath)
	}
	if opts.Preset != "" {
		newArgs = append(newArgs, "--preset", opts.Preset)
	}
	if opts.PinMode != "" {
		newArgs = append(newArgs, "--pin-mode", opts.PinMode)
	}
	if opts.Dashboard {
		newArgs = append(newArgs, "--dashboard")
	}
	newArgs = append(newArgs, "--", origCmd)
	newArgs = append(newArgs, origArgs...)
	return newArgs
}

func isAlreadyWrapped(cmd string, args []string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(strings.ReplaceAll(cmd, `\`, "/"))))
	if base != "mcp-guard" && base != "mcp-guard.exe" {
		return false
	}
	return len(args) > 0 && args[0] == "wrap"
}

func extractWrappedTarget(args []string) (cmd string, rest []string, ok bool) {
	for i, a := range args {
		if a == "--" && i+1 < len(args) {
			return args[i+1], append([]string(nil), args[i+2:]...), true
		}
	}
	return "", nil, false
}

func toStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func extractStringMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, val := range m {
		if s, ok := val.(string); ok {
			out[k] = s
		}
	}
	return out
}

func firstNonEmptyString(vals ...any) string {
	for _, v := range vals {
		if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func prettyOrRaw(raw []byte) []byte {
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err == nil {
		buf.WriteByte('\n')
		return buf.Bytes()
	}
	return raw
}

func simpleLineDiff(oldText, newText string) string {
	oldLines := strings.Split(strings.TrimRight(oldText, "\n"), "\n")
	newLines := strings.Split(strings.TrimRight(newText, "\n"), "\n")

	m, n := len(oldLines), len(newLines)
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if oldLines[i] == newLines[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	var sb strings.Builder
	i, j := 0, 0
	for i < m && j < n {
		if oldLines[i] == newLines[j] {
			sb.WriteString("  " + oldLines[i] + "\n")
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			sb.WriteString("- " + oldLines[i] + "\n")
			i++
		} else {
			sb.WriteString("+ " + newLines[j] + "\n")
			j++
		}
	}
	for ; i < m; i++ {
		sb.WriteString("- " + oldLines[i] + "\n")
	}
	for ; j < n; j++ {
		sb.WriteString("+ " + newLines[j] + "\n")
	}
	return sb.String()
}
