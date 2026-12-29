package clientcfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/filetxn"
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

// SanitizeRemoteURL strips embedded credentials, query strings, and fragments
// so remote endpoints can be displayed safely in status/API/scan outputs (MG-055).
func SanitizeRemoteURL(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<invalid-url>"
	}
	sanitized := url.URL{
		Scheme: strings.ToLower(u.Scheme),
		Host:   u.Host,
		Path:   u.Path,
	}
	return sanitized.String()
}

// DiscoverAllHarnesses inspects all 6 supported AI harnesses (checking global configs and
// optionally project configs under workDir) and returns status for every harness.
func DiscoverAllHarnesses(workDir string, activeServers map[string]bool) []HarnessStatus {
	return DiscoverAllHarnessesWithObserved(workDir, activeServers, nil)
}

// DiscoverAllHarnessesWithObserved inspects all 6 supported AI harnesses, separating
// confirmed live Hub servers from historically observed servers (MG-050).
// Project-local server definitions override global definitions of the same name, and
// every ServerInfo carries its exact ConfigPath and Scope provenance.
func DiscoverAllHarnessesWithObserved(workDir string, liveServers, recentlyObserved map[string]bool) []HarnessStatus {
	home, appData, err := resolveHomeAndAppData()
	if err != nil {
		home = ""
	}
	if workDir == "" {
		workDir, _ = os.Getwd()
	}

	type scopedCandidate struct {
		path  string
		scope string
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

		// Collect candidate paths: global first, then project-local so project overrides global.
		var candidates []scopedCandidate
		if home != "" {
			for _, p := range spec.GlobalPaths(home, appData) {
				candidates = append(candidates, scopedCandidate{path: p, scope: "global"})
			}
		}
		if workDir != "" {
			for _, p := range spec.ProjectPaths(workDir) {
				candidates = append(candidates, scopedCandidate{path: p, scope: "project"})
			}
		}

		seenPaths := make(map[string]struct{})
		effectiveByName := make(map[string]ServerInfo)
		serverOrder := make([]string, 0)

		for _, cand := range candidates {
			if cand.path == "" {
				continue
			}
			clean := filepath.Clean(cand.path)
			pKey := strings.ToLower(clean)
			if _, dup := seenPaths[pKey]; dup {
				continue
			}
			seenPaths[pKey] = struct{}{}

			fi, statErr := os.Stat(clean)
			if statErr != nil {
				if !errors.Is(statErr, os.ErrNotExist) {
					status.Errors = append(status.Errors, fmt.Sprintf("%s: %v", clean, statErr))
				}
				continue
			}
			if fi.IsDir() {
				continue
			}

			servers, _, inspectErr := InspectFile(clean, spec.Format)
			if inspectErr != nil {
				status.Errors = append(status.Errors, inspectErr.Error())
				continue
			}

			status.Installed = true
			status.ScannedSources++
			status.ConfigPaths = append(status.ConfigPaths, clean)
			if status.ConfigPath == "" {
				status.ConfigPath = clean
			}

			for _, srv := range servers {
				srv.ConfigPath = clean
				srv.Scope = cand.scope
				if prev, exists := effectiveByName[srv.Name]; !exists {
					serverOrder = append(serverOrder, srv.Name)
					effectiveByName[srv.Name] = srv
				} else if cand.scope == "project" || prev.Scope == cand.scope {
					// Project scope explicitly overrides global scope for the same server name.
					effectiveByName[srv.Name] = srv
				}
			}
		}

		for _, name := range serverOrder {
			srv := effectiveByName[name]
			status.TotalServers++
			if srv.Transport == "remote" {
				status.RemoteServers++
			} else if srv.Wrapped {
				status.WrappedServers++
			} else {
				status.UnwrappedServers++
			}
			if liveServers != nil && liveServers[srv.Name] {
				status.ActiveInHub = true
			}
			if recentlyObserved != nil && recentlyObserved[srv.Name] {
				status.RecentlyObserved = true
			}
			cmdDisplay := ""
			if strings.TrimSpace(srv.Command) != "" {
				cmdDisplay = filepath.Base(strings.ReplaceAll(srv.Command, `\`, "/"))
			}
			status.Servers = append(status.Servers, HarnessServerSummary{
				Name:       srv.Name,
				Transport:  srv.Transport,
				Wrapped:    srv.Wrapped,
				URL:        SanitizeRemoteURL(srv.URL),
				Command:    cmdDisplay,
				ConfigPath: srv.ConfigPath,
				Scope:      srv.Scope,
			})
			status.DetailedServers = append(status.DetailedServers, srv)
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
	if opts.PolicyPath != "" {
		path, err := filepath.Abs(config.ExpandPath(opts.PolicyPath))
		if err != nil {
			return nil, err
		}
		opts.PolicyPath = path
	}
	cfg, err := config.Load(opts.PolicyPath, opts.Preset)
	if err != nil {
		return nil, err
	}
	if opts.PinMode != "" {
		cfg.Pinning.Mode = strings.ToLower(strings.TrimSpace(opts.PinMode))
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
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
		return &WrapResult{Path: target.Path, Format: format}, fmt.Errorf("%s: %w", target.Path, err)
	}
	res.Client = target.Client
	res.Name = target.Name
	res.Path = target.Path
	res.Format = format

	if !res.Changed || opts.DryRun {
		return res, nil
	}

	res.BackupPath, err = commitConfig(target.Path, format, raw, updated)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// UnwrapFile removes only wrappers in the current document.
func UnwrapFile(target ClientTarget, dryRun bool) (*UnwrapResult, error) {
	res := &UnwrapResult{
		Client: target.Client,
		Name:   target.Name,
		Path:   target.Path,
		Format: target.Format,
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
		if _, err := commitConfig(target.Path, format, raw, updated); err != nil {
			return nil, fmt.Errorf("write unwrapped config %s: %w", target.Path, err)
		}
	}
	return res, nil
}

func RestoreBackup(path, backup string, dryRun bool) (string, error) {
	if !strings.HasPrefix(filepath.Base(backup), filepath.Base(path)+".mcp-guard-backup-") {
		return "", errors.New("backup does not match config name")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(backup)
	if err != nil {
		return "", err
	}
	format := DetectFormat(path, raw)
	if len(bytes.TrimSpace(data)) == 0 {
		return "", errors.New("empty backup")
	}
	if _, err := adapterForFormat(format).Inspect(data); err != nil {
		return "", err
	}
	if dryRun {
		return "", nil
	}
	return commitConfig(path, format, raw, data)
}

func commitConfig(path string, format Format, raw, updated []byte) (string, error) {
	lock, err := filetxn.Lock(path)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	check := func() error {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("config must be a regular file")
		}
		current, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(raw, current) {
			return fmt.Errorf("config changed during edit: %s", path)
		}
		return nil
	}
	if err := check(); err != nil {
		return "", err
	}
	ext := adapterForFormat(format).BackupExt()
	if strings.EqualFold(filepath.Ext(path), ".jsonc") {
		ext = ".jsonc"
	}
	pattern := filepath.Base(path) + ".mcp-guard-backup-" + time.Now().UTC().Format("20060102-150405") + "-*" + ext
	f, err := filetxn.CreatePrivate(filepath.Dir(path), pattern)
	if err != nil {
		return "", err
	}
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(f.Name())
		return "", fmt.Errorf("save backup: %w", err)
	}
	err = filetxn.Write(path, func(w io.Writer) error {
		if _, err := w.Write(updated); err != nil {
			return err
		}
		return check()
	})
	return f.Name(), err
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
	return isAlreadyWrappedWithBinary(cmd, args, "")
}

// isAlreadyWrappedWithBinary verifies both the wrapper binary identity (supporting renamed
// binaries via guardBin in addition to mcp-guard/mcp-guard.exe) AND the complete wrap
// command grammar (`wrap [known-flags...] -- <target> ...`) (MG-113).
func isAlreadyWrappedWithBinary(cmd string, args []string, guardBin string) bool {
	if !matchesGuardBinary(cmd, guardBin) {
		return false
	}
	return hasValidWrapGrammar(args)
}

func matchesGuardBinary(cmd, guardBin string) bool {
	normCmd := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(cmd, `\`, "/")))
	if normCmd == "" {
		return false
	}
	base := filepath.Base(normCmd)
	if base == "mcp-guard" || base == "mcp-guard.exe" {
		return true
	}
	if guardBin != "" {
		normGuard := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(guardBin, `\`, "/")))
		if normGuard != "" && (normCmd == normGuard || base == filepath.Base(normGuard)) {
			return true
		}
	}
	return false
}

func hasValidWrapGrammar(args []string) bool {
	if len(args) < 3 || args[0] != "wrap" {
		return false
	}
	for i := 1; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return i+1 < len(args) && strings.TrimSpace(args[i+1]) != ""
		}
		if !strings.HasPrefix(a, "-") {
			return false
		}
		// Known value-taking flags of `mcp-guard wrap`
		switch a {
		case "--server", "-server", "--policy", "-policy", "--preset", "-preset",
			"--pin-mode", "-pin-mode", "--pins", "-pins", "--hub", "-hub":
			i++
			if i >= len(args) {
				return false
			}
		case "--dashboard", "-dashboard":
		default:
			if strings.Contains(a, "=") {
				continue
			}
			return false
		}
	}
	return false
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

// Summarize only the operation. Neither arguments nor environment enter the diff.
func wrapSummary(names []string) string {
	return fmt.Sprintf("Added mcp-guard wrap to %d stdio server(s)", len(names))
}
