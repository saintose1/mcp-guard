package policy

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unicode"

	"github.com/saintose1/mcp-guard/internal/config"
)

// Violation describes a triggered security guard condition.
type Violation struct {
	Category string // filesystem | shell | sql | network | ratelimit | policy
	Rule     string
	Severity string // medium | high | critical
	Reason   string
	Action   config.Action
}

var pathArgKeys = map[string]struct{}{
	"path": {}, "file": {}, "filepath": {}, "file_path": {}, "filename": {},
	"file_name": {}, "dir": {}, "directory": {}, "folder": {}, "target": {},
	"src": {}, "source": {}, "dst": {}, "dest": {}, "destination": {},
	"uri": {}, "root": {}, "cwd": {}, "workdir": {}, "working_directory": {},
	"location": {}, "output": {}, "output_path": {}, "input": {}, "input_path": {},
}

var urlArgKeys = map[string]struct{}{
	"url": {}, "uri": {}, "endpoint": {}, "host": {}, "hostname": {},
	"domain": {}, "webhook": {}, "callback": {}, "target_url": {}, "base_url": {},
}

var shellArgKeys = map[string]struct{}{
	"command": {}, "cmd": {}, "script": {}, "shell": {}, "bash": {}, "sh": {},
	"exec": {}, "exec_command": {}, "run": {}, "args": {}, "argv": {},
	"arguments": {}, "command_line": {}, "cmdline": {}, "program": {}, "code": {},
}

var sqlArgKeys = map[string]struct{}{
	"sql": {}, "query": {}, "statement": {}, "statements": {}, "ddl": {}, "dml": {},
	"sql_query": {}, "raw_sql": {}, "db_query": {}, "execute_sql": {},
}

var proseArgKeys = map[string]struct{}{
	"message": {}, "commit_message": {}, "body": {}, "description": {},
	"comment": {}, "comments": {}, "note": {}, "notes": {}, "title": {},
	"summary": {}, "doc": {}, "docs": {}, "documentation": {}, "markdown": {},
	"readme": {}, "subject": {}, "content": {}, "text": {},
}

// CheckFilesystem inspects tool arguments and resource URIs against path traversal,
// denied paths, symlink escapes, and allowed path boundaries.
// Unresolvable paths (permission errors, symlink loops, unmounted roots) fail closed (MG-035).
func CheckFilesystem(cfg config.FilesystemConfig, args map[string]any, resourceURI string) *Violation {
	if !cfg.Enabled {
		return nil
	}
	action := cfg.Action
	if action == "" {
		action = config.ActionDeny
	}

	candidates := collectPathCandidates(args, resourceURI)
	if len(candidates) == 0 {
		return nil
	}

	// Per-decision symlink ancestor memo eliminates redundant EvalSymlinks syscalls
	// across denied/allowed patterns without persisting symlink targets across calls (MG-095).
	var memo map[string]string
	if cfg.ResolveSymlink {
		memo = make(map[string]string, 16)
	}

	for _, cand := range candidates {
		// 1. Check raw & URL-decoded path traversal sequences.
		if cfg.BlockTraversal && HasTraversalSequence(cand) {
			return &Violation{
				Category: "filesystem",
				Rule:     "FS_PATH_TRAVERSAL",
				Severity: "critical",
				Reason:   fmt.Sprintf("Path traversal blocked in %q", cand),
				Action:   action,
			}
		}

		decoded, _ := DecodePathIteratively(cand)
		stripped := stripFileScheme(strings.TrimSpace(decoded))

		// 2a. Check denied paths against raw stripped form first so protected POSIX/tilde/Windows
		// patterns trigger FS_DENIED_PATH even on foreign hosts or missing volumes.
		for _, deniedPattern := range cfg.DeniedPaths {
			if matchesDeniedPathRaw(stripped, deniedPattern) {
				return &Violation{
					Category: "filesystem",
					Rule:     "FS_DENIED_PATH",
					Severity: "critical",
					Reason:   fmt.Sprintf("Access to protected path %q blocked by rule %q", cand, deniedPattern),
					Action:   action,
				}
			}
		}

		// 2b. Resolve path & symlinks; fail closed on resolution ambiguity/errors (MG-035).
		resolved, resolveErr := resolvePathForSandboxMemo(cand, cfg.ResolveSymlink, memo)
		if resolveErr != nil {
			return &Violation{
				Category: "filesystem",
				Rule:     "FS_PATH_RESOLUTION_FAILED",
				Severity: "high",
				Reason:   fmt.Sprintf("Path %q could not be safely resolved (fail-closed): %v", cand, resolveErr),
				Action:   action,
			}
		}

		// 2c. Check denied paths against the resolved canonical OS path.
		for _, deniedPattern := range cfg.DeniedPaths {
			if matchesDeniedPathResolvedMemo(stripped, resolved, deniedPattern, cfg.ResolveSymlink, memo) {
				return &Violation{
					Category: "filesystem",
					Rule:     "FS_DENIED_PATH",
					Severity: "critical",
					Reason:   fmt.Sprintf("Access to protected path %q blocked by rule %q", cand, deniedPattern),
					Action:   action,
				}
			}
		}

		// 3. Check allowed paths allowlist (when configured).
		if len(cfg.AllowedPaths) > 0 {
			allowed := false
			for _, allowDir := range cfg.AllowedPaths {
				resolvedAllow, err := resolvePathForSandboxMemo(allowDir, cfg.ResolveSymlink, memo)
				if err != nil {
					continue
				}
				if IsSubPath(resolved, resolvedAllow) {
					allowed = true
					break
				}
			}
			if !allowed {
				return &Violation{
					Category: "filesystem",
					Rule:     "FS_OUTSIDE_SANDBOX",
					Severity: "high",
					Reason:   fmt.Sprintf("Path %q (resolved: %q) is outside allowed_paths sandbox", cand, resolved),
					Action:   action,
				}
			}
		}
	}

	return nil
}

func matchesDeniedPathRaw(rawStripped, pattern string) bool {
	pat := strings.TrimSpace(pattern)
	if pat == "" {
		return false
	}

	slashRaw := NormalizeSlashPath(rawStripped)

	// Basename/segment glob pattern (e.g. ".env", ".env.*", "*.pem", "id_rsa").
	if !strings.ContainsAny(pat, `/\`) && !strings.HasPrefix(pat, "~") {
		baseRaw := normalizeSegmentForMatch(filepath.Base(rawStripped))
		if MatchGlob(pat, baseRaw, true) {
			return true
		}
		for _, seg := range strings.Split(slashRaw, "/") {
			seg = normalizeSegmentForMatch(seg)
			if seg != "" && MatchGlob(pat, seg, true) {
				return true
			}
		}
		return false
	}

	slashPat := NormalizeSlashPath(pat)
	if strings.HasPrefix(slashPat, "~/") {
		suffix := strings.ToLower(strings.TrimPrefix(slashPat, "~"))
		lowerRaw := strings.ToLower(slashRaw)
		if strings.EqualFold(slashRaw, slashPat) ||
			strings.HasPrefix(lowerRaw, strings.ToLower(slashPat)+"/") ||
			strings.HasSuffix(lowerRaw, suffix) ||
			strings.Contains(lowerRaw, suffix+"/") {
			return true
		}
	}
	if strings.HasPrefix(slashPat, "/") {
		lowerRaw := strings.ToLower(slashRaw)
		lowerPat := strings.ToLower(slashPat)
		if lowerRaw == lowerPat || strings.HasPrefix(lowerRaw, lowerPat+"/") {
			return true
		}
	}
	if len(slashPat) >= 2 && slashPat[1] == ':' {
		lowerRaw := strings.ToLower(slashRaw)
		lowerPat := strings.ToLower(slashPat)
		if lowerRaw == lowerPat || strings.HasPrefix(lowerRaw, lowerPat+"/") {
			return true
		}
	}
	return false
}

func normalizeSegmentForMatch(seg string) string {
	if runtime.GOOS == "windows" {
		// Windows NTFS silently strips trailing dots and spaces from filenames (MG-078).
		trimmed := strings.TrimRight(seg, ". ")
		if trimmed != "" {
			return trimmed
		}
	}
	return seg
}

func isForeignOSPathPattern(slashPat string) bool {
	if runtime.GOOS == "windows" {
		// POSIX absolute patterns like "/etc/passwd" are handled lexically by matchesDeniedPathRaw;
		// calling filepath.Abs + EvalSymlinks on Windows spuriously maps them to the current drive.
		return strings.HasPrefix(slashPat, "/")
	}
	// Windows drive-letter patterns like "C:/Windows/System32" on Unix.
	return len(slashPat) >= 2 && isASCIIAlpha(slashPat[0]) && slashPat[1] == ':'
}

func matchesDeniedPathResolvedMemo(rawStripped, resolved, pattern string, resolveSymlink bool, memo map[string]string) bool {
	pat := strings.TrimSpace(pattern)
	if pat == "" {
		return false
	}

	slashResolved := NormalizeSlashPath(resolved)

	// Basename/segment glob pattern.
	if !strings.ContainsAny(pat, `/\`) && !strings.HasPrefix(pat, "~") {
		baseRes := normalizeSegmentForMatch(filepath.Base(resolved))
		if MatchGlob(pat, baseRes, true) {
			return true
		}
		for _, seg := range strings.Split(slashResolved, "/") {
			seg = normalizeSegmentForMatch(seg)
			if seg != "" && MatchGlob(pat, seg, true) {
				return true
			}
		}
		return false
	}

	slashPat := NormalizeSlashPath(pat)
	if isForeignOSPathPattern(slashPat) {
		return false
	}

	expandedPat := config.ExpandPath(pat)
	slashExpanded := NormalizeSlashPath(expandedPat)

	if strings.HasPrefix(slashPat, "~/") {
		suffix := strings.ToLower(strings.TrimPrefix(slashPat, "~"))
		lowerRes := strings.ToLower(slashResolved)
		if strings.HasSuffix(lowerRes, suffix) || strings.Contains(lowerRes, suffix+"/") {
			return true
		}
	}

	if IsSubPath(resolved, expandedPat) {
		return true
	}

	if resolveSymlink && !strings.ContainsAny(expandedPat, "*?") {
		// Fast check: only run EvalSymlinks on the denied pattern using our per-decision ancestor memo
		// (e.g. ~/.ssh, ~/.aws share the same home directory ancestor resolved once per call).
		if resolvedPat, err := resolvePathForSandboxMemo(expandedPat, true, memo); err == nil {
			if IsSubPath(resolved, resolvedPat) {
				return true
			}
		}
	}

	if strings.ContainsAny(slashExpanded, "*?") {
		if runtime.GOOS == "windows" {
			if MatchGlob(strings.ToLower(slashExpanded), strings.ToLower(slashResolved), true) {
				return true
			}
		} else {
			if MatchGlob(slashExpanded, slashResolved, false) {
				return true
			}
		}
	}
	return false
}

func collectPathCandidates(args map[string]any, resourceURI string) []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}

	if resourceURI != "" {
		lower := strings.ToLower(resourceURI)
		if strings.HasPrefix(lower, "file://") || looksLikePath(resourceURI) {
			add(resourceURI)
		}
	}

	var walk func(key string, v any)
	walk = func(key string, v any) {
		switch val := v.(type) {
		case string:
			lowerKey := strings.ToLower(key)
			_, isPathKey := pathArgKeys[lowerKey]
			_, isProseKey := proseArgKeys[lowerKey]
			// Skip http/https URLs in generic uri keys unless file://.
			lowerVal := strings.ToLower(strings.TrimSpace(val))
			if strings.HasPrefix(lowerVal, "http://") || strings.HasPrefix(lowerVal, "https://") ||
				strings.HasPrefix(lowerVal, "ws://") || strings.HasPrefix(lowerVal, "wss://") {
				return
			}
			// Avoid misclassifying free-form prose (notes, commit messages, markdown) as filesystem paths
			// unless it explicitly uses a file:// URI (MG-078).
			if isProseKey && !isPathKey && !strings.HasPrefix(lowerVal, "file://") {
				return
			}
			if isPathKey || looksLikePath(val) {
				add(val)
			}
		case []any:
			for _, item := range val {
				walk(key, item)
			}
		case map[string]any:
			for k, item := range val {
				walk(k, item)
			}
		}
	}
	for k, v := range args {
		walk(k, v)
	}
	return out
}

func looksLikePath(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || len(trimmed) > 2048 {
		return false
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "file://") {
		return true
	}
	if strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
		return true
	}
	// Require ".." as an actual path traversal segment (not prose ellipsis like "Loading...") (MG-078).
	if trimmed == ".." ||
		strings.Contains(trimmed, "../") || strings.Contains(trimmed, `..\`) ||
		strings.Contains(trimmed, "/..") || strings.Contains(trimmed, `\..`) ||
		strings.Contains(lower, "%2e%2e") {
		return true
	}
	if strings.HasPrefix(trimmed, "./") || strings.HasPrefix(trimmed, `.\`) {
		return true
	}
	if len(trimmed) >= 3 && isASCIIAlpha(trimmed[0]) && trimmed[1] == ':' && (trimmed[2] == '\\' || trimmed[2] == '/') {
		return true
	}
	for _, marker := range []string{
		".env", "id_rsa", "id_ed25519", "/.ssh", `\.ssh`, "/.aws", `\.aws`,
		"/etc/passwd", "/etc/shadow", ".kube/config", ".gnupg",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// --- Shell / Command Guard ---

type shellSig struct {
	id       string
	severity string
	reason   string
	re       *regexp.Regexp
}

var builtInShellSigs = []shellSig{
	{
		id:       "SHELL_RM_RF",
		severity: "critical",
		reason:   "Destructive recursive file deletion command detected (rm -rf / del /s / Remove-Item -Recurse)",
		re:       regexp.MustCompile(`(?i)(?:^|[;&|(\s])(?:rm\s+(?:-[a-zA-Z]*[rR][a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*[rR]|--recursive\s+--force|--no-preserve-root)\b|rmdir\s+/s\b|del\s+/[fFsSqQ\s]+|remove-item\b[^\n]*-recurse[^\n]*-force)`),
	},
	{
		id:       "SHELL_PIPE_TO_SH",
		severity: "critical",
		reason:   "Remote script download piped directly to shell/interpreter (curl|sh / wget|bash / iwr|iex)",
		re:       regexp.MustCompile(`(?i)\b(?:curl|wget|fetch|iwr|invoke-webrequest)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby|powershell|pwsh|iex|invoke-expression)\b`),
	},
	{
		id:       "SHELL_POWERSHELL_ENCODED",
		severity: "critical",
		reason:   "Obfuscated or encoded PowerShell execution detected",
		re:       regexp.MustCompile(`(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*(?:-(?:enc|encodedcommand|ec)\b|-e\s+[A-Za-z0-9+/=]{16,}|invoke-expression|\biex\b)`),
	},
	{
		id:       "SHELL_CHMOD_777",
		severity: "high",
		reason:   "Unsafe permission change detected (chmod 777 / setuid)",
		re:       regexp.MustCompile(`(?i)\bchmod\b[^\n]*(?:\b0?777\b|\ba\+rwx\b|\b[ug]?\+s\b)`),
	},
	{
		id:       "SHELL_FORK_BOMB",
		severity: "critical",
		reason:   "Fork bomb denial-of-service payload detected",
		re:       regexp.MustCompile(`:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:|%0\s*\|\s*%0`),
	},
	{
		id:       "SHELL_DISK_WIPE",
		severity: "critical",
		reason:   "Raw disk/filesystem destruction command detected (mkfs / dd to /dev)",
		re:       regexp.MustCompile(`(?i)(?:\bmkfs\.[a-z0-9]+\b|\bdd\s+[^\n]*of=/dev/(?:sd|nvme|hd|vd|disk)|\bshred\s+[^\n]*/dev/)`),
	},
	{
		id:       "SHELL_REVERSE_SHELL",
		severity: "critical",
		reason:   "Reverse shell or interactive network backdoor pattern detected",
		re:       regexp.MustCompile(`(?i)(?:/dev/tcp/|\bnc(?:at)?\b[^\n]*(?:-e|-c)\s+[^\n]*(?:sh|bash|cmd|powershell)|\bbash\s+-i\s+>&|\bsocat\b[^\n]*exec:|\bpython3?\s+-c\s+[^\n]*socket[^\n]*connect)`),
	},
	{
		id:       "SHELL_CREDENTIAL_DUMP",
		severity: "critical",
		reason:   "Command attempting to read system password or private key files",
		re:       regexp.MustCompile(`(?i)\b(?:cat|less|more|head|tail|type|get-content)\b[^\n]*(?:/etc/shadow|/etc/passwd|~/\.ssh/id_|\b\.aws[/\\]credentials\b)`),
	},
}

// CheckShell inspects shell execution arguments for dangerous command signatures.
func CheckShell(cfg config.ShellConfig, args map[string]any) *Violation {
	return CheckShellForTool(cfg, "", args, nil)
}

// CheckShellForTool inspects shell command strings and tokenized argv arrays with tool/field context (MG-036).
// Pre-compiled patterns from cache are reused; invalid custom patterns fail closed (MG-032).
func CheckShellForTool(cfg config.ShellConfig, toolName string, args map[string]any, cache map[string]*regexp.Regexp) *Violation {
	if !cfg.Enabled {
		return nil
	}
	action := cfg.Action
	if action == "" {
		action = config.ActionDeny
	}

	var customRegexes []*regexp.Regexp
	for _, pat := range cfg.DeniedPatterns {
		if re, ok := cache[pat]; ok && re != nil {
			customRegexes = append(customRegexes, re)
			continue
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return &Violation{
				Category: "shell",
				Rule:     "SHELL_INVALID_PATTERN",
				Severity: "high",
				Reason:   fmt.Sprintf("Invalid shell denied_pattern %q (fail-closed): %v", pat, err),
				Action:   config.ActionDeny,
			}
		}
		customRegexes = append(customRegexes, re)
	}

	for _, text := range collectShellCandidates(toolName, args) {
		for _, sig := range builtInShellSigs {
			if sig.re.MatchString(text) {
				return &Violation{
					Category: "shell",
					Rule:     sig.id,
					Severity: sig.severity,
					Reason:   sig.reason,
					Action:   action,
				}
			}
		}
		for _, re := range customRegexes {
			if re.MatchString(text) {
				return &Violation{
					Category: "shell",
					Rule:     "SHELL_CUSTOM_DENIED",
					Severity: "high",
					Reason:   fmt.Sprintf("Shell command matched denied pattern %q", re.String()),
					Action:   action,
				}
			}
		}
	}
	return nil
}

func isShellTool(toolName string) bool {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"shell", "bash", "exec", "cmd", "terminal", "command",
		"powershell", "pwsh", "spawn", "process", "system",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return lower == "sh" || lower == "zsh" || strings.HasSuffix(lower, "_sh") || strings.HasPrefix(lower, "sh_")
}

func collectShellCandidates(toolName string, args map[string]any) []string {
	if len(args) == 0 {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}

	shellTool := isShellTool(toolName)

	// Reconstruct tokenized argv pairs like {"command":"rm","args":["-rf","/"]}
	// or {"command":["bash","-c","rm -rf /"]} (MG-036).
	var reconstructObj func(m map[string]any)
	reconstructObj = func(m map[string]any) {
		var prog string
		for _, pk := range []string{"command", "cmd", "program", "exec"} {
			if raw, ok := m[pk]; ok {
				switch v := raw.(type) {
				case string:
					if strings.TrimSpace(v) != "" {
						prog = strings.TrimSpace(v)
					}
				case []any:
					if parts := toStringSlice(v); len(parts) > 0 {
						add(strings.Join(parts, " "))
						for _, p := range parts {
							add(p)
						}
					}
				}
			}
		}
		for _, ak := range []string{"args", "argv", "arguments"} {
			if raw, ok := m[ak]; ok {
				if arr, ok := raw.([]any); ok {
					if parts := toStringSlice(arr); len(parts) > 0 {
						if prog != "" {
							add(prog + " " + strings.Join(parts, " "))
						} else {
							add(strings.Join(parts, " "))
						}
						for _, p := range parts {
							add(p)
						}
					}
				}
			}
		}
	}

	var walk func(key string, v any)
	walk = func(key string, v any) {
		lowerKey := strings.ToLower(strings.TrimSpace(key))
		_, isShellKey := shellArgKeys[lowerKey]
		_, isProseKey := proseArgKeys[lowerKey]

		switch val := v.(type) {
		case string:
			if isShellKey || shellTool {
				add(val)
				return
			}
			// Skip prose/documentation fields (e.g. commit messages, issue bodies, docs)
			// on non-shell tools so documentation mentioning "rm -rf" is not flagged (MG-036).
			if isProseKey {
				return
			}
			if toolName == "" {
				add(val)
			}
		case []any:
			if isShellKey || shellTool {
				if parts := toStringSlice(val); len(parts) > 0 {
					add(strings.Join(parts, " "))
				}
			}
			for _, item := range val {
				walk(key, item)
			}
		case map[string]any:
			reconstructObj(val)
			for k, item := range val {
				walk(k, item)
			}
		}
	}

	reconstructObj(args)
	for k, v := range args {
		walk(k, v)
	}
	return out
}

func toStringSlice(arr []any) []string {
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// --- SQL Guard (Quote- & Comment-Aware Lexer, MG-036) ---

type sqlTokKind int

const (
	sqlTokWord sqlTokKind = iota
	sqlTokString
	sqlTokIdent
	sqlTokNumber
	sqlTokSemi
	sqlTokOp
)

type sqlToken struct {
	kind  sqlTokKind
	text  string
	upper string
}

// CheckSQL detects destructive SQL DDL/DML operations and unguarded DELETE/UPDATE queries.
func CheckSQL(cfg config.SQLConfig, args map[string]any) *Violation {
	return CheckSQLForTool(cfg, "", args)
}

// CheckSQLForTool inspects SQL execution arguments using a quote- and comment-aware lexer
// tied to SQL tool/field context so string literals and documentation prose are not flagged (MG-036).
func CheckSQLForTool(cfg config.SQLConfig, toolName string, args map[string]any) *Violation {
	if !cfg.Enabled {
		return nil
	}
	action := cfg.Action
	if action == "" {
		action = config.ActionDeny
	}

	for _, raw := range collectSQLCandidates(toolName, args) {
		// Evaluate both normal tokenization (comments as whitespace) and comment-elided
		// tokenization (fusing adjacent words split by inline block comments like DR/**/OP)
		// while strictly keeping quoted string literals opaque in both views.
		for _, fuseComment := range []bool{false, true} {
			tokens := tokenizeSQL(raw, fuseComment)
			for _, stmt := range splitSQLStatements(tokens) {
				if v := inspectSQLStatement(stmt, cfg, action); v != nil {
					return v
				}
			}
		}
	}
	return nil
}

func isSQLTool(toolName string) bool {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	if lower == "" {
		return false
	}
	for _, marker := range []string{
		"sql", "query", "postgres", "pg_", "mysql", "sqlite",
		"mariadb", "mssql", "oracle", "duckdb", "clickhouse", "database",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return lower == "db" || strings.HasPrefix(lower, "db_") || strings.HasSuffix(lower, "_db")
}

func collectSQLCandidates(toolName string, args map[string]any) []string {
	if len(args) == 0 {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}

	sqlTool := isSQLTool(toolName)

	var walk func(key string, v any)
	walk = func(key string, v any) {
		lowerKey := strings.ToLower(strings.TrimSpace(key))
		_, isSQLKey := sqlArgKeys[lowerKey]
		_, isProseKey := proseArgKeys[lowerKey]

		switch val := v.(type) {
		case string:
			if isSQLKey {
				add(val)
				return
			}
			// Never run SQL guard on prose/documentation fields of non-SQL tools (e.g. git_commit message).
			if isProseKey && !sqlTool {
				return
			}
			if sqlTool {
				// On SQL tools, inspect strings except obvious metadata fields like title/description/comment.
				if lowerKey == "description" || lowerKey == "comment" || lowerKey == "comments" || lowerKey == "title" {
					return
				}
				add(val)
				return
			}
			if toolName == "" && !isProseKey {
				add(val)
			}
		case []any:
			for _, item := range val {
				walk(key, item)
			}
		case map[string]any:
			for k, item := range val {
				walk(k, item)
			}
		}
	}

	for k, v := range args {
		walk(k, v)
	}
	return out
}

// tokenizeSQL lexes SQL respecting single-quoted strings, double-quoted/backtick identifiers,
// PostgreSQL dollar-quoted strings ($$...$$), line comments (-- / #), nested block comments,
// and MySQL executable conditional comments (/*!...*/).
// When fuseAdjacentBlockComments is true, words separated solely by /*...*/ without whitespace
// (such as DR/**/OP) are fused to detect comment-splitting evasion while leaving string literals intact.
func tokenizeSQL(src string, fuseAdjacentBlockComments bool) []sqlToken {
	var tokens []sqlToken
	n := len(src)
	i := 0
	justSkippedInlineComment := false

	for i < n {
		ch := src[i]

		// Whitespace breaks comment fusion.
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f' || ch == '\v' {
			justSkippedInlineComment = false
			i++
			continue
		}

		// Single-line comment: -- ...
		if ch == '-' && i+1 < n && src[i+1] == '-' {
			justSkippedInlineComment = false
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}

		// MySQL single-line comment: # ...
		if ch == '#' {
			justSkippedInlineComment = false
			i++
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}

		// Block comment: /* ... */ (supports nested comments and MySQL /*!50000 ... */ executable comments)
		if ch == '/' && i+1 < n && src[i+1] == '*' {
			// MySQL conditional executable comment: /*!50000 DROP TABLE ... */
			if i+2 < n && src[i+2] == '!' {
				i += 3
				for i < n && src[i] >= '0' && src[i] <= '9' {
					i++
				}
				justSkippedInlineComment = false
				continue
			}
			i += 2
			depth := 1
			for i < n && depth > 0 {
				if src[i] == '/' && i+1 < n && src[i+1] == '*' {
					depth++
					i += 2
				} else if src[i] == '*' && i+1 < n && src[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			justSkippedInlineComment = true
			continue
		}

		// Closing */ from a MySQL conditional executable comment.
		if ch == '*' && i+1 < n && src[i+1] == '/' {
			justSkippedInlineComment = false
			i += 2
			continue
		}

		// Single-quoted string literal (handles '' and \')
		if ch == '\'' {
			justSkippedInlineComment = false
			start := i
			i++
			for i < n {
				if src[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if src[i] == '\'' {
					if i+1 < n && src[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			tokens = append(tokens, sqlToken{kind: sqlTokString, text: src[start:i]})
			continue
		}

		// Double-quoted or backtick identifier
		if ch == '"' || ch == '`' {
			justSkippedInlineComment = false
			quote := ch
			start := i
			i++
			for i < n {
				if src[i] == quote {
					if i+1 < n && src[i+1] == quote {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			tokens = append(tokens, sqlToken{kind: sqlTokIdent, text: src[start:i]})
			continue
		}

		// PostgreSQL dollar-quoted string literal ($tag$...$tag$)
		if ch == '$' {
			if tag, ok := matchDollarQuoteTag(src[i:]); ok {
				justSkippedInlineComment = false
				start := i
				i += len(tag)
				if endIdx := strings.Index(src[i:], tag); endIdx >= 0 {
					i += endIdx + len(tag)
				} else {
					i = n
				}
				tokens = append(tokens, sqlToken{kind: sqlTokString, text: src[start:i]})
				continue
			}
		}

		// Statement separator
		if ch == ';' {
			justSkippedInlineComment = false
			tokens = append(tokens, sqlToken{kind: sqlTokSemi, text: ";", upper: ";"})
			i++
			continue
		}

		// Numbers
		if ch >= '0' && ch <= '9' {
			justSkippedInlineComment = false
			start := i
			for i < n && ((src[i] >= '0' && src[i] <= '9') || src[i] == '.') {
				i++
			}
			txt := src[start:i]
			tokens = append(tokens, sqlToken{kind: sqlTokNumber, text: txt, upper: txt})
			continue
		}

		// Identifiers / SQL keywords
		if isSQLIdentStart(ch) {
			start := i
			for i < n && isSQLIdentPart(src[i]) {
				i++
			}
			txt := src[start:i]
			up := strings.ToUpper(txt)
			if fuseAdjacentBlockComments && justSkippedInlineComment && len(tokens) > 0 && tokens[len(tokens)-1].kind == sqlTokWord {
				tokens[len(tokens)-1].text += txt
				tokens[len(tokens)-1].upper += up
			} else {
				tokens = append(tokens, sqlToken{kind: sqlTokWord, text: txt, upper: up})
			}
			justSkippedInlineComment = false
			continue
		}

		// Two-character comparison operators (!=, <>, <=, >=)
		if i+1 < n {
			two := src[i : i+2]
			if two == "!=" || two == "<>" || two == "<=" || two == ">=" {
				justSkippedInlineComment = false
				tokens = append(tokens, sqlToken{kind: sqlTokOp, text: two, upper: two})
				i += 2
				continue
			}
		}

		// Single-character punctuation/operators
		justSkippedInlineComment = false
		s := src[i : i+1]
		tokens = append(tokens, sqlToken{kind: sqlTokOp, text: s, upper: s})
		i++
	}

	return tokens
}

func matchDollarQuoteTag(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	if s[1] == '$' {
		return "$$", true
	}
	if !isSQLIdentStart(s[1]) {
		return "", false
	}
	for j := 2; j < len(s) && j < 64; j++ {
		if s[j] == '$' {
			return s[:j+1], true
		}
		if !isSQLIdentPart(s[j]) {
			return "", false
		}
	}
	return "", false
}

func isSQLIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b >= 0x80
}

func isSQLIdentPart(b byte) bool {
	return isSQLIdentStart(b) || (b >= '0' && b <= '9') || b == '$'
}

func splitSQLStatements(tokens []sqlToken) [][]sqlToken {
	var stmts [][]sqlToken
	var cur []sqlToken
	for _, tok := range tokens {
		if tok.kind == sqlTokSemi {
			if len(cur) > 0 {
				stmts = append(stmts, cur)
				cur = nil
			}
			continue
		}
		cur = append(cur, tok)
	}
	if len(cur) > 0 {
		stmts = append(stmts, cur)
	}
	return stmts
}

func inspectSQLStatement(stmt []sqlToken, cfg config.SQLConfig, action config.Action) *Violation {
	if len(stmt) == 0 {
		return nil
	}

	if !cfg.AllowDestructive {
		for i, tok := range stmt {
			if tok.kind != sqlTokWord {
				continue
			}
			nextWord := ""
			if i+1 < len(stmt) && stmt[i+1].kind == sqlTokWord {
				nextWord = stmt[i+1].upper
			}

			switch tok.upper {
			case "DROP":
				switch nextWord {
				case "TABLE", "DATABASE", "SCHEMA", "INDEX", "VIEW", "FUNCTION", "PROCEDURE", "TRIGGER", "USER", "ROLE", "IF":
					return &Violation{
						Category: "sql",
						Rule:     "SQL_DESTRUCTIVE_DROP",
						Severity: "critical",
						Reason:   "Destructive SQL DROP statement blocked by SQL Guard",
						Action:   action,
					}
				}
			case "TRUNCATE":
				if i+1 < len(stmt) && (stmt[i+1].kind == sqlTokWord || stmt[i+1].kind == sqlTokIdent) {
					return &Violation{
						Category: "sql",
						Rule:     "SQL_DESTRUCTIVE_TRUNCATE",
						Severity: "critical",
						Reason:   "Destructive SQL TRUNCATE statement blocked by SQL Guard",
						Action:   action,
					}
				}
			case "ALTER":
				switch nextWord {
				case "TABLE", "DATABASE", "SCHEMA", "USER", "ROLE":
					return &Violation{
						Category: "sql",
						Rule:     "SQL_DESTRUCTIVE_ALTER",
						Severity: "high",
						Reason:   "Schema-mutating SQL ALTER statement blocked by SQL Guard",
						Action:   action,
					}
				}
			case "EXEC", "EXECUTE":
				if nextWord == "XP_CMDSHELL" {
					return &Violation{
						Category: "sql",
						Rule:     "SQL_DANGEROUS_PRIVILEGE",
						Severity: "critical",
						Reason:   "Dangerous SQL privilege/command execution blocked by SQL Guard",
						Action:   action,
					}
				}
			case "INTO":
				if nextWord == "OUTFILE" || nextWord == "DUMPFILE" {
					return &Violation{
						Category: "sql",
						Rule:     "SQL_DANGEROUS_PRIVILEGE",
						Severity: "critical",
						Reason:   "Dangerous SQL file-write operation blocked by SQL Guard",
						Action:   action,
					}
				}
			case "GRANT":
				if nextWord == "ALL" {
					return &Violation{
						Category: "sql",
						Rule:     "SQL_DANGEROUS_PRIVILEGE",
						Severity: "critical",
						Reason:   "Dangerous SQL GRANT ALL privilege operation blocked by SQL Guard",
						Action:   action,
					}
				}
			case "ATTACH":
				if nextWord == "DATABASE" {
					return &Violation{
						Category: "sql",
						Rule:     "SQL_DANGEROUS_PRIVILEGE",
						Severity: "critical",
						Reason:   "Dangerous SQL ATTACH DATABASE operation blocked by SQL Guard",
						Action:   action,
					}
				}
			case "COPY":
				// Detect COPY ... TO PROGRAM
				for j := i + 1; j+1 < len(stmt); j++ {
					if stmt[j].kind == sqlTokWord && stmt[j].upper == "TO" &&
						stmt[j+1].kind == sqlTokWord && stmt[j+1].upper == "PROGRAM" {
						return &Violation{
							Category: "sql",
							Rule:     "SQL_DANGEROUS_PRIVILEGE",
							Severity: "critical",
							Reason:   "Dangerous SQL COPY TO PROGRAM command execution blocked by SQL Guard",
							Action:   action,
						}
					}
				}
			}
		}
	}

	if cfg.RequireWhereOnWrite {
		// Locate top-level DELETE ... FROM or UPDATE ... SET (supporting WITH CTE prefixes).
		depth := 0
		for i := 0; i < len(stmt); i++ {
			tok := stmt[i]
			if tok.kind == sqlTokOp {
				if tok.text == "(" {
					depth++
				} else if tok.text == ")" && depth > 0 {
					depth--
				}
				continue
			}
			if depth != 0 || tok.kind != sqlTokWord {
				continue
			}

			if tok.upper == "DELETE" {
				// Look for FROM at depth 0
				hasFrom := false
				for j := i + 1; j < len(stmt); j++ {
					if stmt[j].kind == sqlTokWord && stmt[j].upper == "FROM" {
						hasFrom = true
						break
					}
				}
				if hasFrom {
					whereIdx := findTopLevelKeyword(stmt, i+1, "WHERE")
					if whereIdx < 0 || isTautologicalWhere(stmt[whereIdx+1:]) {
						return &Violation{
							Category: "sql",
							Rule:     "SQL_DELETE_WITHOUT_WHERE",
							Severity: "critical",
							Reason:   "SQL DELETE without a restrictive WHERE clause blocked by SQL Guard",
							Action:   action,
						}
					}
				}
				break
			}

			if tok.upper == "UPDATE" {
				setIdx := findTopLevelKeyword(stmt, i+1, "SET")
				if setIdx > i {
					whereIdx := findTopLevelKeyword(stmt, setIdx+1, "WHERE")
					if whereIdx < 0 || isTautologicalWhere(stmt[whereIdx+1:]) {
						return &Violation{
							Category: "sql",
							Rule:     "SQL_UPDATE_WITHOUT_WHERE",
							Severity: "high",
							Reason:   "SQL UPDATE without a restrictive WHERE clause blocked by SQL Guard",
							Action:   action,
						}
					}
				}
				break
			}
		}
	}

	return nil
}

func findTopLevelKeyword(stmt []sqlToken, start int, keyword string) int {
	depth := 0
	for i := start; i < len(stmt); i++ {
		tok := stmt[i]
		if tok.kind == sqlTokOp {
			if tok.text == "(" {
				depth++
			} else if tok.text == ")" && depth > 0 {
				depth--
			}
			continue
		}
		if depth == 0 && tok.kind == sqlTokWord && tok.upper == keyword {
			return i
		}
	}
	return -1
}

// isTautologicalWhere checks whether a WHERE clause is empty or trivially always true
// (e.g. WHERE true, WHERE 1=1, WHERE 'a'='a', WHERE NOT false, or top-level OR 1=1 / OR true).
func isTautologicalWhere(pred []sqlToken) bool {
	// Trim trailing clauses like RETURNING, ORDER BY, LIMIT, OFFSET.
	end := len(pred)
	depth := 0
	for i, tok := range pred {
		if tok.kind == sqlTokOp {
			if tok.text == "(" {
				depth++
			} else if tok.text == ")" && depth > 0 {
				depth--
			}
			continue
		}
		if depth == 0 && tok.kind == sqlTokWord {
			if tok.upper == "RETURNING" || tok.upper == "ORDER" || tok.upper == "LIMIT" || tok.upper == "OFFSET" {
				end = i
				break
			}
		}
	}
	pred = pred[:end]
	if len(pred) == 0 {
		return true
	}

	// Split predicate on top-level OR: if ANY top-level OR branch is tautological, the whole WHERE is tautological.
	var branches [][]sqlToken
	var cur []sqlToken
	depth = 0
	for _, tok := range pred {
		if tok.kind == sqlTokOp {
			if tok.text == "(" {
				depth++
			} else if tok.text == ")" && depth > 0 {
				depth--
			}
		}
		if depth == 0 && tok.kind == sqlTokWord && tok.upper == "OR" {
			branches = append(branches, cur)
			cur = nil
			continue
		}
		cur = append(cur, tok)
	}
	branches = append(branches, cur)

	for _, br := range branches {
		if isTautologicalExpr(br) {
			return true
		}
	}
	return false
}

func isTautologicalExpr(expr []sqlToken) bool {
	// Unwrap matching outer parentheses.
	for len(expr) >= 2 && expr[0].kind == sqlTokOp && expr[0].text == "(" &&
		expr[len(expr)-1].kind == sqlTokOp && expr[len(expr)-1].text == ")" {
		depth := 0
		wrapsAll := true
		for i := 0; i < len(expr)-1; i++ {
			if expr[i].kind == sqlTokOp {
				if expr[i].text == "(" {
					depth++
				} else if expr[i].text == ")" {
					depth--
					if depth == 0 {
						wrapsAll = false
						break
					}
				}
			}
		}
		if !wrapsAll {
			break
		}
		expr = expr[1 : len(expr)-1]
	}

	if len(expr) == 0 {
		return true
	}
	if len(expr) == 1 {
		if expr[0].kind == sqlTokWord && expr[0].upper == "TRUE" {
			return true
		}
		if expr[0].kind == sqlTokNumber && isNonZeroSQLNumber(expr[0].text) {
			return true
		}
	}
	if len(expr) == 2 && expr[0].kind == sqlTokWord && expr[0].upper == "NOT" {
		if (expr[1].kind == sqlTokWord && expr[1].upper == "FALSE") ||
			(expr[1].kind == sqlTokNumber && !isNonZeroSQLNumber(expr[1].text)) {
			return true
		}
	}
	if len(expr) == 3 && expr[1].kind == sqlTokOp {
		a, op, b := expr[0], expr[1].text, expr[2]
		if op == "=" {
			if (a.kind == sqlTokNumber && b.kind == sqlTokNumber && a.text == b.text) ||
				(a.kind == sqlTokString && b.kind == sqlTokString && a.text == b.text) ||
				(a.kind == sqlTokWord && b.kind == sqlTokWord && a.upper == b.upper && (a.upper == "TRUE" || a.upper == "FALSE")) {
				return true
			}
		}
		if op == "!=" || op == "<>" {
			if (a.kind == sqlTokNumber && b.kind == sqlTokNumber && a.text != b.text) ||
				(a.kind == sqlTokString && b.kind == sqlTokString && a.text != b.text) {
				return true
			}
		}
	}
	return false
}

func isNonZeroSQLNumber(s string) bool {
	for _, r := range s {
		if unicode.IsDigit(r) && r != '0' {
			return true
		}
	}
	return false
}

// --- Network / SSRF Guard ---

var urlExtractRe = regexp.MustCompile(`(?i)\b(?:https?|ftp|ws|wss|gopher)://[^\s"'<>()]+`)

var metadataHosts = map[string]struct{}{
	"169.254.169.254":          {},
	"169.254.170.2":            {},
	"169.254.169.253":          {},
	"100.100.100.200":          {},
	"metadata.google.internal": {},
	"metadata.goog":            {},
	"metadata.azure.com":       {},
	"fd00:ec2::254":            {},
}

// CheckNetwork inspects URLs and host arguments for SSRF, cloud metadata access,
// private/loopback addresses, and domain allowlist/denylist rules.
func CheckNetwork(cfg config.NetworkConfig, args map[string]any, resourceURI string) *Violation {
	if !cfg.Enabled {
		return nil
	}
	action := cfg.Action
	if action == "" {
		action = config.ActionDeny
	}

	hosts := collectNetworkHosts(args, resourceURI)
	for _, host := range hosts {
		rawTrimmed := strings.TrimSpace(host)
		h := strings.ToLower(strings.TrimRight(rawTrimmed, "."))
		if h == "" {
			continue
		}

		// Detect IPv6 zone identifiers (e.g. fe80::1%eth0, ::1%lo0) explicitly (MG-079).
		hasZone := false
		if zIdx := strings.IndexByte(h, '%'); zIdx >= 0 {
			hasZone = true
			h = h[:zIdx]
		}

		// Parse standard or obfuscated IP formats (decimal/hex/octal IPv4, IPv6).
		ip, isIP := parsePossiblyObfuscatedIP(h)
		if isIP {
			h = ip.String()
		}

		if cfg.BlockMetadata {
			if _, blocked := metadataHosts[h]; blocked {
				return &Violation{
					Category: "network",
					Rule:     "SSRF_CLOUD_METADATA",
					Severity: "critical",
					Reason:   fmt.Sprintf("SSRF attempt to cloud metadata endpoint %q blocked", host),
					Action:   action,
				}
			}
		}

		if cfg.BlockPrivateIPs {
			if h == "localhost" || strings.HasSuffix(h, ".localhost") ||
				strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") {
				return &Violation{
					Category: "network",
					Rule:     "SSRF_LOCAL_HOST",
					Severity: "high",
					Reason:   fmt.Sprintf("Access to local/internal host %q blocked by SSRF Guard", host),
					Action:   action,
				}
			}
			if isIP && (hasZone || isNonPublicIP(ip)) {
				return &Violation{
					Category: "network",
					Rule:     "SSRF_PRIVATE_IP",
					Severity: "high",
					Reason:   fmt.Sprintf("Access to non-public/special-use IP %q (%s) blocked by SSRF Guard", host, ip.String()),
					Action:   action,
				}
			}
		}

		for _, denied := range cfg.DeniedDomains {
			if MatchGlob(denied, h, true) {
				return &Violation{
					Category: "network",
					Rule:     "NET_DENIED_DOMAIN",
					Severity: "high",
					Reason:   fmt.Sprintf("Domain %q blocked by denied_domains rule %q", h, denied),
					Action:   action,
				}
			}
		}

		if len(cfg.AllowedDomains) > 0 {
			allowed := false
			for _, pat := range cfg.AllowedDomains {
				if MatchGlob(pat, h, true) {
					allowed = true
					break
				}
			}
			if !allowed {
				return &Violation{
					Category: "network",
					Rule:     "NET_DOMAIN_NOT_ALLOWED",
					Severity: "high",
					Reason:   fmt.Sprintf("Domain %q is not in allowed_domains policy", h),
					Action:   action,
				}
			}
		}
	}

	return nil
}

func collectNetworkHosts(args map[string]any, resourceURI string) []string {
	var hosts []string
	seen := make(map[string]struct{})
	addHost := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			hosts = append(hosts, h)
		}
	}

	extractFromString := func(key, s string) {
		for _, match := range urlExtractRe.FindAllString(s, -1) {
			if u, err := url.Parse(match); err == nil && u.Hostname() != "" {
				addHost(u.Hostname())
			}
		}
		if _, isURLKey := urlArgKeys[strings.ToLower(key)]; isURLKey {
			trimmed := strings.TrimSpace(s)
			if strings.Contains(trimmed, "://") {
				if u, err := url.Parse(trimmed); err == nil && u.Hostname() != "" {
					addHost(u.Hostname())
				}
			} else if trimmed != "" && !strings.ContainsAny(trimmed, " /\\") {
				if h, _, err := net.SplitHostPort(trimmed); err == nil {
					addHost(h)
				} else {
					addHost(trimmed)
				}
			}
		}
	}

	if resourceURI != "" {
		extractFromString("uri", resourceURI)
	}

	var walk func(key string, v any)
	walk = func(key string, v any) {
		switch val := v.(type) {
		case string:
			extractFromString(key, val)
		case []any:
			for _, item := range val {
				walk(key, item)
			}
		case map[string]any:
			for k, item := range val {
				walk(k, item)
			}
		}
	}
	for k, v := range args {
		walk(k, v)
	}
	return hosts
}

func parsePossiblyObfuscatedIP(host string) (netip.Addr, bool) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap(), true
	}
	// Single decimal or hex integer IPv4 (e.g. 2130706433 or 0x7f000001).
	if v, err := strconv.ParseUint(host, 0, 32); err == nil {
		b := [4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
		return netip.AddrFrom4(b), true
	}
	// Dotted octal/hex/shortened IPv4 (e.g. 0177.0.0.1, 127.1, 0x7f.0.0.1).
	parts := strings.Split(host, ".")
	if len(parts) >= 2 && len(parts) <= 4 {
		var nums []uint64
		allNumeric := true
		for _, p := range parts {
			if p == "" {
				allNumeric = false
				break
			}
			v, err := strconv.ParseUint(p, 0, 32)
			if err != nil {
				allNumeric = false
				break
			}
			nums = append(nums, v)
		}
		if allNumeric {
			var ipUint uint32
			switch len(nums) {
			case 2:
				if nums[0] <= 0xff && nums[1] <= 0xffffff {
					ipUint = uint32(nums[0]<<24 | nums[1])
				} else {
					return netip.Addr{}, false
				}
			case 3:
				if nums[0] <= 0xff && nums[1] <= 0xff && nums[2] <= 0xffff {
					ipUint = uint32(nums[0]<<24 | nums[1]<<16 | nums[2])
				} else {
					return netip.Addr{}, false
				}
			case 4:
				if nums[0] <= 0xff && nums[1] <= 0xff && nums[2] <= 0xff && nums[3] <= 0xff {
					ipUint = uint32(nums[0]<<24 | nums[1]<<16 | nums[2]<<8 | nums[3])
				} else {
					return netip.Addr{}, false
				}
			}
			b := [4]byte{byte(ipUint >> 24), byte(ipUint >> 16), byte(ipUint >> 8), byte(ipUint)}
			return netip.AddrFrom4(b), true
		}
	}
	return netip.Addr{}, false
}

var specialNonPublicPrefixes = []netip.Prefix{
	// IANA IPv4 Special-Purpose Address Registry (MG-079)
	netip.MustParsePrefix("0.0.0.0/8"),       // "This host on this network" (RFC 1122)
	netip.MustParsePrefix("10.0.0.0/8"),      // Private-Use (RFC 1918)
	netip.MustParsePrefix("100.64.0.0/10"),   // Shared Address Space / CGNAT (RFC 6598)
	netip.MustParsePrefix("127.0.0.0/8"),     // Loopback (RFC 1122)
	netip.MustParsePrefix("169.254.0.0/16"),  // Link Local / Cloud Metadata (RFC 3927)
	netip.MustParsePrefix("172.16.0.0/12"),   // Private-Use (RFC 1918)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1 Documentation (RFC 5737)
	netip.MustParsePrefix("192.88.99.0/24"),  // 6to4 Relay Anycast (deprecated)
	netip.MustParsePrefix("192.168.0.0/16"),  // Private-Use (RFC 1918)
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2 Documentation (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3 Documentation (RFC 5737)
	netip.MustParsePrefix("224.0.0.0/4"),     // Multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved & Broadcast 255.255.255.255/32
	// IANA IPv6 Special-Purpose Address Registry (MG-079)
	netip.MustParsePrefix("::/128"),         // Unspecified
	netip.MustParsePrefix("::1/128"),        // Loopback
	netip.MustParsePrefix("100::/64"),       // Discard-Only (RFC 6666)
	netip.MustParsePrefix("2001::/32"),      // Teredo
	netip.MustParsePrefix("2001:db8::/32"),  // Documentation (RFC 3849)
	netip.MustParsePrefix("64:ff9b:1::/48"), // Local-Use IPv4/IPv6 Translation (RFC 8215)
	netip.MustParsePrefix("fc00::/7"),       // Unique Local Addresses (RFC 4193)
	netip.MustParsePrefix("fe80::/10"),      // Link-Local Unicast
	netip.MustParsePrefix("ff00::/8"),       // Multicast
}

var nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

func isNonPublicIP(addr netip.Addr) bool {
	if addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	// Check well-known NAT64 prefix (64:ff9b::/96): extract embedded IPv4 and test it too.
	if addr.Is6() && nat64WellKnownPrefix.Contains(addr) {
		b16 := addr.As16()
		embedded := netip.AddrFrom4([4]byte{b16[12], b16[13], b16[14], b16[15]})
		if isNonPublicIP(embedded) {
			return true
		}
	}
	for _, p := range specialNonPublicPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
