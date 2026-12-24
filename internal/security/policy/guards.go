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

// CheckFilesystem inspects tool arguments and resource URIs against path traversal,
// denied paths, symlink escapes, and allowed path boundaries.
func CheckFilesystem(cfg config.FilesystemConfig, args map[string]any, resourceURI string) *Violation {
	if !cfg.Enabled {
		return nil
	}
	action := cfg.Action
	if action == "" {
		action = config.ActionDeny
	}

	candidates := collectPathCandidates(args, resourceURI)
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
		resolved, _ := ResolvePathForSandbox(cand, cfg.ResolveSymlink)

		// 2. Check denied paths (both OS-resolved and cross-platform slash-normalized forms).
		for _, deniedPattern := range cfg.DeniedPaths {
			if matchesDeniedPath(stripped, resolved, deniedPattern, cfg.ResolveSymlink) {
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
				resolvedAllow, err := ResolvePathForSandbox(allowDir, cfg.ResolveSymlink)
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

func matchesDeniedPath(rawStripped, resolved, pattern string, resolveSymlink bool) bool {
	pat := strings.TrimSpace(pattern)
	if pat == "" {
		return false
	}

	slashRaw := NormalizeSlashPath(rawStripped)
	slashResolved := NormalizeSlashPath(resolved)

	// Basename/segment glob pattern (e.g. ".env", ".env.*", "*.pem", "id_rsa").
	if !strings.ContainsAny(pat, `/\`) && !strings.HasPrefix(pat, "~") {
		baseRaw := filepath.Base(rawStripped)
		baseRes := filepath.Base(resolved)
		if MatchGlob(pat, baseRaw, true) || MatchGlob(pat, baseRes, true) {
			return true
		}
		for _, seg := range strings.Split(slashRaw, "/") {
			if seg != "" && MatchGlob(pat, seg, true) {
				return true
			}
		}
		for _, seg := range strings.Split(slashResolved, "/") {
			if seg != "" && MatchGlob(pat, seg, true) {
				return true
			}
		}
		return false
	}

	// Path or directory pattern (e.g. "~/.ssh", "/etc/passwd", "C:\Windows\System32").
	expandedPat := config.ExpandPath(pat)
	slashPat := NormalizeSlashPath(pat)
	slashExpanded := NormalizeSlashPath(expandedPat)

	// Check literal cross-platform POSIX/tilde patterns even when running on Windows.
	if strings.HasPrefix(slashPat, "~/") {
		suffix := strings.ToLower(strings.TrimPrefix(slashPat, "~"))
		lowerRaw := strings.ToLower(slashRaw)
		lowerRes := strings.ToLower(slashResolved)
		if strings.EqualFold(slashRaw, slashPat) ||
			strings.HasPrefix(lowerRaw, strings.ToLower(slashPat)+"/") ||
			strings.HasSuffix(lowerRaw, suffix) ||
			strings.Contains(lowerRaw, suffix+"/") ||
			strings.HasSuffix(lowerRes, suffix) ||
			strings.Contains(lowerRes, suffix+"/") {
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

	// Compare OS-resolved paths.
	if resolvedPat, err := ResolvePathForSandbox(expandedPat, resolveSymlink); err == nil {
		if IsSubPath(resolved, resolvedPat) {
			return true
		}
	}

	if runtime.GOOS == "windows" {
		if MatchGlob(strings.ToLower(slashExpanded), strings.ToLower(slashResolved), true) {
			return true
		}
	} else {
		if MatchGlob(slashExpanded, slashResolved, false) {
			return true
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
			// Skip http/https URLs in generic uri keys unless file://.
			lowerVal := strings.ToLower(strings.TrimSpace(val))
			if strings.HasPrefix(lowerVal, "http://") || strings.HasPrefix(lowerVal, "https://") ||
				strings.HasPrefix(lowerVal, "ws://") || strings.HasPrefix(lowerVal, "wss://") {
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
	if strings.Contains(trimmed, "..") || strings.Contains(lower, "%2e%2e") {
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

// CheckShell inspects all string arguments for dangerous shell command signatures.
func CheckShell(cfg config.ShellConfig, args map[string]any) *Violation {
	if !cfg.Enabled {
		return nil
	}
	action := cfg.Action
	if action == "" {
		action = config.ActionDeny
	}

	var customRegexes []*regexp.Regexp
	for _, pat := range cfg.DeniedPatterns {
		if re, err := regexp.Compile(pat); err == nil {
			customRegexes = append(customRegexes, re)
		}
	}

	for _, text := range collectAllStrings(args) {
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

// --- SQL Guard ---

var (
	sqlBlockCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)
	sqlLineCommentRe  = regexp.MustCompile(`(?m)--[^\n]*`)
	sqlDropRe         = regexp.MustCompile(`(?i)\bDROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW|FUNCTION|PROCEDURE|TRIGGER|USER|ROLE)\b`)
	sqlTruncateRe     = regexp.MustCompile(`(?i)\bTRUNCATE\s+(?:TABLE\s+)?["'\x60\w.]+`)
	sqlAlterRe        = regexp.MustCompile(`(?i)\bALTER\s+(?:TABLE|DATABASE|SCHEMA|USER|ROLE)\b`)
	sqlDangerousExtRe = regexp.MustCompile(`(?i)(?:\bEXEC(?:UTE)?\s+xp_cmdshell\b|\bINTO\s+(?:OUTFILE|DUMPFILE)\b|\bGRANT\s+ALL\b)`)
	sqlDeleteRe       = regexp.MustCompile(`(?i)\bDELETE\s+FROM\s+["'\x60\w.]+`)
	sqlUpdateRe       = regexp.MustCompile(`(?i)\bUPDATE\s+["'\x60\w.]+\s+SET\b`)
	sqlWhereRe        = regexp.MustCompile(`(?i)\bWHERE\b`)
	sqlTautologyRe    = regexp.MustCompile(`(?i)\bWHERE\s+(?:1\s*=\s*1|true|'[^']*'\s*=\s*'[^']*')\s*(?:$|;)`)
)

// CheckSQL detects destructive SQL DDL/DML operations and unguarded DELETE/UPDATE queries.
func CheckSQL(cfg config.SQLConfig, args map[string]any) *Violation {
	if !cfg.Enabled {
		return nil
	}
	action := cfg.Action
	if action == "" {
		action = config.ActionDeny
	}

	for _, raw := range collectAllStrings(args) {
		// Check both space-replaced and empty-replaced block comments to catch both
		// whitespace-substituting (DELETE/*x*/FROM) and token-splitting (DR/**/OP TABLE) evasion.
		variants := []string{
			sqlLineCommentRe.ReplaceAllString(sqlBlockCommentRe.ReplaceAllString(raw, " "), " "),
			sqlLineCommentRe.ReplaceAllString(sqlBlockCommentRe.ReplaceAllString(raw, ""), " "),
		}

		for _, cleaned := range variants {
			if !cfg.AllowDestructive {
				if sqlDropRe.MatchString(cleaned) {
					return &Violation{
						Category: "sql",
						Rule:     "SQL_DESTRUCTIVE_DROP",
						Severity: "critical",
						Reason:   "Destructive SQL DROP statement blocked by SQL Guard",
						Action:   action,
					}
				}
				if sqlTruncateRe.MatchString(cleaned) {
					return &Violation{
						Category: "sql",
						Rule:     "SQL_DESTRUCTIVE_TRUNCATE",
						Severity: "critical",
						Reason:   "Destructive SQL TRUNCATE statement blocked by SQL Guard",
						Action:   action,
					}
				}
				if sqlAlterRe.MatchString(cleaned) {
					return &Violation{
						Category: "sql",
						Rule:     "SQL_DESTRUCTIVE_ALTER",
						Severity: "high",
						Reason:   "Schema-mutating SQL ALTER statement blocked by SQL Guard",
						Action:   action,
					}
				}
				if sqlDangerousExtRe.MatchString(cleaned) {
					return &Violation{
						Category: "sql",
						Rule:     "SQL_DANGEROUS_PRIVILEGE",
						Severity: "critical",
						Reason:   "Dangerous SQL privilege/file-write operation blocked by SQL Guard",
						Action:   action,
					}
				}
			}

			if cfg.RequireWhereOnWrite {
				for _, stmt := range strings.Split(cleaned, ";") {
					stmt = strings.TrimSpace(stmt)
					if stmt == "" {
						continue
					}
					if sqlDeleteRe.MatchString(stmt) {
						if !sqlWhereRe.MatchString(stmt) || sqlTautologyRe.MatchString(stmt) {
							return &Violation{
								Category: "sql",
								Rule:     "SQL_DELETE_WITHOUT_WHERE",
								Severity: "critical",
								Reason:   "SQL DELETE without a restrictive WHERE clause blocked by SQL Guard",
								Action:   action,
							}
						}
					}
					if sqlUpdateRe.MatchString(stmt) {
						if !sqlWhereRe.MatchString(stmt) || sqlTautologyRe.MatchString(stmt) {
							return &Violation{
								Category: "sql",
								Rule:     "SQL_UPDATE_WITHOUT_WHERE",
								Severity: "high",
								Reason:   "SQL UPDATE without a restrictive WHERE clause blocked by SQL Guard",
								Action:   action,
							}
						}
					}
				}
			}
		}
	}
	return nil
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
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if h == "" {
			continue
		}

		// Parse standard or obfuscated IP formats (decimal/hex/octal IPv4).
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
			if isIP && isNonPublicIP(ip) {
				return &Violation{
					Category: "network",
					Rule:     "SSRF_PRIVATE_IP",
					Severity: "high",
					Reason:   fmt.Sprintf("Access to loopback/private/link-local IP %q (%s) blocked by SSRF Guard", host, ip.String()),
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

func isNonPublicIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		isCarrierGradeNAT(addr)
}

func isCarrierGradeNAT(addr netip.Addr) bool {
	// 100.64.0.0/10 (RFC 6598, includes Alibaba metadata 100.100.100.200)
	if !addr.Is4() {
		return false
	}
	b := addr.As4()
	return b[0] == 100 && b[1] >= 64 && b[1] <= 127
}

func collectAllStrings(args map[string]any) []string {
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch val := v.(type) {
		case string:
			if val != "" {
				out = append(out, val)
			}
		case []any:
			for _, item := range val {
				walk(item)
			}
		case map[string]any:
			for _, item := range val {
				walk(item)
			}
		}
	}
	for _, v := range args {
		walk(v)
	}
	return out
}
