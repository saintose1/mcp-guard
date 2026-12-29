package policy

import (
	"fmt"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/saintose1/mcp-guard/internal/config"
)

// MatchGlob matches s against a glob pattern supporting '*' (any sequence) and '?' (single char).
func MatchGlob(pattern, s string, caseInsensitive bool) bool {
	if caseInsensitive {
		pattern = strings.ToLower(pattern)
		s = strings.ToLower(s)
	}
	return matchGlobRunes([]rune(pattern), []rune(s))
}

func matchGlobRunes(p, s []rune) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0

	for si < len(s) {
		// Evaluate wildcard '*' BEFORE literal character equality so a literal '*'
		// in the input string never suppresses wildcard backtracking (MG-080).
		if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if pi < len(p) && (p[pi] == '?' || p[pi] == s[si]) {
			pi++
			si++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// DecodePathIteratively URL-decodes a candidate path up to 3 iterations to catch
// single- and double-encoded path traversal payloads (e.g. %2e%2e%2f, %252e%252e%255c).
func DecodePathIteratively(raw string) (decoded string, encodedSuspicious bool) {
	curr := raw
	for i := 0; i < 3; i++ {
		next, err := url.PathUnescape(curr)
		if err != nil || next == curr {
			break
		}
		if next != curr {
			lower := strings.ToLower(curr)
			if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") ||
				strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
				encodedSuspicious = true
			}
		}
		curr = next
	}
	return curr, encodedSuspicious
}

// HasTraversalSequence reports whether a path contains null bytes, parent traversal (".."),
// or Windows device/UNC escape prefixes before cleaning.
func HasTraversalSequence(raw string) bool {
	decoded, encodedSuspicious := DecodePathIteratively(raw)
	for _, candidate := range []string{raw, decoded} {
		if strings.ContainsRune(candidate, '\x00') {
			return true
		}
		// Strip file:// URI prefix before checking UNC/device paths.
		trimmed := stripFileScheme(strings.TrimSpace(candidate))
		if strings.HasPrefix(trimmed, `\\?\`) || strings.HasPrefix(trimmed, `\\.\`) {
			return true
		}
		if strings.HasPrefix(trimmed, `\\`) || strings.HasPrefix(trimmed, "//") {
			return true
		}
		norm := strings.ReplaceAll(trimmed, `\`, "/")
		for _, seg := range strings.Split(norm, "/") {
			if seg == ".." {
				return true
			}
		}
	}
	if encodedSuspicious {
		norm := strings.ReplaceAll(stripFileScheme(decoded), `\`, "/")
		for _, seg := range strings.Split(norm, "/") {
			if seg == ".." {
				return true
			}
		}
	}
	return false
}

func stripFileScheme(s string) string {
	lower := strings.ToLower(strings.TrimSpace(s))
	if !strings.HasPrefix(lower, "file://") {
		return s
	}
	u, err := url.Parse(s)
	if err != nil {
		return strings.TrimPrefix(s, "file://")
	}
	p := u.Path
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		p = "//" + u.Host + p
	}
	// On Windows, file:///C:/foo parses u.Path as "/C:/foo".
	if len(p) >= 3 && p[0] == '/' && isASCIIAlpha(p[1]) && p[2] == ':' {
		p = p[1:]
	}
	return p
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isDriveRelativePath(p string) bool {
	return len(p) >= 2 && isASCIIAlpha(p[0]) && p[1] == ':' && (len(p) == 2 || (p[2] != '/' && p[2] != '\\'))
}

// ResolvePathForSandbox normalizes a candidate path to an absolute OS path and,
// when resolveSymlinks is true, resolves symlinks on existing components while
// returning explicit errors for permission failures, symlink loops, or unresolvable roots (MG-035).
func ResolvePathForSandbox(raw string, resolveSymlinks bool) (string, error) {
	return resolvePathForSandboxMemo(raw, resolveSymlinks, nil)
}

// resolvePathForSandboxMemo uses an optional per-decision ancestor symlink cache (MG-095)
// that lives ONLY for the duration of a single CheckFilesystem call so dynamic symlink/junction
// swaps between calls are always detected immediately.
func resolvePathForSandboxMemo(raw string, resolveSymlinks bool, memo map[string]string) (string, error) {
	decoded, _ := DecodePathIteratively(raw)
	stripped := stripFileScheme(strings.TrimSpace(decoded))
	if stripped == "" {
		return "", fmt.Errorf("empty path")
	}
	if strings.ContainsRune(stripped, '\x00') {
		return "", fmt.Errorf("path contains NUL byte")
	}
	if isDriveRelativePath(stripped) {
		return "", fmt.Errorf("ambiguous drive-relative path %q", raw)
	}
	if strings.HasPrefix(stripped, `\\`) || strings.HasPrefix(stripped, "//") {
		return "", fmt.Errorf("UNC/network path %q cannot be verified in local sandbox", raw)
	}

	expanded := config.ExpandPath(stripped)
	// Normalize foreign separators before filepath.Clean.
	osPath := filepath.FromSlash(strings.ReplaceAll(expanded, `\`, "/"))
	cleaned := filepath.Clean(osPath)

	absPath, err := filepath.Abs(cleaned)
	if err != nil {
		return "", fmt.Errorf("resolve absolute path %q: %w", raw, err)
	}
	if !resolveSymlinks {
		return absPath, nil
	}
	return evalSymlinksAllowMissingLeafMemo(absPath, memo)
}

// evalSymlinksAllowMissingLeafMemo resolves symlinks on the longest existing ancestor
// of absPath and reattaches non-existent suffix segments, optionally memoizing resolved
// ancestors within a single decision call (MG-035, MG-095).
func evalSymlinksAllowMissingLeafMemo(absPath string, memo map[string]string) (string, error) {
	if memo != nil {
		if cached, ok := memo[absPath]; ok {
			return cached, nil
		}
	}
	resolved, err := filepath.EvalSymlinks(absPath)
	if err == nil {
		clean := filepath.Clean(resolved)
		if memo != nil {
			memo[absPath] = clean
		}
		return clean, nil
	}
	if !isMissingPathError(err) {
		return "", fmt.Errorf("resolve symlinks for %q: %w", absPath, err)
	}

	var tail []string
	curr := absPath
	lastErr := err
	for depth := 0; depth < 256; depth++ {
		parent := filepath.Dir(curr)
		if parent == curr {
			return "", fmt.Errorf("unable to resolve filesystem root %q: %w", curr, lastErr)
		}
		tail = append(tail, filepath.Base(curr))
		curr = parent

		if memo != nil {
			if cachedParent, ok := memo[curr]; ok {
				parts := make([]string, 0, len(tail)+1)
				parts = append(parts, cachedParent)
				for i := len(tail) - 1; i >= 0; i-- {
					parts = append(parts, tail[i])
				}
				out := filepath.Clean(filepath.Join(parts...))
				memo[absPath] = out
				return out, nil
			}
		}

		resolved, err = filepath.EvalSymlinks(curr)
		if err == nil {
			cleanParent := filepath.Clean(resolved)
			if memo != nil {
				memo[curr] = cleanParent
			}
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, cleanParent)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			out := filepath.Clean(filepath.Join(parts...))
			if memo != nil {
				memo[absPath] = out
			}
			return out, nil
		}
		if !isMissingPathError(err) {
			return "", fmt.Errorf("resolve ancestor %q: %w", curr, err)
		}
		lastErr = err
	}
	return "", fmt.Errorf("path nesting limit exceeded while resolving %q", absPath)
}

// NormalizeSlashPath converts a path to forward slashes for cross-platform matching.
func NormalizeSlashPath(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	for strings.Contains(s, "//") && !strings.HasPrefix(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	if len(s) > 1 {
		s = strings.TrimRight(s, "/")
	}
	return s
}

// IsSubPath reports whether target equals base or is nested inside base.
func IsSubPath(target, base string) bool {
	t := NormalizeSlashPath(target)
	b := NormalizeSlashPath(base)
	if runtime.GOOS == "windows" {
		t = strings.ToLower(t)
		b = strings.ToLower(b)
	}
	if t == b {
		return true
	}
	if b == "/" {
		return strings.HasPrefix(t, "/")
	}
	if runtime.GOOS == "windows" && strings.HasSuffix(b, ":") {
		return strings.HasPrefix(t, b+"/")
	}
	return strings.HasPrefix(t, b+"/")
}
