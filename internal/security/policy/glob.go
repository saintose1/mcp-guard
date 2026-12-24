package policy

import (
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
		if pi < len(p) && (p[pi] == '?' || p[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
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
		trimmed := stripFileScheme(candidate)
		if strings.HasPrefix(trimmed, `\\?\`) || strings.HasPrefix(trimmed, `\\.\`) {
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

// ResolvePathForSandbox normalizes a candidate path to an absolute OS path and,
// when resolveSymlinks is true, resolves symlinks even when the leaf file does not exist yet.
func ResolvePathForSandbox(raw string, resolveSymlinks bool) (string, error) {
	decoded, _ := DecodePathIteratively(raw)
	stripped := stripFileScheme(strings.TrimSpace(decoded))
	expanded := config.ExpandPath(stripped)
	// Normalize foreign separators before filepath.Clean.
	osPath := filepath.FromSlash(strings.ReplaceAll(expanded, `\`, "/"))
	cleaned := filepath.Clean(osPath)

	absPath, err := filepath.Abs(cleaned)
	if err != nil {
		return cleaned, err
	}
	if !resolveSymlinks {
		return absPath, nil
	}
	return evalSymlinksAllowMissingLeaf(absPath), nil
}

// evalSymlinksAllowMissingLeaf resolves symlinks on the longest existing ancestor
// of path and reattaches any non-existent suffix segments.
func evalSymlinksAllowMissingLeaf(absPath string) string {
	if resolved, err := filepath.EvalSymlinks(absPath); err == nil {
		return filepath.Clean(resolved)
	}

	var tail []string
	curr := absPath
	for {
		parent := filepath.Dir(curr)
		if parent == curr {
			// Reached filesystem root without resolving.
			return absPath
		}
		tail = append(tail, filepath.Base(curr))
		curr = parent
		if resolved, err := filepath.EvalSymlinks(curr); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
	}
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
	return strings.HasPrefix(t, b+"/")
}
