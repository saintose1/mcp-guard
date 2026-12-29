package dlp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"

	"github.com/saintose1/mcp-guard/internal/config"
)

// Finding describes a detected secret in an outbound or inbound payload.
type Finding struct {
	Type     string `json:"type"`
	Severity string `json:"severity"`
	Location string `json:"location"`
	Masked   string `json:"masked"`
}

type rule struct {
	name           string
	severity       string
	re             *regexp.Regexp
	valueGroup     int // 0 = replace full match; >0 = replace only capture group valueGroup
	requireEntropy bool
	minLength      int
}

// Scanner detects and redacts secrets bidirectionally inside structured JSON or plain text.
type Scanner struct {
	rules            []rule
	entropyThreshold float64
	enabled          bool
}

var exactPlaceholders = map[string]struct{}{
	"redacted": {}, "example": {}, "placeholder": {}, "changeme": {},
	"your_api_key": {}, "your-api-key": {}, "insert_here": {}, "replace_me": {},
	"dummy": {}, "password123": {}, "test_secret": {}, "fake_value": {},
	"your_token_here": {}, "your_secret_here": {}, "not_a_secret": {},
}

var (
	uuidRe    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hexHashRe = regexp.MustCompile(`(?i)^[0-9a-f]{32,128}$`)
)

// NewScanner compiles built-in and custom DLP rules from configuration.
func NewScanner(cfg config.DLPConfig) (*Scanner, error) {
	disabled := make(map[string]struct{}, len(cfg.DisabledRules))
	for _, name := range cfg.DisabledRules {
		disabled[strings.ToUpper(strings.TrimSpace(name))] = struct{}{}
	}

	threshold := cfg.EntropyThreshold
	if threshold <= 0 {
		threshold = 3.8
	}

	builtIn := []rule{
		{
			name:     "PEM_PRIVATE_KEY",
			severity: "critical",
			re:       regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		},
		{
			name:     "ANTHROPIC_API_KEY",
			severity: "critical",
			re:       regexp.MustCompile(`\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b`),
		},
		{
			name:     "OPENAI_API_KEY",
			severity: "critical",
			re:       regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b`),
		},
		{
			name:     "AWS_ACCESS_KEY",
			severity: "critical",
			re:       regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`),
		},
		{
			name:     "GITHUB_TOKEN",
			severity: "critical",
			re:       regexp.MustCompile(`\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{22,255})\b`),
		},
		{
			name:     "GOOGLE_API_KEY",
			severity: "high",
			re:       regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
		},
		{
			name:     "SLACK_TOKEN",
			severity: "high",
			re:       regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{16,}\b`),
		},
		{
			name:     "STRIPE_SECRET_KEY",
			severity: "critical",
			re:       regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b`),
		},
		{
			name:     "JWT_TOKEN",
			severity: "high",
			re:       regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
		},
		{
			// Credentials embedded in URI/DSN userinfo (postgres://user:pass@host, redis://:pass@host, https://user:tok@host) (MG-076).
			name:       "DSN_CREDENTIALS",
			severity:   "high",
			re:         regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|https?|ftp|sftp)://[^/\s@:]*:([^\s@/?#]{6,})@`),
			valueGroup: 1,
		},
		{
			name:           "BEARER_TOKEN",
			severity:       "high",
			re:             regexp.MustCompile(`(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{20,})\b`),
			valueGroup:     1,
			requireEntropy: true,
			minLength:      20,
		},
		{
			name:           "GENERIC_SECRET",
			severity:       "high",
			re:             regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|aws_secret_access_key)\b\s*[:=]\s*["']?([A-Za-z0-9/+_.~@#$%^&*!-]{12,})["']?`),
			valueGroup:     1,
			requireEntropy: true,
			minLength:      12,
		},
	}

	rules := make([]rule, 0, len(builtIn)+len(cfg.CustomPatterns))
	for _, r := range builtIn {
		if _, skip := disabled[strings.ToUpper(r.name)]; skip {
			continue
		}
		rules = append(rules, r)
	}

	for _, cp := range cfg.CustomPatterns {
		name := strings.ToUpper(strings.TrimSpace(cp.Name))
		if name == "" || cp.Pattern == "" {
			continue
		}
		compiled, err := regexp.Compile(cp.Pattern)
		if err != nil {
			return nil, fmt.Errorf("compile custom DLP pattern %q: %w", cp.Name, err)
		}
		sev := cp.Severity
		if sev == "" {
			sev = "high"
		}
		rules = append(rules, rule{
			name:     name,
			severity: sev,
			re:       compiled,
		})
	}

	return &Scanner{
		rules:            rules,
		entropyThreshold: threshold,
		enabled:          cfg.Enabled,
	}, nil
}

type matchSpan struct {
	start    int
	end      int
	priority int
	rule     rule
	secret   string
}

// ScanAndRedactString collects all matches against the ORIGINAL input text first,
// resolves overlapping intervals deterministically, and performs single-pass redaction
// so redact=true and redact=false always yield identical finding sets (MG-074).
func (s *Scanner) ScanAndRedactString(text, location string, redact bool) (string, []Finding, bool) {
	if !s.enabled || text == "" {
		return text, nil, false
	}

	var spans []matchSpan
	for prio, r := range s.rules {
		if r.valueGroup == 0 {
			for _, idx := range r.re.FindAllStringIndex(text, -1) {
				secretVal := text[idx[0]:idx[1]]
				if strings.HasPrefix(secretVal, "[REDACTED:") {
					continue
				}
				if r.requireEntropy && !s.isHighEntropySecret(secretVal, r.minLength) {
					continue
				}
				spans = append(spans, matchSpan{
					start:    idx[0],
					end:      idx[1],
					priority: prio,
					rule:     r,
					secret:   secretVal,
				})
			}
		} else {
			for _, idx := range r.re.FindAllStringSubmatchIndex(text, -1) {
				gStart, gEnd := idx[2*r.valueGroup], idx[2*r.valueGroup+1]
				if gStart < 0 || gEnd < 0 {
					continue
				}
				secretVal := text[gStart:gEnd]
				if strings.HasPrefix(secretVal, "[REDACTED:") {
					continue
				}
				if r.requireEntropy && !s.isHighEntropySecret(secretVal, r.minLength) {
					continue
				}
				spans = append(spans, matchSpan{
					start:    gStart,
					end:      gEnd,
					priority: prio,
					rule:     r,
					secret:   secretVal,
				})
			}
		}
	}

	if len(spans) == 0 {
		return text, nil, false
	}

	// Deterministic overlap resolution: prefer earlier start, then higher rule priority
	// (lower priority index), then longer match (MG-074).
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		if spans[i].priority != spans[j].priority {
			return spans[i].priority < spans[j].priority
		}
		return (spans[i].end - spans[i].start) > (spans[j].end - spans[j].start)
	})

	selected := make([]matchSpan, 0, len(spans))
	for _, sp := range spans {
		if len(selected) > 0 {
			prev := selected[len(selected)-1]
			if sp.start < prev.end {
				// If a higher-priority rule is strictly contained inside or overlaps a lower-priority rule,
				// keep the higher-priority match when they share the exact start; otherwise keep the earlier winner.
				if sp.priority < prev.priority && sp.start == prev.start {
					selected[len(selected)-1] = sp
				}
				continue
			}
		}
		selected = append(selected, sp)
	}

	findings := make([]Finding, 0, len(selected))
	for _, sp := range selected {
		findings = append(findings, Finding{
			Type:     sp.rule.name,
			Severity: sp.rule.severity,
			Location: location,
			Masked:   maskPreview(sp.secret),
		})
	}

	if !redact {
		return text, findings, false
	}

	var sb strings.Builder
	sb.Grow(len(text))
	last := 0
	for _, sp := range selected {
		sb.WriteString(text[last:sp.start])
		sb.WriteString("[REDACTED:" + sp.rule.name + "]")
		last = sp.end
	}
	sb.WriteString(text[last:])
	return sb.String(), findings, true
}

// ScanAndRedactJSON recursively walks a JSON payload, scans all string values AND dynamic
// object keys (MG-076), and redacts matched secrets in-place without breaking JSON syntax.
func (s *Scanner) ScanAndRedactJSON(raw json.RawMessage, rootLoc string, redact bool) (json.RawMessage, []Finding, bool, error) {
	if !s.enabled || len(bytes.TrimSpace(raw)) == 0 {
		return raw, nil, false, nil
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return raw, nil, false, fmt.Errorf("decode JSON for DLP scan: %w", err)
	}

	var findings []Finding
	changed := false
	updated := s.walkJSON(parsed, rootLoc, redact, &findings, &changed)
	if !changed || !redact {
		return raw, findings, changed, nil
	}

	out, err := json.Marshal(updated)
	if err != nil {
		return raw, findings, false, fmt.Errorf("re-marshal JSON after DLP redaction: %w", err)
	}
	return out, findings, true, nil
}

func (s *Scanner) walkJSON(v any, loc string, redact bool, findings *[]Finding, changed *bool) any {
	switch val := v.(type) {
	case string:
		out, fs, ch := s.ScanAndRedactString(val, loc, redact)
		if len(fs) > 0 {
			*findings = append(*findings, fs...)
		}
		if ch {
			*changed = true
			return out
		}
		return val
	case []any:
		for i, item := range val {
			val[i] = s.walkJSON(item, fmt.Sprintf("%s[%d]", loc, i), redact, findings, changed)
		}
		return val
	case map[string]any:
		// Sort keys for deterministic traversal and key-redaction handling.
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		var renamed map[string]string
		for _, k := range keys {
			item := val[k]
			safeKeyLabel := k
			// Check object keys for embedded secrets without leaking the secret into Location (MG-076).
			redactedKey, keyFindings, keyChanged := s.ScanAndRedactString(k, loc+".<key>", redact)
			if len(keyFindings) > 0 {
				*findings = append(*findings, keyFindings...)
				safeKeyLabel = "<redacted_key>"
				if keyChanged && redact {
					if renamed == nil {
						renamed = make(map[string]string)
					}
					targetKey := redactedKey
					for suffix := 2; ; suffix++ {
						if _, exists := val[targetKey]; !exists || targetKey == k {
							break
						}
						targetKey = fmt.Sprintf("%s_%d", redactedKey, suffix)
					}
					renamed[k] = targetKey
					*changed = true
				}
			}

			childLoc := safeKeyLabel
			if loc != "" {
				childLoc = loc + "." + safeKeyLabel
			}

			// Detect sensitive JSON object key/value pairs like {"password": "<high-entropy>"}
			if strVal, ok := item.(string); ok && isSensitiveFieldName(k) && !strings.HasPrefix(strVal, "[REDACTED:") {
				out, fs, ch := s.ScanAndRedactString(strVal, childLoc, redact)
				if len(fs) > 0 {
					*findings = append(*findings, fs...)
					if ch {
						*changed = true
						val[k] = out
					}
					continue
				}
				if s.isHighEntropySecretInSensitiveField(strVal, 12) {
					*findings = append(*findings, Finding{
						Type:     "GENERIC_SECRET",
						Severity: "high",
						Location: childLoc,
						Masked:   maskPreview(strVal),
					})
					if redact {
						*changed = true
						val[k] = "[REDACTED:GENERIC_SECRET]"
					}
					continue
				}
			}
			val[k] = s.walkJSON(item, childLoc, redact, findings, changed)
		}
		for oldK, newK := range renamed {
			val[newK] = val[oldK]
			delete(val, oldK)
		}
		return val
	default:
		return val
	}
}

func isSensitiveFieldName(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	switch lower {
	case "password", "passwd", "pwd", "secret", "api_key", "apikey", "api-key",
		"access_token", "auth_token", "token", "private_key", "client_secret",
		"aws_secret_access_key", "bearer":
		return true
	default:
		return strings.HasSuffix(lower, "_secret") ||
			strings.HasSuffix(lower, "_token") ||
			strings.HasSuffix(lower, "_password") ||
			strings.HasSuffix(lower, "_api_key")
	}
}

func isPlaceholderValue(val string) bool {
	lower := strings.ToLower(strings.TrimSpace(val))
	if lower == "" {
		return true
	}
	if strings.HasPrefix(lower, "[redacted:") && strings.HasSuffix(lower, "]") {
		return true
	}
	if _, ok := exactPlaceholders[lower]; ok {
		return true
	}
	// Whole-token placeholder patterns (e.g. "xxx...", "000...", "<YOUR_API_KEY>", "${API_KEY}").
	if strings.HasPrefix(lower, "<") && strings.HasSuffix(lower, ">") {
		return true
	}
	if strings.HasPrefix(lower, "${") && strings.HasSuffix(lower, "}") {
		return true
	}
	// Check if string is composed of <= 2 unique characters (e.g. "xxxxxxxxxxxx", "000000000000").
	uniq := make(map[byte]struct{}, 4)
	for i := 0; i < len(lower); i++ {
		uniq[lower[i]] = struct{}{}
		if len(uniq) > 2 {
			break
		}
	}
	if len(uniq) <= 2 {
		return true
	}
	// Delimiter-separated placeholder words only when the whole value is composed of placeholder tokens
	// (avoids MG-075 bypass where a real secret happens to contain "dummy" or "example" as a random substring).
	tokens := strings.FieldsFunc(lower, func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == ' '
	})
	if len(tokens) > 0 && len(tokens) <= 4 {
		allPlaceholder := true
		for _, tok := range tokens {
			switch tok {
			case "your", "my", "test", "fake", "dummy", "sample", "example", "placeholder",
				"changeme", "replace", "me", "insert", "here", "api", "key", "token", "secret", "password", "value", "redacted":
			default:
				allPlaceholder = false
			}
		}
		if allPlaceholder {
			return true
		}
	}
	return false
}

func (s *Scanner) isHighEntropySecret(val string, minLen int) bool {
	if len(val) < minLen || isPlaceholderValue(val) {
		return false
	}
	lower := strings.ToLower(val)
	// Avoid flagging ordinary URLs, file paths, or multi-word prose as generic secrets.
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.Contains(val, " ") {
		return false
	}
	// Exclude bare UUIDs and pure lowercase hex hashes in non-sensitive contexts (MG-075).
	if uuidRe.MatchString(val) || hexHashRe.MatchString(val) {
		return false
	}
	return ShannonEntropy(val) >= s.entropyThreshold
}

func (s *Scanner) isHighEntropySecretInSensitiveField(val string, minLen int) bool {
	if len(val) < minLen || isPlaceholderValue(val) {
		return false
	}
	lower := strings.ToLower(val)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.Contains(val, " ") {
		return false
	}
	// In an explicitly named sensitive field (e.g. api_key, secret, password, token),
	// still allow UUIDs (common non-secret correlation IDs) if field is "token"? No: keep UUID excluded
	// only if it's a pure UUID without secret prefix, while ALLOWING hex secrets (like 64-hex API secrets) (MG-075).
	if uuidRe.MatchString(val) {
		return false
	}
	return ShannonEntropy(val) >= s.entropyThreshold
}

// ShannonEntropy calculates the Shannon entropy in bits per character.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := make(map[byte]int, 64)
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	length := float64(len(s))
	entropy := 0.0
	for _, c := range counts {
		p := float64(c) / length
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func maskPreview(secret string) string {
	if len(secret) <= 8 {
		return "****"
	}
	return secret[:4] + "..." + secret[len(secret)-4:]
}
