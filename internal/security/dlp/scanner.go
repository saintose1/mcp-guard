package dlp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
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
	name            string
	severity        string
	re              *regexp.Regexp
	valueGroup      int // 0 = replace full match; >0 = replace only capture group valueGroup
	requireEntropy  bool
	minLength       int
}

// Scanner detects and redacts secrets bidirectionally inside structured JSON or plain text.
type Scanner struct {
	rules            []rule
	entropyThreshold float64
	enabled          bool
}

var placeholderWords = []string{
	"redacted", "example", "placeholder", "changeme", "your_api_key",
	"your-api-key", "insert_here", "replace_me", "dummy", "xxxxxx",
	"00000000", "12345678", "password123", "test_secret", "fake_value",
}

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

// ScanAndRedactString detects secrets in text and, if redact is true, replaces them with
// [REDACTED:<TYPE>] placeholders.
func (s *Scanner) ScanAndRedactString(text, location string, redact bool) (string, []Finding, bool) {
	if !s.enabled || text == "" {
		return text, nil, false
	}

	current := text
	var findings []Finding
	changed := false

	for _, r := range s.rules {
		if r.valueGroup == 0 {
			matches := r.re.FindAllStringIndex(current, -1)
			if len(matches) == 0 {
				continue
			}
			var sb strings.Builder
			sb.Grow(len(current))
			last := 0
			ruleMatched := false
			for _, idx := range matches {
				secretVal := current[idx[0]:idx[1]]
				if strings.HasPrefix(secretVal, "[REDACTED:") {
					continue
				}
				if r.requireEntropy && !s.isHighEntropySecret(secretVal, r.minLength) {
					continue
				}
				ruleMatched = true
				findings = append(findings, Finding{
					Type:     r.name,
					Severity: r.severity,
					Location: location,
					Masked:   maskPreview(secretVal),
				})
				if redact {
					sb.WriteString(current[last:idx[0]])
					sb.WriteString("[REDACTED:" + r.name + "]")
					last = idx[1]
				}
			}
			if ruleMatched && redact {
				sb.WriteString(current[last:])
				current = sb.String()
				changed = true
			}
		} else {
			submatches := r.re.FindAllStringSubmatchIndex(current, -1)
			if len(submatches) == 0 {
				continue
			}
			var sb strings.Builder
			sb.Grow(len(current))
			last := 0
			ruleMatched := false
			for _, idx := range submatches {
				gStart, gEnd := idx[2*r.valueGroup], idx[2*r.valueGroup+1]
				if gStart < 0 || gEnd < 0 {
					continue
				}
				secretVal := current[gStart:gEnd]
				if strings.HasPrefix(secretVal, "[REDACTED:") {
					continue
				}
				if r.requireEntropy && !s.isHighEntropySecret(secretVal, r.minLength) {
					continue
				}
				ruleMatched = true
				findings = append(findings, Finding{
					Type:     r.name,
					Severity: r.severity,
					Location: location,
					Masked:   maskPreview(secretVal),
				})
				if redact {
					sb.WriteString(current[last:gStart])
					sb.WriteString("[REDACTED:" + r.name + "]")
					last = gEnd
				}
			}
			if ruleMatched && redact {
				sb.WriteString(current[last:])
				current = sb.String()
				changed = true
			}
		}
	}

	return current, findings, changed
}

// ScanAndRedactJSON recursively walks a JSON payload, scans all string values,
// and redacts matched secrets in-place without breaking JSON syntax or structure.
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
		for k, item := range val {
			childLoc := k
			if loc != "" {
				childLoc = loc + "." + k
			}
			// Also detect sensitive JSON object key/value pairs like {"password": "<high-entropy>"}
			if strVal, ok := item.(string); ok && isSensitiveFieldName(k) && !strings.HasPrefix(strVal, "[REDACTED:") {
				// First check specific provider patterns; if none matched, apply entropy check on the value itself.
				out, fs, ch := s.ScanAndRedactString(strVal, childLoc, redact)
				if len(fs) > 0 {
					*findings = append(*findings, fs...)
					if ch {
						*changed = true
						val[k] = out
					}
					continue
				}
				if s.isHighEntropySecret(strVal, 12) {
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

func (s *Scanner) isHighEntropySecret(val string, minLen int) bool {
	if len(val) < minLen {
		return false
	}
	lower := strings.ToLower(val)
	if strings.Contains(lower, "redacted") {
		return false
	}
	for _, ph := range placeholderWords {
		if strings.Contains(lower, ph) {
			return false
		}
	}
	// Avoid flagging ordinary URLs or file paths as generic secrets.
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.Contains(val, " ") {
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
