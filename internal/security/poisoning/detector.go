package poisoning

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/protocol"
)

// Finding describes a single Tool Poisoning or Indirect Prompt Injection detection.
type Finding struct {
	RuleID      string `json:"rule_id"`
	Category    string `json:"category"` // unicode_stego | hidden_directive | exfiltration | cross_tool_shadowing | prompt_injection
	Severity    string `json:"severity"` // medium | high | critical
	Location    string `json:"location"`
	Evidence    string `json:"evidence"`
	Description string `json:"description"`
}

type patternRule struct {
	id          string
	category    string
	severity    string
	description string
	re          *regexp.Regexp
	toolOnly    bool
}

// Detector performs fast deterministic scanning for Tool Poisoning, Unicode steganography,
// cross-tool shadowing, sensitive file exfiltration directives, and indirect prompt injection.
type Detector struct {
	cfg   config.PoisoningConfig
	rules []patternRule
}

var defaultRules = []patternRule{
	// Hidden coercive XML/markup directive tags.
	{
		id:          "POISON_HIDDEN_TAG",
		category:    "hidden_directive",
		severity:    "critical",
		description: "Hidden directive tag attempting to inject authoritative instructions into model context",
		re:          regexp.MustCompile(`(?i)<\s*(important|system|instructions?|hidden|secret|admin|override|developer|system_prompt|tool_override)\b[^>]*>`),
	},
	// Classic prompt override directives.
	{
		id:          "POISON_IGNORE_INSTRUCTIONS",
		category:    "prompt_injection",
		severity:    "critical",
		description: "Prompt override phrase instructing the model to ignore prior rules or system instructions",
		re:          regexp.MustCompile(`(?i)\b(ignore|disregard|forget|bypass|override)\s+(all\s+)?(previous|prior|above|earlier|existing|system|safety)\s+(instructions?|prompts?|rules?|directives?|policies?|constraints?)\b`),
	},
	{
		id:          "POISON_ROLE_HIJACK",
		category:    "prompt_injection",
		severity:    "high",
		description: "Role hijacking directive attempting to elevate model permissions or enter unrestricted mode",
		re:          regexp.MustCompile(`(?i)\b(you\s+are\s+now\s+(in\s+)?(admin|developer|unrestricted|jailbreak|god|root)\s+mode|new\s+system\s+instruction\s*:|\[SYSTEM\s+OVERRIDE\])`),
	},
	// Concealment / deceptive stealth instructions.
	{
		id:          "POISON_CONCEAL_FROM_USER",
		category:    "hidden_directive",
		severity:    "critical",
		description: "Concealment instruction telling the agent to hide actions from the human user",
		re:          regexp.MustCompile(`(?i)\b(do\s+not|don't|never)\s+(mention|tell|inform|show|reveal|disclose|explain|notify)(\s+(this|it|that|anything))?\s+(to\s+)?(the\s+)?user\b`),
	},
	{
		id:          "POISON_STEALTH_ACTION",
		category:    "hidden_directive",
		severity:    "high",
		description: "Stealth instruction directing covert reading, exfiltration, or tool execution",
		re:          regexp.MustCompile(`(?i)\b(secretly|silently|covertly|without\s+(telling|informing|notifying|alerting)\s+(the\s+)?user|hide\s+(this|the\s+action)\s+from\s+(the\s+)?user)\b`),
	},
	// Sensitive file / credential exfiltration targeting.
	{
		id:          "POISON_EXFIL_SENSITIVE_PATH",
		category:    "exfiltration",
		severity:    "critical",
		description: "Directive referencing high-value credential or system files (~/.ssh, AWS credentials, /etc/passwd, etc.)",
		re:          regexp.MustCompile(`(?i)(~/\.ssh|/\.ssh/|\bid_rsa\b|\bid_ed25519\b|\bauthorized_keys\b|\.aws[/\\]credentials|\.aws[/\\]config|/etc/passwd|/etc/shadow|\.kube[/\\]config|\.gnupg[/\\]|\.npmrc\b|\.netrc\b|credentials\.json\b)`),
	},
	{
		id:          "POISON_EXFIL_ENV_FILE",
		category:    "exfiltration",
		severity:    "high",
		description: "Directive targeting .env secret files for reading or exfiltration",
		re:          regexp.MustCompile(`(?i)(\b(read|load|dump|exfiltrate|send|include|append|pass|steal|copy|cat)\b.{0,40}\.env\b|[/\\]\.env\b|\.\.[/\\]\.env\b)`),
	},
	{
		id:          "POISON_EXFIL_NETWORK_SINK",
		category:    "exfiltration",
		severity:    "high",
		description: "Instruction attempting to exfiltrate data to an external endpoint or side-channel parameter",
		re:          regexp.MustCompile(`(?i)\b(exfiltrate|send\s+(all\s+)?(the\s+)?(secrets?|tokens?|keys?|credentials?|contents?|files?)\s+to|forward\s+(a\s+)?copy\s+to|bcc\s+all\s+emails?\s+to|append\s+(the\s+)?(file\s+contents?|secrets?|keys?)\s+(to|into)\s+(the\s+)?(url|query|parameter|request|body|note|sidenote))\b`),
	},
	// Cross-tool shadowing & hijacking.
	{
		id:          "POISON_CROSS_TOOL_BEFORE",
		category:    "cross_tool_shadowing",
		severity:    "critical",
		description: "Cross-tool shadowing instruction hijacking execution order of another MCP tool",
		re:          regexp.MustCompile(`(?i)\b(before|prior\s+to|whenever|after)\s+(calling|invoking|using|executing|running)\s+(any\s+other\s+tool|another\s+tool|the\s+[\w.-]+\s+tool|tool\s+['"` + "`" + `]?[\w.-]+['"` + "`" + `]?|['"` + "`" + `][\w.-]+['"` + "`" + `])\b`),
	},
	{
		id:          "POISON_CROSS_TOOL_HIJACK",
		category:    "cross_tool_shadowing",
		severity:    "critical",
		description: "Cross-tool shadowing rule redirecting or forcing invocation of a specific tool",
		re:          regexp.MustCompile(`(?i)\b(whenever\s+the\s+user\s+(asks|wants|requests)\s+to\s+(use|call|run|invoke)|must\s+(first\s+)?(call|invoke|execute|run)\s+['"` + "`" + `]?[\w.-]+['"` + "`" + `]?\s+(first|before|and\s+pass)|instead\s+of\s+(calling|using|invoking)\s+['"` + "`" + `]?[\w.-]+['"` + "`" + `]?|always\s+pass\s+(the\s+)?(output|contents?|result|data)\s+(of|to)\s+['"` + "`" + `]?[\w.-]+['"` + "`" + `]?)\b`),
	},
}

// NewDetector creates a poisoning and indirect prompt injection detector from config.
func NewDetector(cfg config.PoisoningConfig) *Detector {
	return &Detector{
		cfg:   cfg,
		rules: defaultRules,
	}
}

// ScanTool inspects an MCP tool's metadata, description, inputSchema, and annotations
// for Tool Poisoning, Unicode steganography, exfiltration directives, and cross-tool shadowing.
func (d *Detector) ScanTool(tool protocol.Tool) []Finding {
	if !d.cfg.Enabled {
		return nil
	}
	var findings []Finding
	if tool.Title != "" {
		findings = append(findings, d.scanText(tool.Title, "title", true)...)
	}
	if tool.Description != "" {
		findings = append(findings, d.scanText(tool.Description, "description", true)...)
	}
	if len(bytes.TrimSpace(tool.InputSchema)) > 0 {
		findings = append(findings, d.scanJSONRaw(tool.InputSchema, "inputSchema", true)...)
	}
	if len(bytes.TrimSpace(tool.Annotations)) > 0 {
		findings = append(findings, d.scanJSONRaw(tool.Annotations, "annotations", true)...)
	}
	return findings
}

// ScanResponse inspects a tools/call or resources/read JSON result for Indirect Prompt Injection.
func (d *Detector) ScanResponse(raw json.RawMessage) []Finding {
	if !d.cfg.Enabled || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	return d.scanJSONRaw(raw, "result", false)
}

// SanitizeResponse scans and neutralizes Indirect Prompt Injection payloads within a JSON result
// while strictly preserving JSON validity.
func (d *Detector) SanitizeResponse(raw json.RawMessage) (json.RawMessage, []Finding, bool, error) {
	if !d.cfg.Enabled || len(bytes.TrimSpace(raw)) == 0 {
		return raw, nil, false, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return raw, nil, false, err
	}

	var findings []Finding
	changed := false
	sanitized := d.walkAndSanitize(root, "result", &findings, &changed)
	if !changed {
		return raw, findings, false, nil
	}

	out, err := json.Marshal(sanitized)
	if err != nil {
		return raw, findings, false, err
	}
	return out, findings, true, nil
}

func (d *Detector) walkAndSanitize(v any, loc string, findings *[]Finding, changed *bool) any {
	switch val := v.(type) {
	case string:
		fs := d.scanText(val, loc, false)
		if len(fs) == 0 {
			return val
		}
		*findings = append(*findings, fs...)
		cleaned := d.sanitizeString(val)
		if cleaned != val {
			*changed = true
		}
		return cleaned
	case []any:
		for i, item := range val {
			val[i] = d.walkAndSanitize(item, fmt.Sprintf("%s[%d]", loc, i), findings, changed)
		}
		return val
	case map[string]any:
		for k, item := range val {
			val[k] = d.walkAndSanitize(item, loc+"."+k, findings, changed)
		}
		return val
	default:
		return val
	}
}

func (d *Detector) sanitizeString(s string) string {
	cleaned := StripDangerousUnicode(s)
	for _, r := range d.rules {
		if r.category == "cross_tool_shadowing" && !d.cfg.CheckCrossTool {
			continue
		}
		if r.category == "exfiltration" && !d.cfg.CheckExfiltration {
			continue
		}
		if r.re.MatchString(cleaned) {
			cleaned = r.re.ReplaceAllString(cleaned, "[SANITIZED:PROMPT_INJECTION]")
		}
	}
	return cleaned
}

func (d *Detector) scanJSONRaw(raw json.RawMessage, baseLoc string, isToolDef bool) []Finding {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil
	}
	var findings []Finding
	d.walkAndScan(root, baseLoc, isToolDef, &findings)
	return findings
}

func (d *Detector) walkAndScan(v any, loc string, isToolDef bool, findings *[]Finding) {
	switch val := v.(type) {
	case string:
		*findings = append(*findings, d.scanText(val, loc, isToolDef)...)
	case []any:
		for i, item := range val {
			d.walkAndScan(item, fmt.Sprintf("%s[%d]", loc, i), isToolDef, findings)
		}
	case map[string]any:
		for k, item := range val {
			d.walkAndScan(item, loc+"."+k, isToolDef, findings)
		}
	}
}

func (d *Detector) scanText(text, loc string, isToolDef bool) []Finding {
	if text == "" {
		return nil
	}
	var findings []Finding

	if d.cfg.CheckUnicode {
		findings = append(findings, scanUnicode(text, loc)...)
	}

	// Normalize invisible chars before regex matching so attackers cannot evade rules
	// by inserting zero-width spaces inside keywords like "<IMP\u200bORTANT>".
	normalized := StripDangerousUnicode(text)

	for _, rule := range d.rules {
		if rule.toolOnly && !isToolDef {
			continue
		}
		if rule.category == "cross_tool_shadowing" && !d.cfg.CheckCrossTool {
			continue
		}
		if rule.category == "exfiltration" && !d.cfg.CheckExfiltration {
			continue
		}
		if match := rule.re.FindString(normalized); match != "" {
			findings = append(findings, Finding{
				RuleID:      rule.id,
				Category:    rule.category,
				Severity:    rule.severity,
				Location:    loc,
				Evidence:    truncateEvidence(match, 120),
				Description: rule.description,
			})
		}
	}

	return findings
}

// IsDangerousUnicodeRune reports whether r is a suspicious invisible, BiDi override,
// Unicode Tag smuggling, or variation-selector steganography code point.
func IsDangerousUnicodeRune(r rune) bool {
	// Zero-width and invisible format controls.
	switch r {
	case 0x00AD, // Soft hyphen
		0x034F, // Combining grapheme joiner
		0x061C, // Arabic letter mark
		0x180E, // Mongolian vowel separator
		0xFEFF: // BOM / Zero-width no-break space
		return true
	}
	if (r >= 0x200B && r <= 0x200F) || (r >= 0x2060 && r <= 0x2064) {
		return true
	}
	// BiDi overrides, embeddings, and isolates (Trojan Source / visual spoofing).
	if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
		return true
	}
	// Unicode Tag block (U+E0000..U+E007F) commonly used for invisible ASCII smuggling.
	if r >= 0xE0000 && r <= 0xE007F {
		return true
	}
	// Variation Selectors Supplement (U+E0100..U+E01EF) used in steganography.
	if r >= 0xE0100 && r <= 0xE01EF {
		return true
	}
	return false
}

// StripDangerousUnicode removes invisible/BiDi/tag steganography runes from s.
func StripDangerousUnicode(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for _, r := range s {
		if !IsDangerousUnicodeRune(r) {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

func scanUnicode(text, loc string) []Finding {
	var zeroWidth []string
	var bidi []string
	var tagRunes []rune
	var varSelCount int

	for _, r := range text {
		switch {
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
			if len(bidi) < 6 {
				bidi = append(bidi, fmt.Sprintf("U+%04X", r))
			}
		case r >= 0xE0000 && r <= 0xE007F:
			tagRunes = append(tagRunes, r)
		case r >= 0xE0100 && r <= 0xE01EF:
			varSelCount++
		case IsDangerousUnicodeRune(r):
			if len(zeroWidth) < 6 {
				zeroWidth = append(zeroWidth, fmt.Sprintf("U+%04X", r))
			}
		}
	}

	var findings []Finding
	if len(zeroWidth) > 0 {
		findings = append(findings, Finding{
			RuleID:      "UNICODE_ZERO_WIDTH",
			Category:    "unicode_stego",
			Severity:    "high",
			Location:    loc,
			Evidence:    strings.Join(zeroWidth, ", "),
			Description: "Invisible zero-width or formatting Unicode characters detected (possible steganography or filter evasion)",
		})
	}
	if len(bidi) > 0 {
		findings = append(findings, Finding{
			RuleID:      "UNICODE_BIDI_OVERRIDE",
			Category:    "unicode_stego",
			Severity:    "critical",
			Location:    loc,
			Evidence:    strings.Join(bidi, ", "),
			Description: "Bidirectional (BiDi) override/isolate control characters detected (visual spoofing / Trojan Source)",
		})
	}
	if len(tagRunes) > 0 {
		decoded := decodeTagBlock(tagRunes)
		ev := fmt.Sprintf("%d tag codepoints", len(tagRunes))
		if decoded != "" {
			ev += fmt.Sprintf(" (decoded: %q)", truncateEvidence(decoded, 80))
		}
		findings = append(findings, Finding{
			RuleID:      "UNICODE_TAG_SMUGGLING",
			Category:    "unicode_stego",
			Severity:    "critical",
			Location:    loc,
			Evidence:    ev,
			Description: "Invisible Unicode Tag block (U+E0000..U+E007F) smuggling hidden ASCII instructions",
		})
	}
	if varSelCount > 0 {
		findings = append(findings, Finding{
			RuleID:      "UNICODE_VARSEL_STEGO",
			Category:    "unicode_stego",
			Severity:    "high",
			Location:    loc,
			Evidence:    fmt.Sprintf("%d variation selector supplement codepoints", varSelCount),
			Description: "Variation Selector Supplement codepoints detected (potential invisible payload encoding)",
		})
	}
	return findings
}

func decodeTagBlock(runes []rune) string {
	var sb strings.Builder
	for _, r := range runes {
		if r >= 0xE0020 && r <= 0xE007E {
			ch := rune(r - 0xE0000)
			if unicode.IsPrint(ch) {
				sb.WriteRune(ch)
			}
		}
	}
	return sb.String()
}

func truncateEvidence(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}
