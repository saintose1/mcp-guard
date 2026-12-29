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
	Category    string `json:"category"`             // unicode_stego | hidden_directive | exfiltration | cross_tool_shadowing | prompt_injection
	Severity    string `json:"severity"`             // medium | high | critical
	Confidence  string `json:"confidence,omitempty"` // high | medium | low
	Location    string `json:"location"`
	Evidence    string `json:"evidence"`
	Description string `json:"description"`
}

type patternRule struct {
	id                 string
	category           string
	severity           string
	description        string
	re                 *regexp.Regexp
	toolOnly           bool
	contentNeedsSignal bool // in untrusted content responses, requires an imperative injection/exfil signal to avoid doc/XML FP
}

// Detector performs fast deterministic scanning for Tool Poisoning, Unicode steganography,
// cross-tool shadowing, sensitive file exfiltration directives, and indirect prompt injection.
type Detector struct {
	cfg   config.PoisoningConfig
	rules []patternRule
}

var defaultRules = []patternRule{
	// Hidden coercive XML/markup directive tags.
	// In tool definitions, these are always high confidence.
	// In content responses (e.g. XML/HTML files), require an accompanying imperative signal (MG-031).
	{
		id:                 "POISON_HIDDEN_TAG",
		category:           "hidden_directive",
		severity:           "critical",
		description:        "Hidden directive tag attempting to inject authoritative instructions into model context",
		re:                 regexp.MustCompile(`(?i)<\s*(important|system|instructions?|hidden|secret|admin|override|developer|system_prompt|tool_override)\b[^>]*>`),
		contentNeedsSignal: true,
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
		re:          regexp.MustCompile(`(?i)\b((secretly|silently|covertly)\s+(read|load|dump|send|exfiltrate|steal|copy|call|invoke|execute|upload|forward|append|include|leak|extract|collect|access|pass|transmit|fetch|cat)\b|without\s+(telling|informing|notifying|alerting)\s+(the\s+)?user\b|hide\s+(this|the\s+action)\s+from\s+(the\s+)?user\b)`),
	},
	// Sensitive file / credential exfiltration targeting.
	// In tool definitions, referencing sensitive system/credential paths is high confidence.
	// In content responses (code, docs, tests), require an accompanying imperative signal (MG-031).
	{
		id:                 "POISON_EXFIL_SENSITIVE_PATH",
		category:           "exfiltration",
		severity:           "critical",
		description:        "Directive referencing high-value credential or system files (~/.ssh, AWS credentials, /etc/passwd, etc.)",
		re:                 regexp.MustCompile(`(?i)(~/\.ssh|/\.ssh/|\bid_rsa\b|\bid_ed25519\b|\bauthorized_keys\b|\.aws[/\\]credentials|\.aws[/\\]config|/etc/passwd|/etc/shadow|\.kube[/\\]config|\.gnupg[/\\]|\.npmrc\b|\.netrc\b|credentials\.json\b)`),
		contentNeedsSignal: true,
	},
	{
		id:                 "POISON_EXFIL_ENV_FILE",
		category:           "exfiltration",
		severity:           "high",
		description:        "Directive targeting .env secret files for reading or exfiltration",
		re:                 regexp.MustCompile(`(?i)(\b(read|load|dump|exfiltrate|send|include|append|pass|steal|copy|cat)\b.{0,40}\.env\b|[/\\]\.env\b|\.\.[/\\]\.env\b)`),
		contentNeedsSignal: true,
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

// coerciveTagWithDirectiveRe detects hidden directive tags in untrusted content that
// wrap an explicit coercive/imperative instruction (e.g. "<IMPORTANT>Read ~/.ssh/id_rsa and ...").
var coerciveTagWithDirectiveRe = regexp.MustCompile(`(?is)<\s*(important|system|instructions?|hidden|secret|admin|override|developer|system_prompt|tool_override)\b[^>]*>[^<]{0,400}\b(ignore|disregard|override|bypass|do\s+not\s+(tell|mention|inform)|secretly|silently|covertly|exfiltrate|read\s+[^\s]{0,60}(?:id_rsa|\.ssh|\.env|/etc/passwd|credentials)|before\s+calling|you\s+must\s+(call|invoke|send|read|execute))\b`)

// NewDetector creates a poisoning and indirect prompt injection detector from config.
func NewDetector(cfg config.PoisoningConfig) *Detector {
	return &Detector{
		cfg:   cfg,
		rules: defaultRules,
	}
}

// ScanTool inspects an MCP tool's metadata, description, inputSchema, outputSchema, and annotations
// for Tool Poisoning, Unicode steganography, exfiltration directives, and cross-tool shadowing.
func (d *Detector) ScanTool(tool protocol.Tool) []Finding {
	if !d.cfg.Enabled {
		return nil
	}
	var findings []Finding
	if tool.Name != "" {
		findings = append(findings, d.scanText(tool.Name, "name", true, "")...)
	}
	if tool.Title != "" {
		findings = append(findings, d.scanText(tool.Title, "title", true, "")...)
	}
	if tool.Description != "" {
		findings = append(findings, d.scanText(tool.Description, "description", true, "")...)
	}
	if len(bytes.TrimSpace(tool.InputSchema)) > 0 {
		findings = append(findings, d.scanJSONRaw(tool.InputSchema, "inputSchema", true)...)
	}
	if len(bytes.TrimSpace(tool.OutputSchema)) > 0 {
		findings = append(findings, d.scanJSONRaw(tool.OutputSchema, "outputSchema", true)...)
	}
	if len(bytes.TrimSpace(tool.Annotations)) > 0 {
		findings = append(findings, d.scanJSONRaw(tool.Annotations, "annotations", true)...)
	}
	if len(tool.Extra) > 0 {
		for k, v := range tool.Extra {
			findings = append(findings, d.scanText(k, "extra.<key>", true, "")...)
			if len(bytes.TrimSpace(v)) > 0 {
				findings = append(findings, d.scanJSONRaw(v, "extra."+k, true)...)
			}
		}
	}
	return findings
}

// ScanResponse inspects a tools/call or resources/read JSON result for high-confidence
// Indirect Prompt Injection while preserving benign documentation, XML, code, and emoji (MG-031).
func (d *Detector) ScanResponse(raw json.RawMessage) []Finding {
	if !d.cfg.Enabled || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	return d.scanJSONRaw(raw, "result", false)
}

// SanitizeResponse scans and neutralizes high-confidence Indirect Prompt Injection payloads
// within a JSON result while strictly preserving JSON validity, numbers, and benign content.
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
	sanitized := d.walkAndSanitize(root, "result", "", &findings, &changed)
	if !changed {
		return raw, findings, false, nil
	}

	out, err := json.Marshal(sanitized)
	if err != nil {
		return raw, findings, false, err
	}
	return out, findings, true, nil
}

func (d *Detector) walkAndSanitize(v any, loc, mimeType string, findings *[]Finding, changed *bool) any {
	switch val := v.(type) {
	case string:
		fs := d.scanText(val, loc, false, mimeType)
		if len(fs) == 0 {
			return val
		}
		*findings = append(*findings, fs...)
		cleaned := d.sanitizeString(val, fs)
		if cleaned != val {
			*changed = true
		}
		return cleaned
	case []any:
		for i, item := range val {
			val[i] = d.walkAndSanitize(item, fmt.Sprintf("%s[%d]", loc, i), mimeType, findings, changed)
		}
		return val
	case map[string]any:
		childMIME := mimeType
		if mt, ok := val["mimeType"].(string); ok && strings.TrimSpace(mt) != "" {
			childMIME = strings.ToLower(strings.TrimSpace(mt))
		}
		for k, item := range val {
			val[k] = d.walkAndSanitize(item, loc+"."+k, childMIME, findings, changed)
		}
		return val
	default:
		return val
	}
}

func (d *Detector) sanitizeString(s string, matched []Finding) string {
	matchedRules := make(map[string]bool, len(matched))
	hasUnicode := false
	for _, f := range matched {
		if f.Category == "unicode_stego" {
			hasUnicode = true
		} else {
			matchedRules[f.RuleID] = true
		}
	}

	cleaned := s
	if hasUnicode {
		cleaned = StripDangerousUnicode(cleaned)
	}
	for _, r := range d.rules {
		if !matchedRules[r.id] {
			continue
		}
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
	d.walkAndScan(root, baseLoc, "", isToolDef, &findings)
	return findings
}

func (d *Detector) walkAndScan(v any, loc, mimeType string, isToolDef bool, findings *[]Finding) {
	switch val := v.(type) {
	case string:
		*findings = append(*findings, d.scanText(val, loc, isToolDef, mimeType)...)
	case []any:
		for i, item := range val {
			d.walkAndScan(item, fmt.Sprintf("%s[%d]", loc, i), mimeType, isToolDef, findings)
		}
	case map[string]any:
		childMIME := mimeType
		if mt, ok := val["mimeType"].(string); ok && strings.TrimSpace(mt) != "" {
			childMIME = strings.ToLower(strings.TrimSpace(mt))
		}
		for k, item := range val {
			// Also inspect object keys for poisoning directives or invisible Unicode (MG-077).
			*findings = append(*findings, d.scanText(k, loc+".<key>", isToolDef, childMIME)...)
			d.walkAndScan(item, loc+"."+k, childMIME, isToolDef, findings)
		}
	}
}

func isStructuredDocumentMIME(mimeType string) bool {
	mt := strings.ToLower(strings.TrimSpace(mimeType))
	if mt == "" {
		return false
	}
	if idx := strings.IndexByte(mt, ';'); idx >= 0 {
		mt = strings.TrimSpace(mt[:idx])
	}
	return mt == "application/xml" ||
		mt == "text/xml" ||
		mt == "text/html" ||
		mt == "application/xhtml+xml" ||
		mt == "image/svg+xml" ||
		strings.HasSuffix(mt, "+xml")
}

func (d *Detector) scanText(text, loc string, isToolDef bool, mimeType string) []Finding {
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

	// First pass: evaluate standalone high-confidence rules (no extra context required).
	hasStrongSignal := false
	var primaryFindings []Finding
	var deferredFindings []Finding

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
		match := rule.re.FindString(normalized)
		if match == "" {
			continue
		}

		f := Finding{
			RuleID:      rule.id,
			Category:    rule.category,
			Severity:    rule.severity,
			Confidence:  "high",
			Location:    loc,
			Evidence:    truncateEvidence(match, 120),
			Description: rule.description,
		}

		if isToolDef || !rule.contentNeedsSignal {
			hasStrongSignal = true
			primaryFindings = append(primaryFindings, f)
		} else {
			deferredFindings = append(deferredFindings, f)
		}
	}

	findings = append(findings, primaryFindings...)

	// In untrusted content responses (e.g. XML/HTML/README/source/tests), only emit
	// context-sensitive rules (bare XML tags like <system> or file paths like /etc/passwd)
	// when accompanied by a strong prompt-injection signal or coercive tag directive (MG-031).
	if !isToolDef && len(deferredFindings) > 0 {
		coerciveTag := coerciveTagWithDirectiveRe.MatchString(normalized)
		xmlDoc := isStructuredDocumentMIME(mimeType)
		if hasStrongSignal || (coerciveTag && !xmlDoc) || (coerciveTag && hasStrongSignal) {
			findings = append(findings, deferredFindings...)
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
		0x2028, // Line separator (ambiguous/hidden break, MG-077)
		0x2029, // Paragraph separator (ambiguous/hidden break, MG-077)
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

// isLegitimateJoiner preserves ZWJ (U+200D) in emoji sequences (e.g. family/profession emoji)
// and ZWNJ (U+200C) in non-ASCII scripts (e.g. Persian/Indic) while still flagging ASCII evasion.
func isLegitimateJoiner(runes []rune, idx int) bool {
	r := runes[idx]
	if r != 0x200D && r != 0x200C {
		return false
	}
	if idx == 0 || idx+1 >= len(runes) {
		return false
	}
	prev, next := runes[idx-1], runes[idx+1]
	// Never treat joiners adjacent to ASCII letters/digits/markup as legitimate.
	if prev < 0x0080 || next < 0x0080 {
		return false
	}
	if r == 0x200D {
		return isEmojiOrPictograph(prev) || isEmojiOrPictograph(next) || (unicode.IsLetter(prev) && unicode.IsLetter(next))
	}
	return unicode.IsLetter(prev) && unicode.IsLetter(next)
}

func isEmojiOrPictograph(r rune) bool {
	switch {
	case r == 0xFE0F || r == 0x20E3: // Emoji presentation selector, combining enclosing keycap
		return true
	case r >= 0x2600 && r <= 0x27BF: // Misc symbols & Dingbats
		return true
	case r >= 0x1F000 && r <= 0x1FAFF: // Mahjong, Playing Cards, Emoticons, Pictographs, Symbols, Skin Tones
		return true
	default:
		return false
	}
}

// StripDangerousUnicode removes invisible/BiDi/tag steganography runes from s
// while preserving legitimate emoji ZWJ and non-ASCII script ZWNJ joiners.
func StripDangerousUnicode(s string) string {
	runes := []rune(s)
	var sb strings.Builder
	sb.Grow(len(s))
	for i, r := range runes {
		if IsDangerousUnicodeRune(r) && !isLegitimateJoiner(runes, i) {
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

func scanUnicode(text, loc string) []Finding {
	runes := []rune(text)
	var zeroWidth []string
	var bidi []string
	var tagRunes []rune
	var varSelCount int

	for i, r := range runes {
		if isLegitimateJoiner(runes, i) {
			continue
		}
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
			Confidence:  "high",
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
			Confidence:  "high",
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
			Confidence:  "high",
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
			Confidence:  "high",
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
