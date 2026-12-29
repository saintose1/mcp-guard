package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/saintose1/mcp-guard/internal/buildinfo"
	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/security/dlp"
)

const (
	// SARIFSchemaURI is the official SARIF 2.1.0 JSON schema URL.
	SARIFSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	// SARIFVersion is the emitted SARIF specification version.
	SARIFVersion = "2.1.0"
	// SARIFInformationURI is the canonical MCP-Guard project URL.
	SARIFInformationURI = "https://github.com/saintose1/mcp-guard"
)

// SARIFOptions controls SARIF 2.1.0 generation (version metadata and checkout root).
type SARIFOptions struct {
	Version      string
	CheckoutRoot string
}

// SARIFLog represents a SARIF 2.1.0 root log document.
type SARIFLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

// SARIFRun represents a single analysis run within a SARIF 2.1.0 log.
type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

// SARIFTool wraps the tool driver metadata.
type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

// SARIFDriver describes MCP-Guard and its triggered rule definitions.
type SARIFDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []SARIFRule `json:"rules"`
}

// SARIFRule is a deduplicated SARIF 2.1.0 reportingDescriptor.
type SARIFRule struct {
	ID                   string                 `json:"id"`
	Name                 string                 `json:"name"`
	ShortDescription     SARIFMessage           `json:"shortDescription"`
	DefaultConfiguration SARIFRuleConfiguration `json:"defaultConfiguration"`
	Properties           SARIFRuleProperties    `json:"properties"`
}

// SARIFRuleConfiguration defines the default severity level for a rule.
type SARIFRuleConfiguration struct {
	Level string `json:"level"`
}

// SARIFRuleProperties stores GitHub Code Scanning compatible security metadata.
type SARIFRuleProperties struct {
	SecuritySeverity string   `json:"security-severity"`
	Tags             []string `json:"tags,omitempty"`
}

// SARIFLogicalLocation identifies a dynamic MCP server or tool when no repository file backs the finding.
type SARIFLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind,omitempty"`
}

// SARIFResult represents a single SARIF 2.1.0 finding.
type SARIFResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             SARIFMessage      `json:"message"`
	Locations           []SARIFLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

// SARIFMessage holds plain-text SARIF message content.
type SARIFMessage struct {
	Text string `json:"text"`
}

// SARIFLocation wraps a SARIF physicalLocation and optional logicalLocations.
type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation  `json:"physicalLocation"`
	LogicalLocations []SARIFLogicalLocation `json:"logicalLocations,omitempty"`
}

// SARIFPhysicalLocation points to an artifactLocation.
type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
}

// SARIFArtifactLocation holds the normalized forward-slash path or logical server URI.
type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

// BuildSARIF converts a scanner.Report into a strictly valid SARIF 2.1.0 document.
func BuildSARIF(r *Report, version string) *SARIFLog {
	return BuildSARIFWithOptions(r, SARIFOptions{Version: version})
}

// BuildSARIFWithOptions converts a scanner.Report into a strictly valid SARIF 2.1.0 document
// anchored to opts.CheckoutRoot (or GITHUB_WORKSPACE / git root / cwd) for Code Scanning (MG-055, MG-056).
func BuildSARIFWithOptions(r *Report, opts SARIFOptions) *SARIFLog {
	version := opts.Version
	if version == "" {
		version = buildinfo.Get()
	}
	checkoutRoot := resolveCheckoutRoot(opts.CheckoutRoot)
	dlpScanner, _ := dlp.NewScanner(config.DLPConfig{Enabled: true, EntropyThreshold: 3.8})

	rulesByID := make(map[string]SARIFRule)
	ruleRank := make(map[string]int)
	results := make([]SARIFResult, 0)

	if r != nil {
		for _, f := range r.Findings {
			lvl := sarifLevel(f.Severity)
			rank := severityRank(f.Severity)

			if existing, ok := rulesByID[f.RuleID]; !ok || rank > ruleRank[f.RuleID] {
				desc := f.Description
				if desc == "" {
					desc = f.RuleID
				}
				tags := []string{"security", "mcp"}
				if f.Category != "" {
					tags = append(tags, strings.ToLower(f.Category))
				}
				rulesByID[f.RuleID] = SARIFRule{
					ID:               f.RuleID,
					Name:             ruleIDToName(f.RuleID),
					ShortDescription: SARIFMessage{Text: desc},
					DefaultConfiguration: SARIFRuleConfiguration{
						Level: lvl,
					},
					Properties: SARIFRuleProperties{
						SecuritySeverity: sarifSecuritySeverity(f.Severity),
						Tags:             tags,
					},
				}
				ruleRank[f.RuleID] = rank
			} else if existing.ShortDescription.Text == "" && f.Description != "" {
				existing.ShortDescription.Text = f.Description
				rulesByID[f.RuleID] = existing
			}

			uri, isDynamic := resolveArtifactURI(f, r.Target, checkoutRoot)
			fp := computeFindingFingerprint(f, uri)

			props := map[string]any{}
			if f.Server != "" {
				props["server"] = f.Server
			}
			if f.Tool != "" {
				props["tool"] = f.Tool
			}
			if f.Category != "" {
				props["category"] = f.Category
			}
			if f.Location != "" {
				props["location"] = f.Location
			}
			if f.Evidence != "" {
				props["evidence"] = sanitizeSARIFEvidence(f.Evidence, dlpScanner)
			}

			loc := SARIFLocation{
				PhysicalLocation: SARIFPhysicalLocation{
					ArtifactLocation: SARIFArtifactLocation{URI: uri},
				},
			}
			if isDynamic {
				name := f.Tool
				fqn := f.Server
				kind := "server"
				if name != "" {
					kind = "tool"
					if fqn != "" {
						fqn += "/" + name
					} else {
						fqn = name
					}
				} else {
					name = f.Server
				}
				if name != "" {
					loc.LogicalLocations = []SARIFLogicalLocation{{
						Name:               name,
						FullyQualifiedName: fqn,
						Kind:               kind,
					}}
				}
			}

			results = append(results, SARIFResult{
				RuleID:    f.RuleID,
				Level:     lvl,
				Message:   SARIFMessage{Text: formatSARIFMessage(f)},
				Locations: []SARIFLocation{loc},
				PartialFingerprints: map[string]string{
					"mcpGuard/v1":             fp,
					"primaryLocationLineHash": fp,
				},
				Properties: props,
			})
		}
	}

	ruleIDs := make([]string, 0, len(rulesByID))
	for id := range rulesByID {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)

	rules := make([]SARIFRule, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		rules = append(rules, rulesByID[id])
	}

	return &SARIFLog{
		Schema:  SARIFSchemaURI,
		Version: SARIFVersion,
		Runs: []SARIFRun{{
			Tool: SARIFTool{
				Driver: SARIFDriver{
					Name:           "MCP-Guard",
					Version:        version,
					InformationURI: SARIFInformationURI,
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}
}

// ExportSARIF writes a formatted SARIF 2.1.0 JSON representation of r to w.
func ExportSARIF(w io.Writer, r *Report, version string) error {
	return ExportSARIFWithOptions(w, r, SARIFOptions{Version: version})
}

// ExportSARIFWithOptions writes a formatted SARIF 2.1.0 JSON document using opts.
func ExportSARIFWithOptions(w io.Writer, r *Report, opts SARIFOptions) error {
	doc := BuildSARIFWithOptions(r, opts)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}

func sarifLevel(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func sarifSecuritySeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return "9.5"
	case "high":
		return "7.8"
	case "medium":
		return "5.3"
	case "low":
		return "2.5"
	default:
		return "1.0"
	}
}

func severityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func ruleIDToName(ruleID string) string {
	parts := strings.FieldsFunc(ruleID, func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == ' '
	})
	if len(parts) == 0 {
		return "MCPGuardRule"
	}
	var b strings.Builder
	for _, p := range parts {
		if p == "" {
			continue
		}
		lower := strings.ToLower(p)
		b.WriteString(strings.ToUpper(lower[:1]))
		if len(lower) > 1 {
			b.WriteString(lower[1:])
		}
	}
	return b.String()
}

func computeFindingFingerprint(f Finding, artifactURI string) string {
	h := sha256.New()
	h.Write([]byte(f.RuleID))
	h.Write([]byte{0})
	h.Write([]byte(artifactURI))
	h.Write([]byte{0})
	h.Write([]byte(f.Server))
	h.Write([]byte{0})
	h.Write([]byte(f.Tool))
	h.Write([]byte{0})
	h.Write([]byte(f.Location))
	return hex.EncodeToString(h.Sum(nil))
}

func sanitizeSARIFEvidence(ev string, dlpScanner *dlp.Scanner) string {
	out := strings.TrimSpace(ev)
	if out == "" {
		return ""
	}
	out = redactURLsInText(out)
	if dlpScanner != nil {
		out, _, _ = dlpScanner.ScanAndRedactString(out, "sarif.evidence", true)
	}
	if len(out) > 256 {
		out = out[:256] + "..."
	}
	return out
}

// formatSARIFMessage keeps message text concise and avoids duplicating raw evidence
// across both message.text and properties.evidence (MG-055).
func formatSARIFMessage(f Finding) string {
	target := f.Server
	if f.Tool != "" {
		if target != "" {
			target += "/" + f.Tool
		} else {
			target = f.Tool
		}
	}
	var parts []string
	if target != "" {
		parts = append(parts, fmt.Sprintf("[%s]", target))
	}
	if f.Description != "" {
		parts = append(parts, f.Description)
	} else {
		parts = append(parts, f.RuleID)
	}
	if f.Location != "" {
		parts = append(parts, fmt.Sprintf("(location: %s)", f.Location))
	}
	return strings.Join(parts, " ")
}

func resolveCheckoutRoot(explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		if abs, err := filepath.Abs(s); err == nil {
			return abs
		}
		return s
	}
	if ws := strings.TrimSpace(os.Getenv("GITHUB_WORKSPACE")); ws != "" {
		if abs, err := filepath.Abs(ws); err == nil {
			return abs
		}
		return ws
	}
	cwd, err := os.Getwd()
	if err != nil || cwd == "" {
		return ""
	}
	// Walk upward to locate a .git directory when invoked from a subdirectory.
	cur := cwd
	for {
		if _, err := os.Stat(filepath.Join(cur, ".git")); err == nil {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return cwd
}

func resolveArtifactURI(f Finding, target, checkoutRoot string) (string, bool) {
	if f.ConfigPath != "" {
		return normalizePathURI(f.ConfigPath, checkoutRoot), false
	}
	if strings.HasPrefix(f.RuleID, "CONFIG_") && target != "" && target != "all-harnesses" && !strings.HasPrefix(target, "stdio:") {
		return normalizePathURI(target, checkoutRoot), false
	}

	// Dynamic MCP server finding: build a deterministic logical server URI.
	srv := strings.TrimSpace(f.Server)
	if srv == "" {
		srv = "unknown-server"
	}
	srv = strings.ReplaceAll(srv, `\`, "/")
	segments := strings.Split(srv, "/")
	escaped := make([]string, 0, len(segments)+1)
	for _, seg := range segments {
		if seg != "" {
			escaped = append(escaped, url.PathEscape(seg))
		}
	}
	if f.Tool != "" {
		escaped = append(escaped, url.PathEscape(f.Tool))
	}
	if len(escaped) == 0 {
		return "mcp://server", true
	}
	return "mcp://" + strings.Join(escaped, "/"), true
}

func normalizePathURI(raw, checkoutRoot string) string {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "mcp://config"
	}
	// Preserve UNC paths (`\\server\share\path` or `//server/share/path`) as RFC 8089 file:// URIs (MG-056).
	if strings.HasPrefix(cleaned, `\\`) || strings.HasPrefix(cleaned, `//`) {
		slashed := strings.ReplaceAll(cleaned, `\`, "/")
		trimmed := strings.TrimPrefix(slashed, "//")
		parts := strings.Split(trimmed, "/")
		if len(parts) >= 2 && strings.TrimSpace(parts[0]) != "" {
			host := url.PathEscape(parts[0])
			rest := encodeURISegments(parts[1:])
			if rest != "" {
				return "file://" + host + "/" + rest
			}
			return "file://" + host
		}
	}

	// Prefer checkout-relative URI with percent-encoded segments for GitHub Code Scanning.
	if checkoutRoot != "" && !isWindowsDrivePathDifferentOS(cleaned) {
		if abs, err := filepath.Abs(cleaned); err == nil {
			if rel, err := filepath.Rel(checkoutRoot, abs); err == nil {
				relSlash := strings.ReplaceAll(rel, `\`, "/")
				relSlash = path.Clean(relSlash)
				if relSlash != "" && relSlash != "." && !strings.HasPrefix(relSlash, "../") && relSlash != ".." && !filepath.IsAbs(rel) {
					if enc := encodeURISegments(strings.Split(relSlash, "/")); enc != "" {
						return enc
					}
				}
			}
		}
	}

	// External absolute path: emit a valid RFC 8089 file:/// URI with percent-encoded segments.
	slashed := strings.ReplaceAll(cleaned, `\`, "/")
	if isWindowsDrivePath(slashed) {
		drive := strings.ToUpper(slashed[:2])
		rest := path.Clean("/" + slashed[2:])
		encoded := encodeURISegments(strings.Split(strings.TrimPrefix(rest, "/"), "/"))
		if encoded == "" {
			return "file:///" + drive + "/"
		}
		return "file:///" + drive + "/" + encoded
	}
	if strings.HasPrefix(slashed, "/") {
		cleanAbs := path.Clean(slashed)
		encoded := encodeURISegments(strings.Split(strings.TrimPrefix(cleanAbs, "/"), "/"))
		return "file:///" + encoded
	}

	cleanRel := strings.TrimPrefix(path.Clean(slashed), "./")
	if enc := encodeURISegments(strings.Split(cleanRel, "/")); enc != "" {
		return enc
	}
	return "mcp://config"
}

func isWindowsDrivePath(slashed string) bool {
	return len(slashed) >= 3 &&
		((slashed[0] >= 'a' && slashed[0] <= 'z') || (slashed[0] >= 'A' && slashed[0] <= 'Z')) &&
		slashed[1] == ':' && slashed[2] == '/'
}

func isWindowsDrivePathDifferentOS(raw string) bool {
	slashed := strings.ReplaceAll(raw, `\`, "/")
	return isWindowsDrivePath(slashed) && filepath.Separator != '\\'
}

func encodeURISegments(segments []string) string {
	out := make([]string, 0, len(segments))
	for _, seg := range segments {
		if seg == "" || seg == "." {
			continue
		}
		out = append(out, url.PathEscape(seg))
	}
	return strings.Join(out, "/")
}
