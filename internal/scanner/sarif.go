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
)

const (
	// SARIFSchemaURI is the official SARIF 2.1.0 JSON schema URL.
	SARIFSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	// SARIFVersion is the emitted SARIF specification version.
	SARIFVersion = "2.1.0"
	// SARIFInformationURI is the canonical MCP-Guard project URL.
	SARIFInformationURI = "https://github.com/saintose1/mcp-guard"
)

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
	ID                   string                   `json:"id"`
	Name                 string                   `json:"name"`
	ShortDescription     SARIFMessage             `json:"shortDescription"`
	DefaultConfiguration SARIFRuleConfiguration   `json:"defaultConfiguration"`
	Properties           SARIFRuleProperties      `json:"properties"`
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

// SARIFLocation wraps a SARIF physicalLocation.
type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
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
	if version == "" {
		version = "0.4.0"
	}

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

			uri := resolveArtifactURI(f, r.Target)
			fp := computeFindingFingerprint(f)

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
				props["evidence"] = f.Evidence
			}

			results = append(results, SARIFResult{
				RuleID:  f.RuleID,
				Level:   lvl,
				Message: SARIFMessage{Text: formatSARIFMessage(f)},
				Locations: []SARIFLocation{{
					PhysicalLocation: SARIFPhysicalLocation{
						ArtifactLocation: SARIFArtifactLocation{URI: uri},
					},
				}},
				PartialFingerprints: map[string]string{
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
	doc := BuildSARIF(r, version)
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

func computeFindingFingerprint(f Finding) string {
	h := sha256.New()
	h.Write([]byte(f.RuleID))
	h.Write([]byte{0})
	h.Write([]byte(f.Server))
	h.Write([]byte{0})
	h.Write([]byte(f.Tool))
	h.Write([]byte{0})
	h.Write([]byte(f.Location))
	return hex.EncodeToString(h.Sum(nil))
}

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
	if f.Evidence != "" {
		parts = append(parts, fmt.Sprintf("[evidence: %s]", f.Evidence))
	}
	return strings.Join(parts, " ")
}

func resolveArtifactURI(f Finding, target string) string {
	if f.ConfigPath != "" {
		return normalizePathURI(f.ConfigPath)
	}
	if strings.HasPrefix(f.RuleID, "CONFIG_") && target != "" && target != "all-harnesses" {
		return normalizePathURI(target)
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
		return "mcp://server"
	}
	return "mcp://" + strings.Join(escaped, "/")
}

func normalizePathURI(raw string) string {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "mcp://config"
	}
	// Make workspace-relative paths repo-relative for GitHub Code Scanning when possible.
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		if abs, err := filepath.Abs(cleaned); err == nil {
			if rel, err := filepath.Rel(cwd, abs); err == nil {
				relSlash := strings.ReplaceAll(rel, `\`, "/")
				if relSlash != "" && relSlash != "." && !strings.HasPrefix(relSlash, "../") && relSlash != ".." {
					return path.Clean(relSlash)
				}
			}
		}
	}
	slashed := strings.ReplaceAll(cleaned, `\`, "/")
	slashed = path.Clean(slashed)
	slashed = strings.TrimPrefix(slashed, "./")
	return slashed
}
