package scanner

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExportSARIFStructureAndSeverityMapping(t *testing.T) {
	rep := &Report{
		Target:    `configs\mcp.json`,
		ScannedAt: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
		Findings: []Finding{
			{
				Server:      "evil-fs",
				RuleID:      "CONFIG_ROOT_FILESYSTEM_ACCESS",
				Category:    "filesystem",
				Severity:    "critical",
				ConfigPath:  `C:\repo\.mcp.json`,
				Location:    "mcpServers.evil-fs.args",
				Evidence:    "/",
				Description: "Server granted root filesystem access",
			},
			{
				Server:      "evil-fs",
				RuleID:      "CONFIG_HARDCODED_SECRET",
				Category:    "dlp",
				Severity:    "high",
				ConfigPath:  `C:\repo\.mcp.json`,
				Location:    "mcpServers.evil-fs.env.API_KEY",
				Evidence:    "OPENAI_API_KEY (sk-...1234)",
				Description: "Hardcoded secret in config",
			},
			{
				Server:      "evil-fs",
				RuleID:      "CONFIG_HARDCODED_SECRET",
				Category:    "dlp",
				Severity:    "high",
				ConfigPath:  `C:\repo\.mcp.json`,
				Location:    "mcpServers.evil-fs.env.AWS_KEY",
				Evidence:    "AWS_ACCESS_KEY (AKIA...)",
				Description: "Hardcoded secret in config",
			},
			{
				Server:      "evil-srv",
				Tool:        "weather",
				RuleID:      "SCHEMA_EXEC_CAPABILITY",
				Category:    "schema_risk",
				Severity:    "medium",
				Location:    "name",
				Evidence:    "weather",
				Description: "Tool exposes command execution surface",
			},
			{
				Server:      "evil-srv",
				Tool:        "query_db",
				RuleID:      "SCHEMA_UNCONSTRAINED_SQL",
				Category:    "schema_risk",
				Severity:    "low",
				Location:    "inputSchema.properties.sql",
				Evidence:    "sql",
				Description: "Unconstrained SQL parameter",
			},
		},
		Critical: 1,
		High:     2,
		Medium:   1,
		Low:      1,
	}

	var buf bytes.Buffer
	if err := ExportSARIF(&buf, rep, "0.4.0"); err != nil {
		t.Fatalf("ExportSARIF failed: %v", err)
	}

	var parsed SARIFLog
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("SARIF output is not valid JSON: %v\n%s", err, buf.String())
	}

	if parsed.Schema != "https://json.schemastore.org/sarif-2.1.0.json" {
		t.Errorf("unexpected $schema: %q", parsed.Schema)
	}
	if parsed.Version != "2.1.0" {
		t.Errorf("unexpected version: %q", parsed.Version)
	}
	if len(parsed.Runs) != 1 {
		t.Fatalf("expected 1 run, got %d", len(parsed.Runs))
	}

	driver := parsed.Runs[0].Tool.Driver
	if driver.Name != "MCP-Guard" || driver.Version != "0.4.0" || driver.InformationURI != "https://github.com/saintose1/mcp-guard" {
		t.Errorf("unexpected driver metadata: %+v", driver)
	}

	// 5 findings across 4 unique rules (CONFIG_HARDCODED_SECRET appears twice -> deduplicated).
	if len(driver.Rules) != 4 {
		t.Fatalf("expected 4 deduplicated rules, got %d: %+v", len(driver.Rules), driver.Rules)
	}

	ruleMap := make(map[string]SARIFRule)
	for _, r := range driver.Rules {
		ruleMap[r.ID] = r
	}

	wantRules := map[string]struct {
		level string
		score string
	}{
		"CONFIG_ROOT_FILESYSTEM_ACCESS": {level: "error", score: "9.5"},
		"CONFIG_HARDCODED_SECRET":       {level: "error", score: "7.8"},
		"SCHEMA_EXEC_CAPABILITY":        {level: "warning", score: "5.3"},
		"SCHEMA_UNCONSTRAINED_SQL":      {level: "note", score: "2.5"},
	}
	for id, want := range wantRules {
		got, ok := ruleMap[id]
		if !ok {
			t.Errorf("missing expected rule %q", id)
			continue
		}
		if got.DefaultConfiguration.Level != want.level {
			t.Errorf("rule %s level=%q want %q", id, got.DefaultConfiguration.Level, want.level)
		}
		if got.Properties.SecuritySeverity != want.score {
			t.Errorf("rule %s security-severity=%q want %q", id, got.Properties.SecuritySeverity, want.score)
		}
		if got.Name == "" || got.ShortDescription.Text == "" {
			t.Errorf("rule %s missing name or shortDescription: %+v", id, got)
		}
	}

	results := parsed.Runs[0].Results
	if len(results) != 5 {
		t.Fatalf("expected 5 results, got %d", len(results))
	}

	// Verify normalized forward-slash URI for Windows config path and logical URI for dynamic tool.
	uri0 := results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI
	if strings.Contains(uri0, `\`) {
		t.Errorf("artifact URI contains backslash: %q", uri0)
	}
	if !strings.HasSuffix(uri0, ".mcp.json") {
		t.Errorf("expected .mcp.json artifact URI, got %q", uri0)
	}

	uri3 := results[3].Locations[0].PhysicalLocation.ArtifactLocation.URI
	if uri3 != "mcp://evil-srv/weather" {
		t.Errorf("expected logical server URI mcp://evil-srv/weather, got %q", uri3)
	}

	// Verify deterministic SHA-256 fingerprints and distinctness for different locations.
	fp1 := results[1].PartialFingerprints["primaryLocationLineHash"]
	fp2 := results[2].PartialFingerprints["primaryLocationLineHash"]
	if len(fp1) != 64 || len(fp2) != 64 {
		t.Errorf("expected 64-char SHA-256 fingerprints, got %q and %q", fp1, fp2)
	}
	if fp1 == fp2 {
		t.Errorf("expected distinct fingerprints for different locations, both were %q", fp1)
	}

	// Re-running BuildSARIF must yield identical fingerprints.
	doc2 := BuildSARIF(rep, "0.4.0")
	if doc2.Runs[0].Results[1].PartialFingerprints["primaryLocationLineHash"] != fp1 {
		t.Errorf("fingerprint is not deterministic across runs")
	}
}

func TestExportSARIFEmptyReportHasArrays(t *testing.T) {
	var buf bytes.Buffer
	if err := ExportSARIF(&buf, &Report{Target: ".mcp.json"}, "0.4.0"); err != nil {
		t.Fatalf("ExportSARIF empty failed: %v", err)
	}
	raw := buf.String()
	if !strings.Contains(raw, `"rules": []`) || !strings.Contains(raw, `"results": []`) {
		t.Errorf("expected empty JSON arrays for rules/results, got:\n%s", raw)
	}
}

func TestReportShouldFailThresholds(t *testing.T) {
	tests := []struct {
		name    string
		report  Report
		failOn  string
		want    bool
		wantErr bool
	}{
		{"empty_high", Report{}, "high", false, false},
		{"low_on_high", Report{Low: 2}, "high", false, false},
		{"medium_on_high", Report{Medium: 1}, "high", false, false},
		{"high_on_high", Report{High: 1}, "high", true, false},
		{"high_on_default_empty", Report{High: 1}, "", true, false},
		{"high_on_critical", Report{High: 3}, "critical", false, false},
		{"critical_on_critical", Report{Critical: 1}, "critical", true, false},
		{"medium_on_medium", Report{Medium: 1}, "medium", true, false},
		{"low_on_low", Report{Low: 1}, "low", true, false},
		{"critical_on_none", Report{Critical: 5, High: 5}, "none", false, false},
		{"invalid_threshold", Report{}, "severe", false, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.report.ShouldFail(tc.failOn)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for failOn=%q, got nil", tc.failOn)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("ShouldFail(%q) = %v, want %v", tc.failOn, got, tc.want)
			}
		})
	}
}

func TestSARIFPathEncodingUNCCheckoutRootAndPrivacy(t *testing.T) {
	// MG-055 & MG-056: checkout root relative encoding for spaces/#/% + UNC preservation + no secret duplication.
	checkout := t.TempDir()
	nestedDir := filepath.Join(checkout, "Team A", "cfg#1")
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(nestedDir, "mcp%2.json")

	rep := &Report{
		Target: "all-harnesses",
		Findings: []Finding{
			{
				Server:      "s1",
				RuleID:      "CONFIG_INSECURE_REMOTE_HTTP",
				Category:    "network",
				Severity:    "high",
				ConfigPath:  cfgFile,
				Location:    "mcpServers.s1.url",
				Evidence:    "http://user:pw@remote.example.com/mcp?secret=SHOULD_NOT_LEAK",
				Description: "Insecure remote HTTP endpoint",
			},
			{
				Server:      "unc-srv",
				RuleID:      "CONFIG_UNWRAPPED_SERVER",
				Category:    "config",
				Severity:    "medium",
				ConfigPath:  `\\filesrv\share\Team A\mcp.json`,
				Location:    "mcpServers.unc-srv.command",
				Evidence:    "npx",
				Description: "Unwrapped server",
			},
			{
				Server:      "dyn-srv",
				Tool:        "exec_cmd",
				RuleID:      "SCHEMA_EXEC_CAPABILITY",
				Category:    "schema_risk",
				Severity:    "medium",
				Location:    "name",
				Evidence:    "exec_cmd",
				Description: "Dynamic execution tool",
			},
		},
	}

	doc := BuildSARIFWithOptions(rep, SARIFOptions{Version: "0.4.0", CheckoutRoot: checkout})
	results := doc.Runs[0].Results
	if len(results) != 3 {
		t.Fatalf("expected 3 SARIF results, got %d", len(results))
	}

	// 1. Checkout-relative URI with percent-encoded space, #, and %.
	uri0 := results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI
	if uri0 != "Team%20A/cfg%231/mcp%252.json" {
		t.Fatalf("unexpected encoded relative URI: %q", uri0)
	}
	// Privacy: raw secret query/userinfo must NOT appear in message or properties.
	rawBytes, _ := json.Marshal(doc)
	if strings.Contains(string(rawBytes), "SHOULD_NOT_LEAK") || strings.Contains(string(rawBytes), "user:pw") {
		t.Fatalf("SARIF leaked URL credentials/query: %s", string(rawBytes))
	}
	// Message must not duplicate evidence bracket.
	if strings.Contains(results[0].Message.Text, "[evidence:") {
		t.Fatalf("SARIF message duplicated evidence: %q", results[0].Message.Text)
	}

	// 2. UNC path preserved as file://filesrv/share/... with percent-encoded spaces.
	uri1 := results[1].Locations[0].PhysicalLocation.ArtifactLocation.URI
	if uri1 != "file://filesrv/share/Team%20A/mcp.json" {
		t.Fatalf("unexpected UNC URI: %q", uri1)
	}

	// 3. Dynamic finding includes logicalLocations alongside mcp:// URI.
	if len(results[2].Locations[0].LogicalLocations) != 1 || results[2].Locations[0].LogicalLocations[0].FullyQualifiedName != "dyn-srv/exec_cmd" {
		t.Fatalf("expected logicalLocations for dynamic finding, got %+v", results[2].Locations[0].LogicalLocations)
	}
}
