package scanner

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/saintose1/mcp-guard/internal/clientcfg"
	"github.com/saintose1/mcp-guard/internal/protocol"
)

func TestSchemaTokenPrecisionAndPackagePins(t *testing.T) {
	// MG-091: "filesystem" must NOT falsely trigger SCHEMA_EXEC_CAPABILITY;
	// "search_docs" with "query" must NOT falsely trigger SCHEMA_UNCONSTRAINED_SQL;
	// nested object properties MUST be inspected!
	rep := &Report{Target: "unit"}
	AuditTools(rep, "srv", []protocol.Tool{
		{
			Name:        "filesystem_read",
			Description: "Read a workspace file.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`),
		},
		{
			Name:        "search_docs",
			Description: "Search markdown docs by keyword.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}}}`),
		},
		{
			Name:        "batch_runner",
			Description: "Execute nested jobs.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"job":{"type":"object","properties":{"command":{"type":"string"}}}}}`),
		},
	})
	for _, f := range rep.Findings {
		if f.Tool == "filesystem_read" && f.RuleID == "SCHEMA_EXEC_CAPABILITY" {
			t.Fatalf("false positive SCHEMA_EXEC_CAPABILITY on filesystem_read")
		}
		if f.Tool == "search_docs" && f.RuleID == "SCHEMA_UNCONSTRAINED_SQL" {
			t.Fatalf("false positive SCHEMA_UNCONSTRAINED_SQL on search_docs")
		}
	}
	foundNested := false
	for _, f := range rep.Findings {
		if f.Tool == "batch_runner" && f.RuleID == "SCHEMA_UNCONSTRAINED_COMMAND" && strings.Contains(f.Location, "job.properties.command") {
			foundNested = true
		}
	}
	if !foundNested {
		t.Fatalf("missed nested SCHEMA_UNCONSTRAINED_COMMAND in batch_runner: %+v", rep.Findings)
	}

	// MG-092: floating tags (@latest, @^1.0.0), option values before package, drive roots D:\, and loopback netip.
	if isExactPinnedPackage("pkg@latest") || isExactPinnedPackage("@scope/pkg@^1.2.3") || isExactPinnedPackage("pkg") {
		t.Fatalf("floating package specs falsely treated as exact pins")
	}
	if !isExactPinnedPackage("pkg@1.2.3") || !isExactPinnedPackage("@scope/pkg@2025.3.28") || !isExactPinnedPackage("mcp-pkg==0.4.1") {
		t.Fatalf("exact pinned package specs falsely rejected")
	}
	if pkg := extractRunnerPackageSpec("npx", []string{"-y", "--registry", "https://registry.npmjs.org", "@scope/tool@latest"}); pkg != "@scope/tool@latest" {
		t.Fatalf("extractRunnerPackageSpec got %q", pkg)
	}
	if !isBroadFilesystemRootArg(`D:\`) || !isBroadFilesystemRootArg("E:/") {
		t.Fatalf("expected non-C Windows drive roots to trigger root filesystem check")
	}
	if isInsecureRemoteHTTP("http://127.0.0.2:8080/mcp") || isInsecureRemoteHTTP("http://sub.localhost/mcp") {
		t.Fatalf("loopback HTTP endpoint falsely flagged as insecure remote")
	}

	// MG-093: versioned portable mcpGuard/v1 fingerprint present in SARIF.
	r2 := &Report{Target: "all-harnesses"}
	auditHarnessServers(r2, "cursor", ".cursor/mcp.json", clientcfg.FormatJSONMCPServers, []clientcfg.ServerInfo{{
		Name:      "fs",
		Transport: "stdio",
		Command:   "npx",
		Args:      []string{"-y", "@modelcontextprotocol/server-filesystem@latest", `D:\`},
	}})
	doc := BuildSARIF(r2, "0.4.0")
	if len(doc.Runs[0].Results) == 0 || doc.Runs[0].Results[0].PartialFingerprints["mcpGuard/v1"] == "" {
		t.Fatalf("expected versioned mcpGuard/v1 fingerprint in SARIF: %+v", doc.Runs[0].Results)
	}
}

func FuzzSARIFLocation(f *testing.F) {
	for _, s := range []string{
		`C:\Team A\cfg#1\mcp%2.json`,
		`\\filesrv\share\Team A\mcp.json`,
		`\\ \0`,
		`\\host name#1\share\a`,
		`/home/user/my project/config.toml`,
		".",
		"",
		"relative/path with spaces/#hash.json",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if len(p) > 512 {
			return
		}
		uri := normalizePathURI(p, "")
		if uri == "" {
			t.Fatalf("empty URI returned for %q", p)
		}
		if strings.ContainsRune(uri, '\\') {
			t.Fatalf("backslash leaked into SARIF URI %q", uri)
		}
		if strings.ContainsRune(uri, ' ') || strings.ContainsRune(uri, '#') {
			t.Fatalf("unencoded space or '#' in SARIF URI %q", uri)
		}
	})
}
