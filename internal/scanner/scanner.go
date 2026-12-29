package scanner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/saintose1/mcp-guard/internal/buildinfo"
	"github.com/saintose1/mcp-guard/internal/clientcfg"
	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/procutil"
	"github.com/saintose1/mcp-guard/internal/protocol"
	"github.com/saintose1/mcp-guard/internal/security/dlp"
	"github.com/saintose1/mcp-guard/internal/security/pinning"
	"github.com/saintose1/mcp-guard/internal/security/poisoning"
)

const (
	maxScanPages        = 100
	maxScanCatalogBytes = 16 << 20 // 16 MiB cumulative tools/list payload budget
	maxScanTools        = 10000
	maxStderrExcerptLen = 256
)

var supportedMCPProtocolVersions = []string{
	"2025-11-25",
	"2025-06-18",
	"2025-03-26",
	"2024-11-05",
}

// Finding represents a single security issue discovered during static or dynamic scanning.
type Finding struct {
	Server      string `json:"server"`
	Tool        string `json:"tool,omitempty"`
	RuleID      string `json:"rule_id"`
	Category    string `json:"category"`
	Severity    string `json:"severity"` // critical | high | medium | low | info
	ConfigPath  string `json:"config_path,omitempty"`
	Location    string `json:"location,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Description string `json:"description"`
}

// ToolAudit summarizes a single inspected tool from tools/list.
type ToolAudit struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Issues int    `json:"issues"`
}

// Report aggregates all static and dynamic scan results.
type Report struct {
	Sources        []string    `json:"-"`
	Target         string      `json:"target"`
	ScannedAt      time.Time   `json:"scanned_at"`
	ScannedSources int         `json:"scanned_sources,omitempty"`
	Incomplete     bool        `json:"incomplete,omitempty"`
	Errors         []string    `json:"errors,omitempty"`
	Tools          []ToolAudit `json:"tools,omitempty"`
	Findings       []Finding   `json:"findings"`
	Critical       int         `json:"critical"`
	High           int         `json:"high"`
	Medium         int         `json:"medium"`
	Low            int         `json:"low"`
}

// HasBlockingFindings reports whether any critical or high severity issues were found.
func (r *Report) HasBlockingFindings() bool {
	return r.Critical > 0 || r.High > 0
}

// ValidateFailOn checks whether level is a supported --fail-on threshold.
func ValidateFailOn(level string) error {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", "critical", "high", "medium", "low", "none":
		return nil
	default:
		return fmt.Errorf("invalid --fail-on level %q (expected critical, high, medium, low, or none)", level)
	}
}

// ShouldFail reports whether the report meets or exceeds the given severity threshold.
// Supported thresholds: critical, high (default), medium, low, none.
func (r *Report) ShouldFail(failOn string) (bool, error) {
	if err := ValidateFailOn(failOn); err != nil {
		return false, err
	}
	if r.Incomplete {
		return true, nil
	}
	switch strings.ToLower(strings.TrimSpace(failOn)) {
	case "none":
		return false, nil
	case "critical":
		return r.Critical > 0, nil
	case "", "high":
		return r.Critical > 0 || r.High > 0, nil
	case "medium":
		return r.Critical > 0 || r.High > 0 || r.Medium > 0, nil
	case "low":
		return r.Critical > 0 || r.High > 0 || r.Medium > 0 || r.Low > 0, nil
	default:
		return false, fmt.Errorf("invalid --fail-on level %q", failOn)
	}
}

func (r *Report) addFinding(f Finding) {
	r.Findings = append(r.Findings, f)
	switch strings.ToLower(f.Severity) {
	case "critical":
		r.Critical++
	case "high":
		r.High++
	case "medium":
		r.Medium++
	case "low":
		r.Low++
	}
}

func sanitizeStdioTarget(command string) string {
	base := filepath.Base(strings.ReplaceAll(strings.TrimSpace(command), `\`, "/"))
	if base == "" || base == "." || base == "/" {
		return "stdio:unknown"
	}
	return "stdio:" + base
}

func sanitizeStderrExcerpt(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	// Strip control characters and collapse whitespace to a single line.
	var clean strings.Builder
	lastSpace := false
	for _, r := range trimmed {
		if r == '\r' || r == '\n' || r == '\t' || r == ' ' {
			if !lastSpace {
				clean.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		clean.WriteRune(r)
		lastSpace = false
	}
	text := strings.TrimSpace(clean.String())

	// Redact any embedded credentials or tokens before exposing stderr excerpts (MG-055).
	if dlpScanner, err := dlp.NewScanner(config.DLPConfig{Enabled: true, EntropyThreshold: 3.8}); err == nil && dlpScanner != nil {
		text, _, _ = dlpScanner.ScanAndRedactString(text, "stderr", true)
	}
	text = redactURLsInText(text)
	if len(text) > maxStderrExcerptLen {
		text = text[:maxStderrExcerptLen] + "..."
	}
	return text
}

func redactURLsInText(text string) string {
	words := strings.Fields(text)
	changed := false
	for i, w := range words {
		lw := strings.ToLower(w)
		if strings.HasPrefix(lw, "http://") || strings.HasPrefix(lw, "https://") ||
			strings.HasPrefix(lw, "ws://") || strings.HasPrefix(lw, "wss://") {
			trimmed := strings.TrimRight(w, ".,;:!?)\"'")
			suffix := w[len(trimmed):]
			words[i] = clientcfg.SanitizeRemoteURL(trimmed) + suffix
			changed = true
		}
	}
	if !changed {
		return text
	}
	return strings.Join(words, " ")
}

// ScanStdioServer dynamically connects to an MCP stdio server, runs initialize + paginated tools/list,
// and audits every tool definition for Tool Poisoning, invisible Unicode, and schema risks.
func ScanStdioServer(ctx context.Context, serverName, command string, args []string) (*Report, error) {
	return ScanStdioServerWithOptions(ctx, serverName, command, args, nil, "")
}

// ScanStdioServerWithOptions dynamically audits a stdio MCP server using optional
// environment overrides and working directory matching the harness config (MG-045, MG-052, MG-053, MG-054, MG-055).
func ScanStdioServerWithOptions(ctx context.Context, serverName, command string, args []string, extraEnv map[string]string, workDir string) (*Report, error) {
	if serverName == "" {
		serverName = filepath.Base(strings.ReplaceAll(command, `\`, "/"))
	}
	report := &Report{
		Target:    sanitizeStdioTarget(command),
		ScannedAt: time.Now().UTC(),
		Findings:  []Finding{},
	}

	scanCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(scanCtx, command, args...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	if len(extraEnv) > 0 {
		env := append([]string{}, os.Environ()...)
		for k, v := range extraEnv {
			if strings.TrimSpace(k) != "" {
				env = append(env, k+"="+v)
			}
		}
		cmd.Env = env
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	stderrBuf := procutil.NewBoundedBuffer(procutil.DefaultMaxStderrBytes)
	cmd.Stderr = stderrBuf

	proc, err := procutil.StartProcessTree(cmd, true, nil)
	if err != nil {
		return nil, fmt.Errorf("start MCP server %q: %w", sanitizeStdioTarget(command), err)
	}
	defer func() {
		_ = stdin.Close()
		_ = proc.Close()
	}()

	// Ensure context cancellation immediately stops the entire process tree so
	// grandchildren holding inherited stdout/stderr pipes cannot block Wait().
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-scanCtx.Done():
			_ = stdin.Close()
			proc.Stop()
		case <-stopWatch:
		}
	}()

	reader := bufio.NewReaderSize(stdout, 64*1024)

	send := func(msg *protocol.Message) error {
		line, err := protocol.EncodeMessageLine(msg)
		if err != nil {
			return err
		}
		_, err = stdin.Write(append(line, '\n'))
		return err
	}

	nextID := 0
	callRPC := func(method string, params any) (*protocol.Message, error) {
		nextID++
		idRaw := json.RawMessage(fmt.Sprintf("%d", nextID))
		wantKey, _ := protocol.CanonicalIDKey(idRaw)

		var pRaw json.RawMessage
		if params != nil {
			b, err := json.Marshal(params)
			if err != nil {
				return nil, err
			}
			pRaw = b
		}
		if err := send(&protocol.Message{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      idRaw,
			Method:  method,
			Params:  pRaw,
		}); err != nil {
			return nil, fmt.Errorf("send %s: %w", method, err)
		}

		for {
			if scanCtx.Err() != nil {
				return nil, fmt.Errorf("%s timed out: %w", method, scanCtx.Err())
			}
			rawLine, err := procutil.ReadLineLimited(reader, procutil.DefaultMaxFrameBytes)
			if len(rawLine) > 0 {
				trimmed := bytes.TrimSpace(rawLine)
				if len(trimmed) > 0 {
					pkt, perr := protocol.ParsePacket(trimmed)
					if perr == nil {
						for _, m := range pkt.Messages {
							// Handle server-initiated requests (e.g., ping) instead of silently dropping them (MG-053).
							if m.IsRequest() {
								var reply *protocol.Message
								if m.Method == "ping" {
									reply = &protocol.Message{
										JSONRPC: protocol.JSONRPCVersion,
										ID:      m.ID,
										Result:  json.RawMessage(`{}`),
									}
								} else {
									reply = protocol.NewErrorResponse(m.ID, protocol.CodeMethodNotFound, fmt.Sprintf("scanner does not handle server method %q", m.Method), nil)
								}
								if werr := send(reply); werr != nil {
									return nil, fmt.Errorf("reply to server request %q: %w", m.Method, werr)
								}
								continue
							}
							if m.IsResponse() {
								if gotKey, ok := protocol.CanonicalIDKey(m.ID); ok && gotKey == wantKey {
									return m, nil
								}
							}
						}
					}
				}
			}
			if err != nil {
				excerpt := sanitizeStderrExcerpt(stderrBuf.String())
				if excerpt != "" {
					return nil, fmt.Errorf("read response for %s: %w (stderr: %s)", method, err, excerpt)
				}
				return nil, fmt.Errorf("read response for %s: %w", method, err)
			}
		}
	}

	// 1. Versioned initialize handshake (try newest profile first, fall back to older profile if rejected).
	initVersions := []string{"2025-11-25", "2025-03-26"}
	var initResp *protocol.Message
	var initErr error
	for idx, pv := range initVersions {
		initResp, initErr = callRPC(protocol.MethodInitialize, map[string]any{
			"protocolVersion": pv,
			"capabilities":    map[string]any{},
			"clientInfo": map[string]any{
				"name":    "mcp-guard-scanner",
				"version": buildinfo.Get(),
			},
		})
		if initErr != nil {
			return nil, fmt.Errorf("initialize failed: %w", initErr)
		}
		if initResp.Error == nil {
			break
		}
		if idx == len(initVersions)-1 {
			return nil, fmt.Errorf("initialize returned error %d: %s", initResp.Error.Code, initResp.Error.Message)
		}
	}

	if err := validateInitializeResult(initResp.Result); err != nil {
		return nil, fmt.Errorf("incompatible initialize result: %w", err)
	}

	// 2. notifications/initialized (must check write error per MG-053).
	if err := send(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		Method:  protocol.MethodInitialized,
	}); err != nil {
		return nil, fmt.Errorf("send notifications/initialized: %w", err)
	}

	// 3. Paginated tools/list traversal with opaque cursor, cycle detection, and resource caps (MG-052).
	var allTools []protocol.Tool
	seenCursors := make(map[string]struct{})
	cursor := ""
	totalPayloadBytes := 0

	for page := 1; ; page++ {
		if page > maxScanPages {
			err := fmt.Errorf("tools/list pagination exceeded %d pages", maxScanPages)
			report.Incomplete = true
			report.Errors = append(report.Errors, err.Error())
			AuditTools(report, serverName, allTools)
			return report, err
		}

		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		toolsResp, err := callRPC(protocol.MethodToolsList, params)
		if err != nil {
			report.Incomplete = true
			report.Errors = append(report.Errors, fmt.Sprintf("tools/list page %d failed: %v", page, err))
			AuditTools(report, serverName, allTools)
			return report, fmt.Errorf("tools/list page %d failed: %w", page, err)
		}
		if toolsResp.Error != nil {
			err := fmt.Errorf("tools/list page %d returned error %d: %s", page, toolsResp.Error.Code, toolsResp.Error.Message)
			report.Incomplete = true
			report.Errors = append(report.Errors, err.Error())
			AuditTools(report, serverName, allTools)
			return report, err
		}

		totalPayloadBytes += len(toolsResp.Result)
		if totalPayloadBytes > maxScanCatalogBytes {
			err := fmt.Errorf("tools/list payload exceeded %d byte budget", maxScanCatalogBytes)
			report.Incomplete = true
			report.Errors = append(report.Errors, err.Error())
			AuditTools(report, serverName, allTools)
			return report, err
		}

		listRes, err := protocol.ParseToolsListResult(toolsResp.Result)
		if err != nil {
			report.Incomplete = true
			report.Errors = append(report.Errors, fmt.Sprintf("tools/list page %d invalid: %v", page, err))
			AuditTools(report, serverName, allTools)
			return report, fmt.Errorf("tools/list page %d invalid: %w", page, err)
		}

		if len(allTools)+len(listRes.Tools) > maxScanTools {
			err := fmt.Errorf("tools/list exceeded %d tool limit", maxScanTools)
			report.Incomplete = true
			report.Errors = append(report.Errors, err.Error())
			AuditTools(report, serverName, allTools)
			return report, err
		}
		allTools = append(allTools, listRes.Tools...)

		if listRes.NextCursor == "" {
			break
		}
		if _, dup := seenCursors[listRes.NextCursor]; dup {
			err := fmt.Errorf("tools/list pagination repeated cursor on page %d", page)
			report.Incomplete = true
			report.Errors = append(report.Errors, err.Error())
			AuditTools(report, serverName, allTools)
			return report, err
		}
		seenCursors[listRes.NextCursor] = struct{}{}
		cursor = listRes.NextCursor
	}

	report.ScannedSources = 1
	AuditTools(report, serverName, allTools)
	return report, nil
}

func validateInitializeResult(raw json.RawMessage) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("empty initialize result")
	}
	var res struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return fmt.Errorf("parse initialize result: %w", err)
	}
	pv := strings.TrimSpace(res.ProtocolVersion)
	if pv == "" {
		return errors.New("initialize result missing protocolVersion")
	}
	for _, known := range supportedMCPProtocolVersions {
		if pv == known {
			return nil
		}
	}
	// Accept YYYY-MM-DD dated MCP protocol versions from newer/intermediate specs while rejecting arbitrary garbage.
	if len(pv) == 10 && pv[4] == '-' && pv[7] == '-' {
		for i, c := range pv {
			if i == 4 || i == 7 {
				continue
			}
			if c < '0' || c > '9' {
				return fmt.Errorf("unsupported protocolVersion %q", pv)
			}
		}
		return nil
	}
	return fmt.Errorf("unsupported protocolVersion %q", pv)
}

// AuditTools runs deterministic poisoning, Unicode, and dangerous-schema checks on a slice of tools.
func AuditTools(report *Report, serverName string, tools []protocol.Tool) {
	detector := poisoning.NewDetector(config.PoisoningConfig{
		Enabled:           true,
		BlockOnToolList:   true,
		CheckUnicode:      true,
		CheckCrossTool:    true,
		CheckExfiltration: true,
	})

	for _, tool := range tools {
		hash, _, _ := pinning.ComputeHash(tool)
		before := len(report.Findings)

		// 1. Poisoning & Unicode detection.
		for _, pf := range detector.ScanTool(tool) {
			report.addFinding(Finding{
				Server:      serverName,
				Tool:        tool.Name,
				RuleID:      pf.RuleID,
				Category:    pf.Category,
				Severity:    pf.Severity,
				Location:    pf.Location,
				Evidence:    pf.Evidence,
				Description: pf.Description,
			})
		}

		// 2. Dangerous tool capability / unconstrained input schema analysis.
		auditToolSchemaRisks(report, serverName, tool)

		report.Tools = append(report.Tools, ToolAudit{
			Name:   tool.Name,
			SHA256: hash,
			Issues: len(report.Findings) - before,
		})
	}
}

func auditToolSchemaRisks(report *Report, serverName string, tool protocol.Tool) {
	// Tokenize tool name on word/camelCase boundaries so benign words like "filesystem"
	// do not match "system" as an arbitrary exec capability (MG-091).
	tokens := splitIdentifierTokens(tool.Name)
	execTool := false
	sqlTool := false
	for _, tok := range tokens {
		switch tok {
		case "exec", "execute", "shell", "bash", "sh", "cmd", "terminal", "eval", "powershell", "pwsh", "system":
			execTool = true
		case "sql", "postgres", "pg", "mysql", "sqlite", "mariadb", "mssql", "database", "db", "duckdb", "clickhouse":
			sqlTool = true
		}
	}
	if execTool {
		report.addFinding(Finding{
			Server:      serverName,
			Tool:        tool.Name,
			RuleID:      "SCHEMA_EXEC_CAPABILITY",
			Category:    "schema_risk",
			Severity:    "medium",
			Location:    "name",
			Evidence:    tool.Name,
			Description: "Tool exposes arbitrary command/code execution surface; enforce Shell Guard or HITL approval",
		})
	}

	if len(bytes.TrimSpace(tool.InputSchema)) == 0 {
		return
	}
	var schema map[string]any
	if err := json.Unmarshal(tool.InputSchema, &schema); err != nil {
		return
	}

	visitedNodes := 0
	var walkSchema func(node map[string]any, loc string, depth int)
	walkSchema = func(node map[string]any, loc string, depth int) {
		if node == nil || depth > 8 || visitedNodes > 512 {
			return
		}
		visitedNodes++

		if props, ok := node["properties"].(map[string]any); ok {
			propNames := make([]string, 0, len(props))
			for k := range props {
				propNames = append(propNames, k)
			}
			sort.Strings(propNames)

			for _, propName := range propNames {
				propObj, ok := props[propName].(map[string]any)
				if !ok {
					continue
				}
				propLoc := loc + ".properties." + propName
				_, hasEnum := propObj["enum"]
				_, hasPattern := propObj["pattern"]
				if !hasEnum && !hasPattern {
					lp := strings.ToLower(propName)
					switch {
					case lp == "command" || lp == "cmd" || lp == "script" || lp == "shell":
						report.addFinding(Finding{
							Server:      serverName,
							Tool:        tool.Name,
							RuleID:      "SCHEMA_UNCONSTRAINED_COMMAND",
							Category:    "schema_risk",
							Severity:    "medium",
							Location:    propLoc,
							Evidence:    propName,
							Description: "Unconstrained command parameter without enum/pattern restriction",
						})
					case lp == "sql" || lp == "sql_query" || lp == "raw_sql" || (lp == "query" && (sqlTool || strings.Contains(strings.ToLower(tool.Description), "sql"))):
						report.addFinding(Finding{
							Server:      serverName,
							Tool:        tool.Name,
							RuleID:      "SCHEMA_UNCONSTRAINED_SQL",
							Category:    "schema_risk",
							Severity:    "low",
							Location:    propLoc,
							Evidence:    propName,
							Description: "Unconstrained SQL/query parameter; ensure SQL Guard is enabled",
						})
					case lp == "url" || lp == "endpoint" || lp == "webhook":
						report.addFinding(Finding{
							Server:      serverName,
							Tool:        tool.Name,
							RuleID:      "SCHEMA_UNCONSTRAINED_URL",
							Category:    "schema_risk",
							Severity:    "low",
							Location:    propLoc,
							Evidence:    propName,
							Description: "Unconstrained URL parameter (potential SSRF surface); ensure Network Guard is enabled",
						})
					}
				}
				// Recurse into nested object/array schemas (MG-091).
				walkSchema(propObj, propLoc, depth+1)
			}
		}
		if items, ok := node["items"].(map[string]any); ok {
			walkSchema(items, loc+".items", depth+1)
		}
		for _, comb := range []string{"anyOf", "oneOf", "allOf"} {
			if arr, ok := node[comb].([]any); ok {
				for idx, elem := range arr {
					if m, ok := elem.(map[string]any); ok {
						walkSchema(m, fmt.Sprintf("%s.%s[%d]", loc, comb, idx), depth+1)
					}
				}
			}
		}
	}

	walkSchema(schema, "inputSchema", 0)
}

func splitIdentifierTokens(name string) []string {
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	var prev rune
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			prev = 0
			continue
		}
		if unicode.IsUpper(r) && prev != 0 && unicode.IsLower(prev) {
			flush()
		}
		cur.WriteRune(r)
		prev = r
	}
	flush()
	return tokens
}

// ScanConfigFile statically audits any supported AI harness configuration file
// (Antigravity, Codex TOML, OpenCode JSON/JSONC, Claude Code, Claude Desktop, Cursor)
// with automatic format detection and safe handling of 0-byte empty files.
func ScanConfigFile(path string) (*Report, error) {
	servers, format, err := clientcfg.InspectFile(path, "")
	if err != nil {
		return nil, err
	}

	report := &Report{
		Target:         path,
		ScannedAt:      time.Now().UTC(),
		ScannedSources: 1,
		Findings:       []Finding{},
	}
	report.Sources = []string{path}
	auditHarnessServers(report, "", path, format, servers)
	return report, nil
}

// ScanAllHarnesses audits all discovered configuration files across all 6 supported AI harnesses
// (Antigravity, Codex, OpenCode, Claude Code, Claude Desktop, Cursor).
func ScanAllHarnesses(workDir string) (*Report, error) {
	report := &Report{
		Target:    "all-harnesses",
		ScannedAt: time.Now().UTC(),
		Findings:  []Finding{},
	}

	harnesses := clientcfg.DiscoverAllHarnesses(workDir, nil)
	for _, h := range harnesses {
		if len(h.Errors) > 0 {
			report.Incomplete = true
			for _, e := range h.Errors {
				report.Errors = append(report.Errors, h.ID+": "+e)
			}
		}
		if !h.Installed {
			continue
		}
		report.ScannedSources += h.ScannedSources
		report.Sources = append(report.Sources, h.ConfigPaths...)
		auditHarnessServers(report, h.ID, h.ConfigPath, h.Format, h.DetailedServers)
	}
	return report, nil
}

func auditHarnessServers(report *Report, harnessID, fallbackConfigPath string, format clientcfg.Format, servers []clientcfg.ServerInfo) {
	if len(servers) == 0 {
		return
	}

	dlpScanner, _ := dlp.NewScanner(config.DLPConfig{
		Enabled:          true,
		EntropyThreshold: 3.8,
	})

	locPrefix := "mcpServers"
	envKey := "env"
	switch format {
	case clientcfg.FormatTOMLCodex:
		locPrefix = "mcp_servers"
		envKey = "env"
	case clientcfg.FormatJSONCOpenCode:
		locPrefix = "mcp.servers"
		envKey = "environment"
	}

	for _, srv := range servers {
		displayServer := srv.Name
		if harnessID != "" {
			displayServer = harnessID + "/" + srv.Name
		}
		cfgPath := srv.ConfigPath
		if cfgPath == "" {
			cfgPath = fallbackConfigPath
		}

		// 1. Remote server checks (plaintext HTTP over non-loopback).
		if srv.Transport == "remote" {
			if isInsecureRemoteHTTP(srv.URL) {
				safeURL := clientcfg.SanitizeRemoteURL(srv.URL)
				report.addFinding(Finding{
					Server:      displayServer,
					RuleID:      "CONFIG_INSECURE_REMOTE_HTTP",
					Category:    "network",
					Severity:    "high",
					ConfigPath:  cfgPath,
					Location:    fmt.Sprintf("%s.%s.url", locPrefix, srv.Name),
					Evidence:    safeURL,
					Description: "Remote MCP server uses unencrypted HTTP over a non-loopback host; switch to HTTPS or tunnel via mcp-guard proxy",
				})
			}
			auditServerEnvSecrets(report, dlpScanner, displayServer, srv.Name, cfgPath, locPrefix, envKey, srv.Env)
			continue
		}

		// 2. Check if local stdio server is wrapped with mcp-guard.
		if !srv.Wrapped {
			report.addFinding(Finding{
				Server:      displayServer,
				RuleID:      "CONFIG_UNWRAPPED_SERVER",
				Category:    "config",
				Severity:    "medium",
				ConfigPath:  cfgPath,
				Location:    fmt.Sprintf("%s.%s.command", locPrefix, srv.Name),
				Evidence:    filepath.Base(strings.ReplaceAll(srv.Command, `\`, "/")),
				Description: "MCP server is not protected by mcp-guard wrap; run `mcp-guard init` to protect it",
			})
		}

		// 3. Check unpinned npx/uvx package execution (flag-aware and rejects floating tags like @latest, MG-092).
		baseCmd := strings.ToLower(filepath.Base(strings.ReplaceAll(srv.Command, `\`, "/")))
		if baseCmd == "npx" || baseCmd == "npx.cmd" || baseCmd == "uvx" || baseCmd == "uvx.exe" {
			if pkgSpec := extractRunnerPackageSpec(baseCmd, srv.Args); pkgSpec != "" && !isExactPinnedPackage(pkgSpec) {
				ev := pkgSpec
				if strings.Contains(ev, "://") {
					ev = clientcfg.SanitizeRemoteURL(ev)
				}
				report.addFinding(Finding{
					Server:      displayServer,
					RuleID:      "CONFIG_UNPINNED_PACKAGE",
					Category:    "supply_chain",
					Severity:    "high",
					ConfigPath:  cfgPath,
					Location:    fmt.Sprintf("%s.%s.args", locPrefix, srv.Name),
					Evidence:    ev,
					Description: "Unpinned or floating package version executed dynamically (supply-chain Rug Pull risk); pin an exact version",
				})
			}
		}

		// 4. Check overly broad filesystem root arguments (POSIX /, home ~, and ANY Windows drive root X:\ or X:/, MG-092).
		for _, a := range srv.Args {
			trimmed := strings.TrimSpace(a)
			if isBroadFilesystemRootArg(trimmed) {
				report.addFinding(Finding{
					Server:      displayServer,
					RuleID:      "CONFIG_ROOT_FILESYSTEM_ACCESS",
					Category:    "filesystem",
					Severity:    "critical",
					ConfigPath:  cfgPath,
					Location:    fmt.Sprintf("%s.%s.args", locPrefix, srv.Name),
					Evidence:    trimmed,
					Description: "Server granted root or full home directory filesystem access",
				})
			}
		}

		// 5. Scan env / environment values for hardcoded secrets.
		auditServerEnvSecrets(report, dlpScanner, displayServer, srv.Name, cfgPath, locPrefix, envKey, srv.Env)
	}
}

func auditServerEnvSecrets(
	report *Report,
	dlpScanner *dlp.Scanner,
	displayServer, serverName, configPath, locPrefix, envKey string,
	envMap map[string]string,
) {
	if dlpScanner == nil || len(envMap) == 0 {
		return
	}
	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sv := envMap[k]
		_, findings, _ := dlpScanner.ScanAndRedactString(k+"="+sv, envKey+"."+k, false)
		for _, df := range findings {
			report.addFinding(Finding{
				Server:      displayServer,
				RuleID:      "CONFIG_HARDCODED_SECRET",
				Category:    "dlp",
				Severity:    "high",
				ConfigPath:  configPath,
				Location:    fmt.Sprintf("%s.%s.%s.%s", locPrefix, serverName, envKey, k),
				Evidence:    df.Type + " (" + df.Masked + ")",
				Description: "Hardcoded secret detected in MCP harness configuration file",
			})
		}
	}
}

func extractRunnerPackageSpec(baseCmd string, args []string) string {
	isUVX := strings.HasPrefix(baseCmd, "uvx")
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		if a == "" {
			continue
		}
		if a == "--" {
			if i+1 < len(args) {
				return strings.TrimSpace(args[i+1])
			}
			return ""
		}
		if isUVX {
			if a == "--from" && i+1 < len(args) {
				return strings.TrimSpace(args[i+1])
			}
			if strings.HasPrefix(a, "--from=") {
				return strings.TrimSpace(strings.TrimPrefix(a, "--from="))
			}
			if a == "--python" || a == "-p" || a == "--with" || a == "--index-url" || a == "--extra-index-url" {
				i++ // skip option value
				continue
			}
		} else {
			if (a == "-p" || a == "--package") && i+1 < len(args) {
				return strings.TrimSpace(args[i+1])
			}
			if strings.HasPrefix(a, "--package=") {
				return strings.TrimSpace(strings.TrimPrefix(a, "--package="))
			}
			if a == "-c" || a == "--call" || a == "--registry" || a == "--cache" || a == "--node-arg" {
				i++ // skip option value
				continue
			}
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return a
	}
	return ""
}

// isExactPinnedPackage checks whether pkgSpec specifies an exact pinned version
// (e.g. "pkg@1.2.3", "@scope/pkg@1.2.3-rc.1", "pkg==1.2.3") rather than a floating
// tag or semver range ("pkg", "pkg@latest", "pkg@next", "pkg@^1.0.0", "pkg>=1.0") (MG-092).
func isExactPinnedPackage(spec string) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return false
	}
	// Python PEP 440 exact pin: name==1.2.3
	if idx := strings.Index(spec, "=="); idx > 0 {
		ver := strings.TrimSpace(spec[idx+2:])
		return ver != "" && !strings.ContainsAny(ver, "*^~><, ") && ver[0] >= '0' && ver[0] <= '9'
	}
	// npm / scoped package: [@scope/]name@version
	searchStart := 0
	if strings.HasPrefix(spec, "@") {
		slash := strings.IndexByte(spec, '/')
		if slash < 0 {
			return false
		}
		searchStart = slash + 1
	}
	at := strings.IndexByte(spec[searchStart:], '@')
	if at < 0 {
		return false
	}
	ver := strings.TrimSpace(spec[searchStart+at+1:])
	if ver == "" {
		return false
	}
	lower := strings.ToLower(ver)
	switch lower {
	case "latest", "next", "canary", "beta", "alpha", "rc", "nightly", "dev", "main", "master", "*":
		return false
	}
	if strings.HasPrefix(ver, "^") || strings.HasPrefix(ver, "~") || strings.HasPrefix(ver, ">") || strings.HasPrefix(ver, "<") || strings.Contains(ver, "*") || strings.Contains(ver, "x") || strings.Contains(ver, "X") {
		return false
	}
	return ver[0] >= '0' && ver[0] <= '9'
}

func isBroadFilesystemRootArg(trimmed string) bool {
	if trimmed == "/" || trimmed == `\` || trimmed == "~" || trimmed == "~/" || trimmed == `~\` {
		return true
	}
	if len(trimmed) == 3 &&
		((trimmed[0] >= 'a' && trimmed[0] <= 'z') || (trimmed[0] >= 'A' && trimmed[0] <= 'Z')) &&
		trimmed[1] == ':' && (trimmed[2] == '\\' || trimmed[2] == '/') {
		return true
	}
	return false
}

func isInsecureRemoteHTTP(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := strings.ToLower(strings.TrimRight(strings.Trim(u.Hostname(), "[]"), "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	if z := strings.IndexByte(host, '%'); z >= 0 {
		host = host[:z]
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.Unmap().IsLoopback() {
		return false
	}
	return true
}

// PrintReport renders a colored human-readable security audit report to w.
func PrintReport(w io.Writer, r *Report, useColor bool) {
	cReset, cBold, cRed, cYellow, cGreen, cCyan, cDim := "", "", "", "", "", "", ""
	if useColor {
		cReset = "\033[0m"
		cBold = "\033[1m"
		cRed = "\033[31m"
		cYellow = "\033[33m"
		cGreen = "\033[32m"
		cCyan = "\033[36m"
		cDim = "\033[90m"
	}

	fmt.Fprintf(w, "\n%sMCP-Guard Security Audit Report%s\n", cBold, cReset)
	fmt.Fprintf(w, "%sTarget:%s  %s\n", cDim, cReset, r.Target)
	fmt.Fprintf(w, "%sTime:%s    %s\n", cDim, cReset, r.ScannedAt.Format(time.RFC3339))

	if len(r.Tools) > 0 {
		fmt.Fprintf(w, "\n%sDiscovered Tools (%d):%s\n", cBold, len(r.Tools), cReset)
		for _, t := range r.Tools {
			short := pinning.ShortHash(t.SHA256)
			statusColor := cGreen
			statusText := "CLEAN"
			if t.Issues > 0 {
				statusColor = cRed
				statusText = fmt.Sprintf("%d ISSUE(S)", t.Issues)
			}
			fmt.Fprintf(w, "  - %-24s %ssha256:%s%s  [%s%s%s]\n", t.Name, cCyan, short, cReset, statusColor, statusText, cReset)
		}
	}

	if r.Incomplete || len(r.Errors) > 0 {
		fmt.Fprintf(w, "\n%s[INCOMPLETE] Scan encountered %d error(s):%s\n", cYellow, len(r.Errors), cReset)
		for _, e := range r.Errors {
			fmt.Fprintf(w, "  - %s\n", e)
		}
	}

	if len(r.Findings) == 0 {
		if r.Incomplete {
			fmt.Fprintf(w, "\n%s[WARN] No findings collected, but scan was incomplete.%s\n\n", cYellow, cReset)
			return
		}
		fmt.Fprintf(w, "\n%s[PASS] No security issues detected.%s\n\n", cGreen, cReset)
		return
	}

	fmt.Fprintf(w, "\n%sFindings (%d):%s\n", cBold, len(r.Findings), cReset)
	for _, f := range r.Findings {
		sevColor := cDim
		switch strings.ToLower(f.Severity) {
		case "critical", "high":
			sevColor = cRed
		case "medium":
			sevColor = cYellow
		case "low":
			sevColor = cCyan
		}
		target := f.Server
		if f.Tool != "" {
			target += "/" + f.Tool
		}
		fmt.Fprintf(w, "  [%s%-8s%s] %s%-28s%s (%s)\n", sevColor, strings.ToUpper(f.Severity), cReset, cBold, f.RuleID, cReset, target)
		fmt.Fprintf(w, "             %s\n", f.Description)
		if f.Location != "" || f.Evidence != "" {
			fmt.Fprintf(w, "             %slocation=%s  evidence=%s%s\n", cDim, f.Location, f.Evidence, cReset)
		}
	}

	fmt.Fprintf(w, "\n%sSummary:%s critical=%s%d%s  high=%s%d%s  medium=%s%d%s  low=%d\n\n",
		cBold, cReset,
		cRed, r.Critical, cReset,
		cRed, r.High, cReset,
		cYellow, r.Medium, cReset,
		r.Low,
	)
}
