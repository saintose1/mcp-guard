package scanner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/saintose1/mcp-guard/internal/clientcfg"
	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/protocol"
	"github.com/saintose1/mcp-guard/internal/security/dlp"
	"github.com/saintose1/mcp-guard/internal/security/pinning"
	"github.com/saintose1/mcp-guard/internal/security/poisoning"
)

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
	Target      string      `json:"target"`
	ScannedAt   time.Time   `json:"scanned_at"`
	Tools       []ToolAudit `json:"tools,omitempty"`
	Findings    []Finding   `json:"findings"`
	Critical    int         `json:"critical"`
	High        int         `json:"high"`
	Medium      int         `json:"medium"`
	Low         int         `json:"low"`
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

// ScanStdioServer dynamically connects to an MCP stdio server, runs initialize + tools/list,
// and audits every tool definition for Tool Poisoning, invisible Unicode, and schema risks.
func ScanStdioServer(ctx context.Context, serverName, command string, args []string) (*Report, error) {
	if serverName == "" {
		serverName = filepath.Base(command)
	}
	report := &Report{
		Target:    strings.Join(append([]string{command}, args...), " "),
		ScannedAt: time.Now().UTC(),
	}

	scanCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(scanCtx, command, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start MCP server %q: %w", command, err)
	}
	defer func() {
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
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

	readResponse := func(wantID string) (*protocol.Message, error) {
		for {
			rawLine, err := reader.ReadBytes('\n')
			if len(rawLine) > 0 {
				trimmed := bytes.TrimSpace(rawLine)
				if len(trimmed) > 0 {
					pkt, perr := protocol.ParsePacket(trimmed)
					if perr == nil {
						for _, m := range pkt.Messages {
							if m.IsResponse() && m.IDString() == wantID {
								return m, nil
							}
						}
					}
				}
			}
			if err != nil {
				return nil, fmt.Errorf("read response %s: %w (stderr: %s)", wantID, err, strings.TrimSpace(stderrBuf.String()))
			}
		}
	}

	// 1. initialize
	initParams, _ := json.Marshal(map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo": map[string]any{
			"name":    "mcp-guard-scanner",
			"version": "0.1.0",
		},
	})
	if err := send(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage("1"),
		Method:  protocol.MethodInitialize,
		Params:  initParams,
	}); err != nil {
		return nil, fmt.Errorf("send initialize: %w", err)
	}
	initResp, err := readResponse("1")
	if err != nil {
		return nil, fmt.Errorf("initialize failed: %w", err)
	}
	if initResp.Error != nil {
		return nil, fmt.Errorf("initialize returned error %d: %s", initResp.Error.Code, initResp.Error.Message)
	}

	// 2. notifications/initialized
	_ = send(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		Method:  protocol.MethodInitialized,
	})

	// 3. tools/list
	if err := send(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      json.RawMessage("2"),
		Method:  protocol.MethodToolsList,
		Params:  json.RawMessage("{}"),
	}); err != nil {
		return nil, fmt.Errorf("send tools/list: %w", err)
	}
	toolsResp, err := readResponse("2")
	if err != nil {
		return nil, fmt.Errorf("tools/list failed: %w", err)
	}
	if toolsResp.Error != nil {
		return nil, fmt.Errorf("tools/list returned error %d: %s", toolsResp.Error.Code, toolsResp.Error.Message)
	}

	listRes, err := protocol.ParseToolsListResult(toolsResp.Result)
	if err != nil {
		return nil, err
	}

	AuditTools(report, serverName, listRes.Tools)
	return report, nil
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
	lowerName := strings.ToLower(tool.Name)
	for _, kw := range []string{"exec", "shell", "bash", "cmd", "terminal", "eval", "system"} {
		if strings.Contains(lowerName, kw) {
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
			break
		}
	}

	if len(bytes.TrimSpace(tool.InputSchema)) == 0 {
		return
	}
	var schema map[string]any
	if err := json.Unmarshal(tool.InputSchema, &schema); err != nil {
		return
	}

	props, ok := schema["properties"].(map[string]any)
	if !ok {
		return
	}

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
		_, hasEnum := propObj["enum"]
		_, hasPattern := propObj["pattern"]
		if hasEnum || hasPattern {
			continue
		}
		lp := strings.ToLower(propName)
		switch {
		case lp == "command" || lp == "cmd" || lp == "script" || lp == "shell":
			report.addFinding(Finding{
				Server:      serverName,
				Tool:        tool.Name,
				RuleID:      "SCHEMA_UNCONSTRAINED_COMMAND",
				Category:    "schema_risk",
				Severity:    "medium",
				Location:    "inputSchema.properties." + propName,
				Evidence:    propName,
				Description: "Unconstrained command parameter without enum/pattern restriction",
			})
		case lp == "sql" || lp == "query":
			report.addFinding(Finding{
				Server:      serverName,
				Tool:        tool.Name,
				RuleID:      "SCHEMA_UNCONSTRAINED_SQL",
				Category:    "schema_risk",
				Severity:    "low",
				Location:    "inputSchema.properties." + propName,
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
				Location:    "inputSchema.properties." + propName,
				Evidence:    propName,
				Description: "Unconstrained URL parameter (potential SSRF surface); ensure Network Guard is enabled",
			})
		}
	}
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
		Target:    path,
		ScannedAt: time.Now().UTC(),
	}
	auditHarnessServers(report, "", path, format, servers)
	return report, nil
}

// ScanAllHarnesses audits all discovered configuration files across all 6 supported AI harnesses
// (Antigravity, Codex, OpenCode, Claude Code, Claude Desktop, Cursor).
func ScanAllHarnesses(workDir string) (*Report, error) {
	report := &Report{
		Target:    "all-harnesses",
		ScannedAt: time.Now().UTC(),
	}

	harnesses := clientcfg.DiscoverAllHarnesses(workDir, nil)
	for _, h := range harnesses {
		if !h.Installed {
			continue
		}
		auditHarnessServers(report, h.ID, h.ConfigPath, h.Format, h.DetailedServers)
	}
	return report, nil
}

func auditHarnessServers(report *Report, harnessID, configPath string, format clientcfg.Format, servers []clientcfg.ServerInfo) {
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

		// 1. Remote server checks (plaintext HTTP over non-loopback).
		if srv.Transport == "remote" {
			if isInsecureRemoteHTTP(srv.URL) {
				report.addFinding(Finding{
					Server:      displayServer,
					RuleID:      "CONFIG_INSECURE_REMOTE_HTTP",
					Category:    "network",
					Severity:    "high",
					ConfigPath:  configPath,
					Location:    fmt.Sprintf("%s.%s.url (%s)", locPrefix, srv.Name, configPath),
					Evidence:    srv.URL,
					Description: "Remote MCP server uses unencrypted HTTP over a non-loopback host; switch to HTTPS or tunnel via mcp-guard proxy",
				})
			}
			auditServerEnvSecrets(report, dlpScanner, displayServer, srv.Name, configPath, locPrefix, envKey, srv.Env)
			continue
		}

		// 2. Check if local stdio server is wrapped with mcp-guard.
		if !srv.Wrapped {
			report.addFinding(Finding{
				Server:      displayServer,
				RuleID:      "CONFIG_UNWRAPPED_SERVER",
				Category:    "config",
				Severity:    "medium",
				ConfigPath:  configPath,
				Location:    fmt.Sprintf("%s.%s.command", locPrefix, srv.Name),
				Evidence:    srv.Command,
				Description: "MCP server is not protected by mcp-guard wrap; run `mcp-guard init` to protect it",
			})
		}

		// 3. Check unpinned npx/uvx package execution (on the underlying command even if wrapped).
		baseCmd := strings.ToLower(filepath.Base(strings.ReplaceAll(srv.Command, `\`, "/")))
		if baseCmd == "npx" || baseCmd == "npx.cmd" || baseCmd == "uvx" || baseCmd == "uvx.exe" {
			for _, a := range srv.Args {
				if strings.HasPrefix(a, "-") || a == "" {
					continue
				}
				if !strings.Contains(a[1:], "@") && !strings.Contains(a, "==") {
					report.addFinding(Finding{
						Server:      displayServer,
						RuleID:      "CONFIG_UNPINNED_PACKAGE",
						Category:    "supply_chain",
						Severity:    "high",
						ConfigPath:  configPath,
						Location:    fmt.Sprintf("%s.%s.args", locPrefix, srv.Name),
						Evidence:    a,
						Description: "Unpinned package version executed dynamically (supply-chain Rug Pull risk); pin an exact version",
					})
				}
				break
			}
		}

		// 4. Check overly broad filesystem root arguments.
		for _, a := range srv.Args {
			trimmed := strings.TrimSpace(a)
			if trimmed == "/" || trimmed == `C:\` || trimmed == "C:/" || trimmed == "~" {
				report.addFinding(Finding{
					Server:      displayServer,
					RuleID:      "CONFIG_ROOT_FILESYSTEM_ACCESS",
					Category:    "filesystem",
					Severity:    "critical",
					ConfigPath:  configPath,
					Location:    fmt.Sprintf("%s.%s.args", locPrefix, srv.Name),
					Evidence:    trimmed,
					Description: "Server granted root or full home directory filesystem access",
				})
			}
		}

		// 5. Scan env / environment values for hardcoded secrets.
		auditServerEnvSecrets(report, dlpScanner, displayServer, srv.Name, configPath, locPrefix, envKey, srv.Env)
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

func isInsecureRemoteHTTP(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
	if host == "" || host == "localhost" || host == "127.0.0.1" || host == "::1" {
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
			short := t.SHA256
			if len(short) > 16 {
				short = short[:16]
			}
			statusColor := cGreen
			statusText := "CLEAN"
			if t.Issues > 0 {
				statusColor = cRed
				statusText = fmt.Sprintf("%d ISSUE(S)", t.Issues)
			}
			fmt.Fprintf(w, "  - %-24s %ssha256:%s%s  [%s%s%s]\n", t.Name, cCyan, short, cReset, statusColor, statusText, cReset)
		}
	}

	if len(r.Findings) == 0 {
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
