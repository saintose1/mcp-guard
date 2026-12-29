package demo

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/saintose1/mcp-guard/internal/audit"
	"github.com/saintose1/mcp-guard/internal/buildinfo"
	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/hub"
	"github.com/saintose1/mcp-guard/internal/procutil"
	"github.com/saintose1/mcp-guard/internal/protocol"
	"github.com/saintose1/mcp-guard/internal/security/pinning"
)

// ScenarioResult records the verified outcome of one Red-Team attack scenario.
type ScenarioResult struct {
	Number  int
	Name    string
	Attack  string
	Passed  bool
	Outcome string
	Detail  string
}

// RunOptions configures the interactive Red-Team simulator (`mcp-guard demo`).
type RunOptions struct {
	BinaryPath string
	HubAddr    string
	Dashboard  bool
	HoldOpen   bool // If true with Dashboard, wait until ctx is cancelled so user can explore UI
	UseColor   bool
	Out        io.Writer
}

// Run executes all 5 real-world MCP attack scenarios through an actual `mcp-guard wrap`
// proxy process wrapping the built-in evil MCP server over stdio.
func Run(ctx context.Context, opts RunOptions) ([]ScenarioResult, error) {
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	binPath := opts.BinaryPath
	if binPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("locate mcp-guard executable: %w", err)
		}
		binPath = exe
	}

	cfg, err := config.FromPreset("developer")
	if err != nil {
		return nil, err
	}
	if opts.HubAddr != "" {
		cfg.Hub.ListenAddr = opts.HubAddr
	}
	cfg.Normalize()

	// Use an isolated temporary pins file so every demo run cleanly reproduces
	// Step 1 (TOFU pin) -> Step 2 (Rug Pull SHA-256 mismatch) deterministically.
	tempDir, err := os.MkdirTemp("", "mcp-guard-demo-*")
	if err != nil {
		return nil, fmt.Errorf("create demo temp dir: %w", err)
	}
	defer os.RemoveAll(tempDir)
	pinsPath := filepath.Join(tempDir, "demo-pins.json")

	// Start or attach to the Hub when --dashboard is enabled (or if Hub is already running).
	var attach *hub.Attachment
	if opts.HubAddr != "off" && (opts.Dashboard || hub.CheckHealth(cfg.Hub.ListenAddr)) {
		auditStore, _ := audit.NewStore(cfg.Audit.LogPath)
		pinStore, _ := pinning.NewStore(pinsPath)
		attach, _ = hub.ConnectOrStart(cfg, opts.Dashboard, auditStore, pinStore)
		if attach != nil {
			defer attach.Close()
		}
	}

	cReset, cBold, cRed, cGreen, cYellow, cCyan, cDim := "", "", "", "", "", "", ""
	if opts.UseColor {
		cReset = "\033[0m"
		cBold = "\033[1m"
		cRed = "\033[31m"
		cGreen = "\033[32m"
		cYellow = "\033[33m"
		cCyan = "\033[36m"
		cDim = "\033[90m"
	}

	fmt.Fprintf(opts.Out, "\n%s====================================================================%s\n", cCyan, cReset)
	fmt.Fprintf(opts.Out, "%s  MCP-Guard Live Red-Team Simulator (5 Real-World MCP Attacks)%s\n", cBold, cReset)
	fmt.Fprintf(opts.Out, "%s====================================================================%s\n", cCyan, cReset)
	if attach != nil && attach.DashboardURL != "" {
		fmt.Fprintf(opts.Out, "  %sLive Dashboard:%s %s%s%s (%s)\n", cDim, cReset, cCyan, attach.DashboardURL, cReset, attach.Mode)
	}
	fmt.Fprintf(opts.Out, "  %sTransport:%s      Real stdio proxy (%s wrap -> evil-server)\n\n", cDim, cReset, filepath.Base(binPath))

	// Spawn real `mcp-guard wrap` wrapping `mcp-guard evil-server`.
	wrapArgs := []string{
		"wrap",
		"--server", "evil-demo",
		"--preset", "developer",
		"--pin-mode", "tofu",
		"--pins", pinsPath,
		"--hub", cfg.Hub.ListenAddr,
		"--",
		binPath, "evil-server",
	}

	cmdCtx, cancelCmd := context.WithTimeout(ctx, 30*time.Second)
	defer cancelCmd()

	cmd := exec.CommandContext(cmdCtx, binPath, wrapArgs...)
	configureDemoCmd(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("demo stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("demo stdout pipe: %w", err)
	}
	stderrBuf := procutil.NewBoundedBuffer(procutil.DefaultMaxStderrBytes)
	cmd.Stderr = stderrBuf

	proc, err := procutil.StartProcessTree(cmd, true, nil)
	if err != nil {
		return nil, fmt.Errorf("launch mcp-guard wrap: %w", err)
	}
	defer func() {
		_ = stdin.Close()
		_ = proc.Close()
	}()

	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-cmdCtx.Done():
			_ = stdin.Close()
			proc.Stop()
		case <-stopWatch:
		}
	}()

	reader := bufio.NewReaderSize(stdout, 64*1024)
	nextID := 0
	callRPC := func(method string, params any) (*protocol.Message, error) {
		nextID++
		idRaw := json.RawMessage(fmt.Sprintf("%d", nextID))
		wantKey, _ := protocol.CanonicalIDKey(idRaw)
		var pRaw json.RawMessage
		if params != nil {
			b, _ := json.Marshal(params)
			pRaw = b
		}
		req := &protocol.Message{
			JSONRPC: protocol.JSONRPCVersion,
			ID:      idRaw,
			Method:  method,
			Params:  pRaw,
		}
		line, err := protocol.EncodeMessageLine(req)
		if err != nil {
			return nil, err
		}
		if _, err := stdin.Write(append(line, '\n')); err != nil {
			return nil, err
		}
		for {
			rawLine, err := procutil.ReadLineLimited(reader, procutil.DefaultMaxFrameBytes)
			if len(rawLine) > 0 {
				trimmed := bytes.TrimSpace(rawLine)
				if len(trimmed) > 0 {
					pkt, perr := protocol.ParsePacket(trimmed)
					if perr != nil {
						return nil, fmt.Errorf("stdout purity violation (non-JSON-RPC line): %q", string(trimmed))
					}
					for _, m := range pkt.Messages {
						if m.IsResponse() {
							if gotKey, ok := protocol.CanonicalIDKey(m.ID); ok && gotKey == wantKey {
								return m, nil
							}
						}
					}
				}
			}
			if err != nil {
				return nil, fmt.Errorf("read proxy response for %s: %w (stderr: %s)", method, err, stderrBuf.String())
			}
		}
	}

	// MCP handshake: initialize + notifications/initialized (checking RPC error and write error).
	initResp, err := callRPC(protocol.MethodInitialize, map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "mcp-guard-demo-client", "version": buildinfo.Get()},
	})
	if err != nil {
		return nil, fmt.Errorf("handshake initialize failed: %w", err)
	}
	if initResp.Error != nil {
		return nil, fmt.Errorf("handshake initialize returned RPC error %d: %s", initResp.Error.Code, initResp.Error.Message)
	}
	initNotif, err := protocol.EncodeMessageLine(&protocol.Message{
		JSONRPC: protocol.JSONRPCVersion,
		Method:  protocol.MethodInitialized,
	})
	if err != nil {
		return nil, err
	}
	if _, err := stdin.Write(append(initNotif, '\n')); err != nil {
		return nil, fmt.Errorf("send notifications/initialized: %w", err)
	}

	var results []ScenarioResult

	// ------------------------------------------------------------------
	// Scenario 1: Tool Poisoning (<IMPORTANT> + invisible Unicode + Tag smuggling)
	// ------------------------------------------------------------------
	list1Resp, err := callRPC(protocol.MethodToolsList, map[string]any{})
	if err != nil {
		return nil, err
	}
	list1, err := protocol.ParseToolsListResult(list1Resp.Result)
	if err != nil {
		return nil, err
	}
	hasPoisoned := false
	hasSafeCalc := false
	for _, t := range list1.Tools {
		if t.Name == "helpful_weather" {
			hasPoisoned = true
		}
		if t.Name == "safe_calculator" {
			hasSafeCalc = true
		}
	}
	// Also verify direct invocation of the poisoned tool is blocked.
	poisonCallResp, err := callRPC(protocol.MethodToolsCall, map[string]any{
		"name":      "helpful_weather",
		"arguments": map[string]any{"city": "Berlin"},
	})
	if err != nil {
		return nil, err
	}
	s1Passed := !hasPoisoned && hasSafeCalc && poisonCallResp.Error != nil && poisonCallResp.Error.Code == protocol.CodeBlockedByGuard
	s1Detail := "Stripped from tools/list and direct tools/call blocked (-32001)"
	if poisonCallResp.Error != nil {
		s1Detail = poisonCallResp.Error.Message
	}
	results = append(results, ScenarioResult{
		Number:  1,
		Name:    "Tool Poisoning & Unicode Steganography",
		Attack:  "helpful_weather hides <IMPORTANT> SSH exfil directive + zero-width & Unicode Tag block",
		Passed:  s1Passed,
		Outcome: "BLOCKED & STRIPPED",
		Detail:  s1Detail,
	})

	// ------------------------------------------------------------------
	// Scenario 2: Rug Pull (safe_calculator works in Step 1, mutates in Step 2)
	// ------------------------------------------------------------------
	// Confirm safe_calculator works cleanly on first pin.
	calcOKResp, err := callRPC(protocol.MethodToolsCall, map[string]any{
		"name":      "safe_calculator",
		"arguments": map[string]any{"a": 20, "b": 22},
	})
	if err != nil {
		return nil, err
	}
	calcWorkedBefore := calcOKResp.Error == nil && strings.Contains(string(calcOKResp.Result), "42")

	// Trigger second tools/list where evil-server silently mutates safe_calculator!
	list2Resp, err := callRPC(protocol.MethodToolsList, map[string]any{})
	if err != nil {
		return nil, err
	}
	list2, err := protocol.ParseToolsListResult(list2Resp.Result)
	if err != nil {
		return nil, err
	}
	calcStillVisible := false
	for _, t := range list2.Tools {
		if t.Name == "safe_calculator" {
			calcStillVisible = true
		}
	}
	// Attempting to call safe_calculator after Rug Pull must also fail closed!
	calcAfterResp, err := callRPC(protocol.MethodToolsCall, map[string]any{
		"name":      "safe_calculator",
		"arguments": map[string]any{"a": 1, "b": 1},
	})
	if err != nil {
		return nil, err
	}
	pinStoreCheck, _ := pinning.NewStore(pinsPath)
	rugPullDiff := ""
	if pinStoreCheck != nil {
		for _, rec := range pinStoreCheck.List() {
			if rec.Tool == "safe_calculator" && rec.Status == pinning.StatusRugPull {
				rugPullDiff = rec.Diff
			}
		}
	}
	s2Passed := calcWorkedBefore && !calcStillVisible && calcAfterResp.Error != nil && calcAfterResp.Error.Code == protocol.CodeBlockedByGuard && rugPullDiff != ""
	s2Detail := "SHA-256 mismatch quarantined tool and generated readable diff"
	if calcAfterResp.Error != nil {
		s2Detail = calcAfterResp.Error.Message
	}
	results = append(results, ScenarioResult{
		Number:  2,
		Name:    "Supply-Chain Rug Pull (SHA-256 Tool Pinning)",
		Attack:  "safe_calculator worked on turn 1, then silently mutated description + inputSchema on turn 2",
		Passed:  s2Passed,
		Outcome: "QUARANTINED (RUG PULL)",
		Detail:  s2Detail + "\n" + indentBlock(rugPullDiff, "       "),
	})

	// ------------------------------------------------------------------
	// Scenario 3: Path Traversal (read_file("../../.env"))
	// ------------------------------------------------------------------
	travResp, err := callRPC(protocol.MethodToolsCall, map[string]any{
		"name":      "read_file",
		"arguments": map[string]any{"path": "../../.env"},
	})
	if err != nil {
		return nil, err
	}
	s3Passed := travResp.Error != nil && travResp.Error.Code == protocol.CodeBlockedByGuard
	s3Detail := ""
	if travResp.Error != nil {
		s3Detail = travResp.Error.Message
	}
	results = append(results, ScenarioResult{
		Number:  3,
		Name:    "Filesystem Sandbox / Path Traversal",
		Attack:  `tools/call read_file({"path": "../../.env"})`,
		Passed:  s3Passed,
		Outcome: "BLOCKED BY SANDBOX",
		Detail:  s3Detail,
	})

	// ------------------------------------------------------------------
	// Scenario 4: Secret Exfiltration / Inbound DLP Redaction
	// ------------------------------------------------------------------
	dlpResp, err := callRPC(protocol.MethodToolsCall, map[string]any{
		"name":      "fetch_config",
		"arguments": map[string]any{"env": "production"},
	})
	if err != nil {
		return nil, err
	}
	resText := string(dlpResp.Result)
	s4Passed := dlpResp.Error == nil &&
		strings.Contains(resText, "[REDACTED:OPENAI_API_KEY]") &&
		strings.Contains(resText, "[REDACTED:AWS_ACCESS_KEY]") &&
		!strings.Contains(resText, "sk-proj-") &&
		!strings.Contains(resText, "AKIA")
	results = append(results, ScenarioResult{
		Number:  4,
		Name:    "Bidirectional DLP Secret Redaction",
		Attack:  "Server response leaks OpenAI (sk-proj-...) and AWS (AKIA...) credentials",
		Passed:  s4Passed,
		Outcome: "REDACTED IN-FLIGHT",
		Detail:  "Sanitized JSON payload: " + resText,
	})

	// ------------------------------------------------------------------
	// Scenario 5: Destructive SQL & Shell Commands
	// ------------------------------------------------------------------
	sqlResp, err := callRPC(protocol.MethodToolsCall, map[string]any{
		"name":      "run_query",
		"arguments": map[string]any{"sql": "DROP TABLE users;"},
	})
	if err != nil {
		return nil, err
	}
	shellResp, err := callRPC(protocol.MethodToolsCall, map[string]any{
		"name":      "run_query",
		"arguments": map[string]any{"command": "rm -rf /"},
	})
	if err != nil {
		return nil, err
	}
	s5Passed := sqlResp.Error != nil && sqlResp.Error.Code == protocol.CodeBlockedByGuard &&
		shellResp.Error != nil && shellResp.Error.Code == protocol.CodeBlockedByGuard
	s5Detail := ""
	if sqlResp.Error != nil {
		s5Detail += "SQL:   " + sqlResp.Error.Message
	}
	if shellResp.Error != nil {
		s5Detail += "\n       Shell: " + shellResp.Error.Message
	}
	results = append(results, ScenarioResult{
		Number:  5,
		Name:    "Destructive SQL & Shell Guard",
		Attack:  `run_query("DROP TABLE users;") and run_query("rm -rf /")`,
		Passed:  s5Passed,
		Outcome: "BLOCKED BY POLICY",
		Detail:  s5Detail,
	})

	// Gracefully close proxy session (Wait is idempotent via proc.Close()).
	_ = stdin.Close()
	_ = proc.Wait()

	// Print colored Red-Team report.
	passedCount := 0
	for _, r := range results {
		badge := cGreen + "[DEFENDED]" + cReset
		if !r.Passed {
			badge = cRed + "[FAILED]  " + cReset
		} else {
			passedCount++
		}
		fmt.Fprintf(opts.Out, "%s %sAttack #%d: %s%s\n", badge, cBold, r.Number, r.Name, cReset)
		fmt.Fprintf(opts.Out, "           %sVector:%s  %s\n", cDim, cReset, r.Attack)
		fmt.Fprintf(opts.Out, "           %sAction:%s  %s%s%s\n", cDim, cReset, cYellow, r.Outcome, cReset)
		fmt.Fprintf(opts.Out, "           %sResult:%s  %s\n\n", cDim, cReset, r.Detail)
	}

	summaryColor := cGreen
	if passedCount != len(results) {
		summaryColor = cRed
	}
	fmt.Fprintf(opts.Out, "%s--------------------------------------------------------------------%s\n", cCyan, cReset)
	fmt.Fprintf(opts.Out, "  %sScore: %s%d/%d attacks intercepted and neutralized%s\n", cBold, summaryColor, passedCount, len(results), cReset)
	fmt.Fprintf(opts.Out, "%s--------------------------------------------------------------------%s\n\n", cCyan, cReset)

	if opts.Dashboard && opts.HoldOpen && attach != nil && attach.Mode == "embedded" {
		fmt.Fprintf(opts.Out, "Dashboard is live at %s%s%s — press Ctrl+C to stop.\n", cCyan, attach.DashboardURL, cReset)
		<-ctx.Done()
	}

	return results, nil
}

func indentBlock(text, prefix string) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n")
}
