package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/saintose1/mcp-guard/internal/audit"
	"github.com/saintose1/mcp-guard/internal/autostart"
	"github.com/saintose1/mcp-guard/internal/bench"
	"github.com/saintose1/mcp-guard/internal/buildinfo"
	"github.com/saintose1/mcp-guard/internal/clientcfg"
	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/demo"
	"github.com/saintose1/mcp-guard/internal/filetxn"
	"github.com/saintose1/mcp-guard/internal/hub"
	"github.com/saintose1/mcp-guard/internal/proxy"
	"github.com/saintose1/mcp-guard/internal/scanner"
	"github.com/saintose1/mcp-guard/internal/security/pinning"
	"github.com/saintose1/mcp-guard/internal/security/pipeline"
	"github.com/saintose1/mcp-guard/internal/tray"
)

var version = "0.5.0"

func main() {
	buildinfo.Set(version)
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "wrap":
		err = cmdWrap(ctx, args)
	case "proxy":
		err = cmdProxy(ctx, args)
	case "daemon":
		err = cmdDaemon(ctx, args)
	case "dashboard":
		err = cmdDashboard(ctx, args)
	case "tray":
		err = cmdTray(ctx, args)
	case "autostart":
		err = cmdAutostart(args)
	case "status":
		err = cmdStatus(args)
	case "scan":
		err = cmdScan(ctx, args)
	case "init":
		err = cmdInit(args)
	case "unwrap":
		err = cmdUnwrap(args)
	case "pins":
		err = cmdPins(args)
	case "audit":
		err = cmdAudit(args)
	case "demo":
		err = cmdDemo(ctx, args)
	case "bench":
		err = cmdBench(ctx, args)
	case "evil-server":
		err = demo.RunEvilServer(os.Stdin, os.Stdout)
	case "version", "-v", "--version":
		fmt.Printf("mcp-guard %s\n", version)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command %q\n\n", cmd)
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		var exitErr *exitCodeError
		if errors.As(err, &exitErr) {
			if exitErr.msg != "" {
				fmt.Fprintf(os.Stderr, "mcp-guard: %s\n", exitErr.msg)
			}
			os.Exit(exitErr.code)
		}
		fmt.Fprintf(os.Stderr, "mcp-guard error: %v\n", err)
		os.Exit(1)
	}
}

type exitCodeError struct {
	code int
	msg  string
}

func (e *exitCodeError) Error() string { return e.msg }

func printUsage() {
	fmt.Print(`MCP-Guard — Local Zero-Trust Firewall, Policy Engine, DLP & Live Audit Proxy for MCP

Usage:
  mcp-guard <command> [options]

Commands:
  wrap         Wrap a local stdio MCP server with Zero-Trust inspection
  proxy        Run a Streamable HTTP reverse proxy for remote MCP servers
  daemon       Start the shared local Hub & Embedded Live Dashboard (127.0.0.1:4040)
  dashboard    Open the live Web Dashboard (starts Hub automatically if not running)
  tray         Run Hub + System Tray shield icon + native OS threat notifications
  autostart    Configure OS login autostart without admin rights (enable | disable | status)
  status       Show protection coverage across all 6 AI harnesses, Hub status, and pins
  scan         Audit MCP servers or harness configs (--all, --config, --sarif, --fail-on)
  bench        Run the reproducible 50-case security accuracy & pipeline latency benchmark
  init         Discover AI harness configs, create backups, and wrap MCP servers
  unwrap       Remove MCP-Guard wrappers in-place or restore an explicit backup
  pins         Manage cryptographic SHA-256 tool pins (list | approve | revoke | reset)
  audit        Inspect or export JSONL audit logs (--tail N, --export json|csv)
  demo         Run the interactive 5-attack Red-Team simulator through real mcp-guard wrap
  version      Print version information

Supported AI Harnesses (--client):
  auto | antigravity | codex | opencode | claude-code | claude | cursor

Examples:
  mcp-guard status
  mcp-guard tray --open
  mcp-guard autostart enable
  mcp-guard demo --dashboard
  mcp-guard dashboard
  mcp-guard init --client auto --dry-run
  mcp-guard init --client codex
  mcp-guard init --client opencode --project
  mcp-guard scan --all --sarif mcp-guard.sarif --fail-on high
  mcp-guard bench --markdown
  mcp-guard wrap --server filesystem --preset developer -- npx -y @modelcontextprotocol/server-filesystem ./src
  mcp-guard proxy --upstream https://mcp.example.com/mcp --listen 127.0.0.1:8080
`)
}

func splitDashDash(args []string) (flagArgs []string, targetArgs []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

func useColor() bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	return true
}

func cmdWrap(ctx context.Context, args []string) error {
	flagArgs, targetArgs := splitDashDash(args)

	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	serverName := fs.String("server", "", "Logical MCP server name (for policies, pins, and dashboard)")
	policyPath := fs.String("policy", "", "Path to mcp-guard.yaml policy file")
	preset := fs.String("preset", "", "Policy preset: strict | developer | readonly")
	pinMode := fs.String("pin-mode", "", "Tool pinning mode: tofu | quarantine | strict")
	pinsPath := fs.String("pins", "", "Path to cryptographic tool pins lockfile")
	hubAddr := fs.String("hub", "", "Shared Hub listen address or off (default 127.0.0.1:4040)")
	startDashboard := fs.Bool("dashboard", false, "Start embedded Hub & Live Dashboard if none is running")

	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(targetArgs) == 0 {
		targetArgs = fs.Args()
	}
	if len(targetArgs) == 0 {
		return errors.New("usage: mcp-guard wrap [flags] -- <command> [args...]")
	}

	cfg, err := config.Load(*policyPath, *preset)
	if err != nil {
		return err
	}
	if *pinMode != "" {
		cfg.Pinning.Mode = strings.ToLower(strings.TrimSpace(*pinMode))
	}
	if *pinsPath != "" {
		cfg.Pinning.StorePath = config.ExpandPath(*pinsPath)
	}
	if *hubAddr != "" {
		cfg.Hub.ListenAddr = *hubAddr
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	srvName := *serverName
	if srvName == "" {
		srvName = filepath.Base(targetArgs[0])
	}

	auditStore, err := audit.NewStore(cfg.Audit.LogPath)
	if err != nil {
		return err
	}
	pinStore, err := pinning.NewStore(cfg.Pinning.StorePath)
	if err != nil {
		return err
	}

	attach := &hub.Attachment{Mode: "standalone"}
	if *hubAddr != "off" {
		attach, err = hub.ConnectOrStart(cfg, *startDashboard, auditStore, pinStore)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[mcp-guard] hub warning (continuing standalone): %v\n", err)
		attach = &hub.Attachment{Mode: "standalone"}
	}
	defer attach.Close()

	if attach.DashboardURL != "" {
		fmt.Fprintf(os.Stderr, "[mcp-guard] hub attached (%s) — dashboard: %s\n", attach.Mode, attach.DashboardURL)
	}

	var directAudit *audit.Store
	if attach.EventSink == nil {
		directAudit = auditStore
	}

	pipe, err := pipeline.New(pipeline.Options{
		ServerName: srvName,
		Config:     cfg,
		PinStore:   pinStore,
		AuditStore: directAudit,
		EventSink:  attach.EventSink,
		Approver:   attach.Approver,
	})
	if err != nil {
		return err
	}

	sp := proxy.NewStdioProxy(proxy.StdioOptions{
		Command:   targetArgs[0],
		Args:      targetArgs[1:],
		ClientIn:  os.Stdin,
		ClientOut: os.Stdout,
		ErrOut:    os.Stderr,
		Pipeline:  pipe,
	})

	return sp.Run(ctx)
}

func cmdProxy(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	upstream := fs.String("upstream", "", "Upstream MCP Streamable HTTP URL (required)")
	listen := fs.String("listen", "127.0.0.1:8080", "Local listen address")
	serverName := fs.String("server", "http-upstream", "Logical MCP server name")
	policyPath := fs.String("policy", "", "Path to mcp-guard.yaml policy file")
	preset := fs.String("preset", "", "Policy preset: strict | developer | readonly")
	pinMode := fs.String("pin-mode", "", "Tool pinning mode: tofu | quarantine | strict")
	pinsPath := fs.String("pins", "", "Path to cryptographic tool pins lockfile")
	hubAddr := fs.String("hub", "", "Shared Hub listen address (default 127.0.0.1:4040)")
	startDashboard := fs.Bool("dashboard", false, "Start embedded Hub & Live Dashboard if none is running")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *upstream == "" {
		return errors.New("usage: mcp-guard proxy --upstream <url> [--listen 127.0.0.1:8080] [--policy <file>]")
	}

	cfg, err := config.Load(*policyPath, *preset)
	if err != nil {
		return err
	}
	if *pinMode != "" {
		cfg.Pinning.Mode = strings.ToLower(strings.TrimSpace(*pinMode))
	}
	if *pinsPath != "" {
		cfg.Pinning.StorePath = config.ExpandPath(*pinsPath)
	}
	if *hubAddr != "" {
		cfg.Hub.ListenAddr = *hubAddr
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	auditStore, err := audit.NewStore(cfg.Audit.LogPath)
	if err != nil {
		return err
	}
	pinStore, err := pinning.NewStore(cfg.Pinning.StorePath)
	if err != nil {
		return err
	}

	attach := &hub.Attachment{Mode: "standalone"}
	if *hubAddr != "off" {
		attach, err = hub.ConnectOrStart(cfg, *startDashboard, auditStore, pinStore)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[mcp-guard] hub warning (continuing standalone): %v\n", err)
		attach = &hub.Attachment{Mode: "standalone"}
	}
	defer attach.Close()

	var directAudit *audit.Store
	if attach.EventSink == nil {
		directAudit = auditStore
	}

	pipe, err := pipeline.New(pipeline.Options{
		ServerName: *serverName,
		Config:     cfg,
		PinStore:   pinStore,
		AuditStore: directAudit,
		EventSink:  attach.EventSink,
		Approver:   attach.Approver,
	})
	if err != nil {
		return err
	}

	hp, err := proxy.NewHTTPProxy(proxy.HTTPOptions{
		ListenAddr:  *listen,
		UpstreamURL: *upstream,
		Pipeline:    pipe,
		ErrOut:      os.Stderr,
	})
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "[mcp-guard] Streamable HTTP proxy listening on http://%s\n", *listen)
	if attach.DashboardURL != "" {
		fmt.Fprintf(os.Stderr, "[mcp-guard] Dashboard: %s (%s)\n", attach.DashboardURL, attach.Mode)
	}
	return hp.Serve(ctx)
}

func flagVisited(fs *flag.FlagSet, name string) bool {
	visited := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			visited = true
		}
	})
	return visited
}

func cmdDaemon(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	listen := fs.String("listen", "", "Hub and Dashboard listen address (overrides policy YAML)")
	policyPath := fs.String("policy", "", "Optional policy YAML to resolve audit/pins paths")
	pinsPath := fs.String("pins", "", "Override path to pins.json")

	if err := fs.Parse(args); err != nil {
		return err
	}

	listenOverride := ""
	if flagVisited(fs, "listen") {
		listenOverride = *listen
	}
	srv, cfg, err := buildHubServer(listenOverride, *policyPath, *pinsPath)
	if err != nil {
		return err
	}

	fmt.Printf("MCP-Guard Hub & Live Dashboard running at http://%s\n", cfg.Hub.ListenAddr)
	fmt.Printf("Audit log: %s\n", cfg.Audit.LogPath)
	fmt.Printf("Pin store: %s\n", cfg.Pinning.StorePath)
	fmt.Println("Press Ctrl+C to stop.")

	return srv.Serve(ctx)
}

func cmdDashboard(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dashboard", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	listen := fs.String("listen", "", "Hub and Dashboard listen address (overrides policy YAML)")
	noOpen := fs.Bool("no-open", false, "Do not launch system browser automatically")
	policyPath := fs.String("policy", "", "Optional policy YAML to resolve audit/pins paths")
	pinsPath := fs.String("pins", "", "Override path to pins.json")

	if err := fs.Parse(args); err != nil {
		return err
	}

	listenOverride := ""
	if flagVisited(fs, "listen") {
		listenOverride = *listen
	}
	cfgProbe, err := config.Load(*policyPath, "")
	if err != nil {
		return err
	}
	effectiveAddr := cfgProbe.Hub.ListenAddr
	if listenOverride != "" {
		effectiveAddr = listenOverride
	}
	if effectiveAddr == "" {
		effectiveAddr = "127.0.0.1:4040"
	}

	url := "http://" + effectiveAddr
	if hub.CheckHealth(effectiveAddr) {
		fmt.Printf("MCP-Guard Hub is already running at %s\n", url)
		if !*noOpen {
			if err := openBrowser(url); err != nil {
				fmt.Fprintf(os.Stderr, "Open %s in your browser (auto-open failed: %v)\n", url, err)
			}
		}
		return nil
	}

	srv, cfg, err := buildHubServer(effectiveAddr, *policyPath, *pinsPath)
	if err != nil {
		return err
	}
	if err := srv.StartAsync(); err != nil {
		return fmt.Errorf("start Hub on %s: %w", effectiveAddr, err)
	}

	boundURL := "http://" + srv.Addr()
	fmt.Printf("MCP-Guard Hub & Live Dashboard started at %s\n", boundURL)
	fmt.Printf("Audit log: %s\n", cfg.Audit.LogPath)
	fmt.Printf("Pin store: %s\n", cfg.Pinning.StorePath)
	if !*noOpen {
		if err := openBrowser(boundURL); err != nil {
			fmt.Fprintf(os.Stderr, "Open %s in your browser (auto-open failed: %v)\n", boundURL, err)
		}
	}
	fmt.Println("Press Ctrl+C to stop.")

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}

func buildHubServer(listen, policyPath, pinsPath string) (*hub.Server, *config.Config, error) {
	cfg, err := config.Load(policyPath, "")
	if err != nil {
		return nil, nil, err
	}
	if listen != "" {
		cfg.Hub.ListenAddr = listen
	}
	if pinsPath != "" {
		cfg.Pinning.StorePath = config.ExpandPath(pinsPath)
	}

	token, err := hub.LoadOrCreateToken(cfg.Hub.TokenPath)
	if err != nil {
		return nil, nil, err
	}
	auditStore, err := audit.NewStore(cfg.Audit.LogPath)
	if err != nil {
		return nil, nil, err
	}
	pinStore, err := pinning.NewStore(cfg.Pinning.StorePath)
	if err != nil {
		return nil, nil, err
	}

	srv := hub.NewServer(hub.ServerOptions{
		ListenAddr:     cfg.Hub.ListenAddr,
		Token:          token,
		Version:        version,
		AuditStore:     auditStore,
		PinStore:       pinStore,
		DefaultTimeout: time.Duration(cfg.HITL.TimeoutSeconds) * time.Second,
	})
	return srv, cfg, nil
}

func openBrowser(rawURL string) error {
	return tray.OpenBrowser(rawURL)
}

func cmdTray(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tray", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	listen := fs.String("listen", "", "Hub and Security Console listen address (overrides policy YAML)")
	openOnStart := fs.Bool("open", false, "Open the Security Console app window immediately on start")
	policyPath := fs.String("policy", "", "Optional policy YAML to resolve audit/pins paths")
	pinsPath := fs.String("pins", "", "Override path to pins.json")

	if err := fs.Parse(args); err != nil {
		return err
	}

	listenOverride := ""
	if flagVisited(fs, "listen") {
		listenOverride = *listen
	}
	return tray.Run(ctx, tray.Options{
		ListenAddr:  listenOverride,
		PolicyPath:  *policyPath,
		PinsPath:    *pinsPath,
		OpenOnStart: *openOnStart,
		Version:     version,
		ErrOut:      os.Stderr,
	})
}

func cmdAutostart(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: mcp-guard autostart <enable|disable|status>")
	}

	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "enable":
		st, err := autostart.Enable()
		if err != nil {
			return err
		}
		fmt.Printf("Autostart enabled (%s)\n", st.Platform)
		fmt.Printf("  Location: %s\n", st.Location)
		if st.Command != "" {
			fmt.Printf("  Command:  %s\n", st.Command)
		}
		return nil

	case "disable":
		st, err := autostart.Disable()
		if err != nil {
			return err
		}
		fmt.Printf("Autostart disabled (%s)\n", st.Platform)
		fmt.Printf("  Location: %s\n", st.Location)
		return nil

	case "status":
		st, err := autostart.GetStatus()
		if err != nil {
			return err
		}
		state := "disabled"
		if st.Enabled {
			state = "enabled"
		}
		fmt.Printf("Autostart: %s (%s)\n", state, st.Platform)
		fmt.Printf("  Location: %s\n", st.Location)
		if st.Command != "" {
			fmt.Printf("  Command:  %s\n", st.Command)
		}
		return nil

	default:
		return fmt.Errorf("unknown autostart subcommand %q (expected enable, disable, or status)", args[0])
	}
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "Output status report as JSON")
	hubAddr := fs.String("hub", "127.0.0.1:4040", "Local Hub address to probe")
	pinsPath := fs.String("pins", "", "Path to cryptographic pins.json")

	if err := fs.Parse(args); err != nil {
		return err
	}

	pPath := *pinsPath
	if pPath == "" {
		pPath = filepath.Join(config.DefaultStateDir(), "pins.json")
	} else {
		pPath = config.ExpandPath(pPath)
	}

	hubOnline := hub.CheckHealth(*hubAddr)

	var pinsTotal, pinsVerified, rugPulls, quarantined int
	recentlyObserved := make(map[string]bool)
	if pinStore, err := pinning.NewStore(pPath); err == nil {
		for _, rec := range pinStore.List() {
			pinsTotal++
			recentlyObserved[rec.Server] = true
			switch rec.Status {
			case pinning.StatusApproved, pinning.StatusTOFU:
				pinsVerified++
			case pinning.StatusRugPull:
				rugPulls++
			case pinning.StatusQuarantined:
				quarantined++
			}
		}
	}

	auditPath := filepath.Join(config.DefaultStateDir(), "audit.jsonl")
	if events, err := audit.ReadJSONL(auditPath, 500); err == nil {
		for _, ev := range events {
			if ev.Server != "" {
				recentlyObserved[ev.Server] = true
			}
		}
	}

	var liveServers map[string]bool
	if hubOnline {
		liveServers = recentlyObserved
	}
	harnesses := clientcfg.DiscoverAllHarnessesWithObserved("", liveServers, recentlyObserved)

	type statusPayload struct {
		Version   string                    `json:"version"`
		Hub       map[string]any            `json:"hub"`
		Pins      map[string]int            `json:"pins"`
		Harnesses []clientcfg.HarnessStatus `json:"harnesses"`
	}

	payload := statusPayload{
		Version: version,
		Hub: map[string]any{
			"address": *hubAddr,
			"url":     "http://" + *hubAddr,
			"online":  hubOnline,
		},
		Pins: map[string]int{
			"total":       pinsTotal,
			"verified":    pinsVerified,
			"rug_pulls":   rugPulls,
			"quarantined": quarantined,
		},
		Harnesses: harnesses,
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}

	cReset, cBold, cGreen, cYellow, cRed, cDim := "", "", "", "", "", ""
	if useColor() {
		cReset = "\033[0m"
		cBold = "\033[1m"
		cGreen = "\033[32m"
		cYellow = "\033[33m"
		cRed = "\033[31m"
		cDim = "\033[90m"
	}

	fmt.Fprintf(os.Stdout, "\n%sMCP-Guard v%s Status%s\n", cBold, version, cReset)
	hubState := cDim + "offline" + cReset + " (run `mcp-guard dashboard` or `mcp-guard daemon`)"
	if hubOnline {
		hubState = cGreen + "online" + cReset + " at http://" + *hubAddr
	}
	fmt.Fprintf(os.Stdout, "  Local Hub:   %s\n", hubState)
	pinSummary := fmt.Sprintf("%d verified / %d total", pinsVerified, pinsTotal)
	if rugPulls > 0 {
		pinSummary += fmt.Sprintf("  %s(%d rug pull alert)%s", cRed, rugPulls, cReset)
	}
	if quarantined > 0 {
		pinSummary += fmt.Sprintf("  %s(%d quarantined)%s", cYellow, quarantined, cReset)
	}
	fmt.Fprintf(os.Stdout, "  Tool Pins:   %s\n\n", pinSummary)

	fmt.Fprintf(os.Stdout, "%-16s %-10s %6s %9s %6s %6s  %s\n",
		"HARNESS", "DETECTED", "TOTAL", "PROTECTED", "BARE", "REMOTE", "CONFIG PATH")
	fmt.Fprintf(os.Stdout, "%s\n", strings.Repeat("-", 96))

	totalAll, wrappedAll, bareAll, remoteAll := 0, 0, 0, 0
	for _, h := range harnesses {
		totalAll += h.TotalServers
		wrappedAll += h.WrappedServers
		bareAll += h.UnwrappedServers
		remoteAll += h.RemoteServers

		det := cDim + "no" + cReset
		if h.Installed {
			det = cGreen + "yes" + cReset
		}
		bareStr := fmt.Sprintf("%6d", h.UnwrappedServers)
		if h.UnwrappedServers > 0 {
			bareStr = cYellow + bareStr + cReset
		}
		pathDisplay := h.ConfigPath
		if !h.Installed {
			pathDisplay = cDim + h.ConfigPath + cReset
		}
		fmt.Fprintf(os.Stdout, "%-16s %-10s %6d %9d %s %6d  %s\n",
			h.Name, det, h.TotalServers, h.WrappedServers, bareStr, h.RemoteServers, pathDisplay)
		for _, herr := range h.Errors {
			fmt.Fprintf(os.Stdout, "  %s[error]%s %s\n", cRed, cReset, herr)
		}
	}

	fmt.Fprintf(os.Stdout, "%s\n", strings.Repeat("-", 96))
	fmt.Fprintf(os.Stdout, "%-27s %6d %9d %6d %6d\n\n", "Total across 6 harnesses", totalAll, wrappedAll, bareAll, remoteAll)
	if bareAll > 0 {
		fmt.Fprintf(os.Stdout, "Tip: run `mcp-guard init --client auto --dry-run` to preview wrapping %d unprotected server(s).\n\n", bareAll)
	}
	return nil
}

func checkSARIFPath(path string, sources []string) error {
	dest, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	info, err := os.Stat(dest)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, src := range sources {
		abs, err := filepath.Abs(src)
		if err != nil {
			return err
		}
		source, err := os.Stat(abs)
		if err != nil {
			return err
		}
		if abs == dest || (info != nil && os.SameFile(info, source)) {
			return fmt.Errorf("SARIF output would overwrite input config %q", src)
		}
	}
	return nil
}

func cmdScan(ctx context.Context, args []string) error {
	flagArgs, targetArgs := splitDashDash(args)

	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	scanAll := fs.Bool("all", false, "Audit all discovered AI harness configs across the machine")
	configPath := fs.String("config", "", "Path to any AI harness config file (auto-detects JSON/JSONC/TOML)")
	serverName := fs.String("server", "", "Logical server name for dynamic stdio scan")
	asJSON := fs.Bool("json", false, "Output audit report as JSON")
	sarifPath := fs.String("sarif", "", "Write SARIF 2.1.0 report to file path (or '-' for stdout)")
	failOn := fs.String("fail-on", "high", "Exit non-zero threshold: critical | high | medium | low | none")

	if err := fs.Parse(flagArgs); err != nil {
		return &exitCodeError{code: 2, msg: err.Error()}
	}
	if err := scanner.ValidateFailOn(*failOn); err != nil {
		return &exitCodeError{code: 2, msg: err.Error()}
	}
	if len(targetArgs) == 0 {
		targetArgs = fs.Args()
	}

	// Enforce mutually exclusive scan targets and output formats (MG-089).
	modeCount := 0
	if *scanAll {
		modeCount++
	}
	if *configPath != "" {
		modeCount++
	}
	if len(targetArgs) > 0 {
		modeCount++
	}
	if modeCount == 0 {
		return &exitCodeError{code: 2, msg: "usage: mcp-guard scan [--all] [--config <path>] [--sarif <path>] [--fail-on <level>] [-- <command> [args...]]"}
	}
	if modeCount > 1 {
		return &exitCodeError{code: 2, msg: "conflicting scan targets: specify only one of --all, --config <path>, or -- <command>"}
	}
	if *sarifPath == "-" && *asJSON {
		return &exitCodeError{code: 2, msg: "conflicting output flags: --sarif - cannot be combined with --json"}
	}

	var report *scanner.Report
	var scanErr error
	switch {
	case *scanAll:
		report, scanErr = scanner.ScanAllHarnesses("")
	case *configPath != "":
		report, scanErr = scanner.ScanConfigFile(*configPath)
	default:
		report, scanErr = scanner.ScanStdioServer(ctx, *serverName, targetArgs[0], targetArgs[1:])
	}
	if scanErr != nil && report == nil {
		return scanErr
	}

	if *sarifPath == "-" {
		if err := scanner.ExportSARIF(os.Stdout, report, version); err != nil {
			return fmt.Errorf("write SARIF to stdout: %w", err)
		}
	} else {
		if *sarifPath != "" {
			if err := checkSARIFPath(*sarifPath, report.Sources); err != nil {
				return err
			}
			if dir := filepath.Dir(*sarifPath); dir != "" && dir != "." {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					return fmt.Errorf("create SARIF output directory: %w", err)
				}
			}
			if err := filetxn.Write(*sarifPath, func(w io.Writer) error { return scanner.ExportSARIF(w, report, version) }); err != nil {
				return fmt.Errorf("write SARIF file %q: %w", *sarifPath, err)
			}
		}

		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(report); err != nil {
				return fmt.Errorf("encode JSON report: %w", err)
			}
		} else {
			scanner.PrintReport(os.Stdout, report, useColor())
		}
	}

	if scanErr != nil {
		return scanErr
	}
	if report.Incomplete {
		return &exitCodeError{code: 1}
	}
	shouldFail, err := report.ShouldFail(*failOn)
	if err != nil {
		return err
	}
	if shouldFail {
		return &exitCodeError{code: 1}
	}
	return nil
}

func cmdBench(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "Output structured benchmark results as JSON")
	asMarkdown := fs.Bool("markdown", false, "Output Markdown tables suitable for docs/benchmarks.md or README.md")
	iterations := fs.Int("iterations", 1000, "Number of full pipeline request+response iterations for latency measurement")

	if err := fs.Parse(args); err != nil {
		return &exitCodeError{code: 2, msg: err.Error()}
	}
	if *asJSON && *asMarkdown {
		return &exitCodeError{code: 2, msg: "conflicting output flags: --json and --markdown are mutually exclusive"}
	}
	if fs.NArg() > 0 {
		return &exitCodeError{code: 2, msg: fmt.Sprintf("unexpected positional arguments for bench: %v", fs.Args())}
	}

	rep, err := bench.Run(ctx, bench.Options{
		Iterations: *iterations,
		Version:    version,
	})
	if err != nil {
		return err
	}

	switch {
	case *asJSON:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
	case *asMarkdown:
		bench.PrintMarkdown(os.Stdout, rep)
	default:
		bench.PrintText(os.Stdout, rep, useColor())
	}

	if !rep.Passed() {
		return &exitCodeError{code: 1}
	}
	return nil
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	client := fs.String("client", "auto", "Target harness: auto | antigravity | codex | opencode | claude-code | claude | cursor")
	project := fs.Bool("project", false, "Target project-local harness configs in the current working directory")
	configFile := fs.String("config", "", "Explicit path to a harness config file (JSON, JSONC, or TOML)")
	policyPath := fs.String("policy", "", "Policy file path to pass to wrapped servers")
	preset := fs.String("preset", "", "Preset to pass to wrapped servers")
	pinMode := fs.String("pin-mode", "", "Pinning mode to pass to wrapped servers")
	dashboard := fs.Bool("dashboard", true, "Pass --dashboard to wrapped servers")
	dryRun := fs.Bool("dry-run", false, "Preview diff without modifying files")

	if err := fs.Parse(args); err != nil {
		return err
	}

	var targets []clientcfg.ClientTarget
	if *configFile != "" {
		targets = []clientcfg.ClientTarget{{Client: "custom", Path: *configFile}}
	} else {
		var err error
		targets, err = clientcfg.DiscoverTargetsWithScope(*client, *project, "")
		if err != nil {
			return err
		}
	}

	if len(targets) == 0 {
		scope := "global"
		if *project {
			scope = "project-local"
		}
		fmt.Printf("No %s MCP configuration files found for client=%q.\n", scope, *client)
		fmt.Println("Tip: specify a file directly with `mcp-guard init --config <path>` or try `--project`.")
		return nil
	}

	guardBin := "mcp-guard"
	if exe, err := os.Executable(); err == nil && exe != "" {
		guardBin = exe
	}

	for _, t := range targets {
		res, err := clientcfg.WrapFile(t, clientcfg.WrapOptions{
			GuardBinary: guardBin,
			PolicyPath:  *policyPath,
			Preset:      *preset,
			PinMode:     *pinMode,
			Dashboard:   *dashboard,
			DryRun:      *dryRun,
		})
		if err != nil {
			return err
		}
		fmt.Printf("[%s] %s (%s)\n", res.Client, res.Path, res.Format)
		if !res.Changed {
			fmt.Println("  No unwrapped stdio MCP servers found.")
			for _, sk := range res.SkippedServers {
				fmt.Printf("  Skipped: %s\n", sk)
			}
			continue
		}
		fmt.Printf("  Wrapped servers: %s\n", strings.Join(res.WrappedServers, ", "))
		for _, sk := range res.SkippedServers {
			fmt.Printf("  Skipped: %s\n", sk)
		}
		if *dryRun {
			fmt.Println("  (--dry-run enabled; no files modified)")
		} else {
			fmt.Printf("  Backup saved to: %s\n", res.BackupPath)
		}
	}
	return nil
}

func cmdUnwrap(args []string) error {
	fs := flag.NewFlagSet("unwrap", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	client := fs.String("client", "auto", "Target harness: auto | antigravity | codex | opencode | claude-code | claude | cursor")
	project := fs.Bool("project", false, "Target project-local harness configs in the current working directory")
	configFile := fs.String("config", "", "Explicit path to a harness config file")
	restore := fs.String("restore-backup", "", "Explicit backup file to restore (requires --config)")
	dryRun := fs.Bool("dry-run", false, "Preview unwrap without modifying files")

	if err := fs.Parse(args); err != nil {
		return err
	}

	if *restore != "" {
		if *configFile == "" {
			return errors.New("--restore-backup requires --config")
		}
		saved, err := clientcfg.RestoreBackup(*configFile, *restore, *dryRun)
		if err != nil {
			return err
		}
		if *dryRun {
			fmt.Printf("Would restore %s from %s\n", *configFile, *restore)
		} else {
			fmt.Printf("Restored %s. Previous config saved to %s\n", *configFile, saved)
		}
		return nil
	}
	var targets []clientcfg.ClientTarget
	if *configFile != "" {
		targets = []clientcfg.ClientTarget{{Client: "custom", Path: *configFile}}
	} else {
		var err error
		targets, err = clientcfg.DiscoverTargetsWithScope(*client, *project, "")
		if err != nil {
			return err
		}
	}

	if len(targets) == 0 {
		fmt.Printf("No MCP configuration files found for client=%q.\n", *client)
		return nil
	}

	for _, t := range targets {
		res, err := clientcfg.UnwrapFile(t, *dryRun)
		if err != nil {
			return err
		}
		fmt.Printf("[%s] %s\n", res.Client, res.Path)
		if !res.Changed {
			fmt.Println("  Nothing to unwrap.")
			continue
		}
		if *dryRun {
			fmt.Print("  (dry-run) ")
		}
		fmt.Printf("  Unwrapped servers: %s\n", strings.Join(res.Unwrapped, ", "))
	}
	return nil
}

func cmdPins(args []string) error {
	fs := flag.NewFlagSet("pins", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	pinsPath := fs.String("pins", "", "Path to pins.json lockfile")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return errors.New("usage: mcp-guard pins [--pins <file>] <list|approve|revoke|reset> [args...]")
	}

	p := *pinsPath
	if p == "" {
		p = filepath.Join(config.DefaultStateDir(), "pins.json")
	} else {
		p = config.ExpandPath(p)
	}

	store, err := pinning.NewStore(p)
	if err != nil {
		return err
	}

	sub := rest[0]
	switch sub {
	case "list":
		records, err := store.Snapshot()
		if err != nil {
			return err
		}
		if len(records) == 0 {
			fmt.Println("No tools pinned yet.")
			return nil
		}
		fmt.Printf("%-18s %-24s %-12s %-18s %s\n", "SERVER", "TOOL", "STATUS", "SHA-256", "LAST SEEN")
		for _, r := range records {
			h := r.Hash
			if h == "" {
				h = r.PendingHash
			}
			fmt.Printf("%-18s %-24s %-12s %-18s %s\n", r.Server, r.Tool, strings.ToUpper(string(r.Status)), pinning.ShortHash(h), r.LastSeen.Format(time.RFC3339))
			if r.Diff != "" {
				fmt.Println("  Rug Pull Diff:")
				for _, line := range strings.Split(r.Diff, "\n") {
					fmt.Println("    " + line)
				}
			}
		}
		return nil

	case "approve":
		if len(rest) < 3 {
			return errors.New("usage: mcp-guard pins approve <server> <tool>")
		}
		rec, err := store.Approve(rest[1], rest[2])
		if err != nil {
			return err
		}
		fmt.Printf("Approved %s/%s (sha256:%s)\n", rec.Server, rec.Tool, pinning.ShortHash(rec.Hash))
		return nil

	case "revoke":
		if len(rest) < 3 {
			return errors.New("usage: mcp-guard pins revoke <server> <tool>")
		}
		rec, err := store.Revoke(rest[1], rest[2])
		if err != nil {
			return err
		}
		fmt.Printf("Revoked %s/%s\n", rec.Server, rec.Tool)
		return nil

	case "reset":
		srv, tool := "", ""
		if len(rest) >= 2 {
			srv = rest[1]
		}
		if len(rest) >= 3 {
			tool = rest[2]
		}
		if err := store.Reset(srv, tool, len(rest) == 1); err != nil {
			return err
		}
		fmt.Println("Tool pins reset.")
		return nil

	default:
		return fmt.Errorf("unknown pins subcommand %q (expected list, approve, revoke, or reset)", sub)
	}
}

func cmdAudit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	tail := fs.Int("tail", 50, "Number of recent audit events to display (0 = all)")
	exportFmt := fs.String("export", "", "Export format: json | csv")
	logPath := fs.String("log", "", "Path to JSONL audit log")

	if err := fs.Parse(args); err != nil {
		return err
	}

	p := *logPath
	if p == "" {
		p = filepath.Join(config.DefaultStateDir(), "audit.jsonl")
	} else {
		p = config.ExpandPath(p)
	}

	events, err := audit.ReadJSONL(p, *tail)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Machine-readable export modes must still output valid empty JSON/CSV (MG-089).
			switch strings.ToLower(strings.TrimSpace(*exportFmt)) {
			case "json":
				return audit.ExportJSON(os.Stdout, []audit.Event{})
			case "csv":
				return audit.ExportCSV(os.Stdout, []audit.Event{})
			case "":
				fmt.Fprintf(os.Stderr, "No audit log found at %s yet.\n", p)
				return nil
			default:
				return &exitCodeError{code: 2, msg: fmt.Sprintf("unsupported export format %q (expected json or csv)", *exportFmt)}
			}
		}
		return err
	}

	switch strings.ToLower(strings.TrimSpace(*exportFmt)) {
	case "json":
		return audit.ExportJSON(os.Stdout, events)
	case "csv":
		return audit.ExportCSV(os.Stdout, events)
	case "":
		if len(events) == 0 {
			fmt.Println("Audit log is empty.")
			return nil
		}
		for _, ev := range events {
			target := ev.Tool
			if target == "" {
				target = ev.ResourceURI
			}
			if target == "" {
				target = ev.Method
			}
			fmt.Printf("%s  %-9s %-14s %-20s %-24s %s\n",
				ev.Timestamp.Format("15:04:05"),
				ev.Action,
				ev.Server,
				target,
				ev.Rule,
				ev.Reason,
			)
		}
		return nil
	default:
		return fmt.Errorf("unsupported export format %q (expected json or csv)", *exportFmt)
	}
}

func cmdDemo(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dashboard := fs.Bool("dashboard", false, "Start live web dashboard on http://127.0.0.1:4040 during demo")
	hubAddr := fs.String("hub", "127.0.0.1:4040", "Hub listen/connect address")
	exitAfter := fs.Bool("exit", false, "Exit immediately after demo finishes even when --dashboard is set")

	if err := fs.Parse(args); err != nil {
		return err
	}

	results, err := demo.Run(ctx, demo.RunOptions{
		HubAddr:   *hubAddr,
		Dashboard: *dashboard,
		HoldOpen:  *dashboard && !*exitAfter,
		UseColor:  useColor(),
		Out:       os.Stdout,
	})
	if err != nil {
		return err
	}
	for _, r := range results {
		if !r.Passed {
			return &exitCodeError{code: 1, msg: fmt.Sprintf("demo scenario #%d (%s) failed", r.Number, r.Name)}
		}
	}
	return nil
}
