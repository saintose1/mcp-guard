package tray

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/saintose1/mcp-guard/internal/audit"
	"github.com/saintose1/mcp-guard/internal/autostart"
	"github.com/saintose1/mcp-guard/internal/buildinfo"
	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/demo"
	"github.com/saintose1/mcp-guard/internal/hitl"
	"github.com/saintose1/mcp-guard/internal/hub"
	"github.com/saintose1/mcp-guard/internal/notify"
	"github.com/saintose1/mcp-guard/internal/procutil"
	"github.com/saintose1/mcp-guard/internal/scanner"
	"github.com/saintose1/mcp-guard/internal/security/pinning"
)

// Options configures the MCP-Guard System Tray & Hub runtime.
type Options struct {
	ListenAddr  string
	PolicyPath  string
	PinsPath    string
	OpenOnStart bool
	Version     string
	ErrOut      io.Writer
}

// Controller manages the shared Hub connection (embedded or observer), live SSE stream,
// state transitions, OS notifications, and tray menu actions.
type Controller struct {
	opts       Options
	cfg        *config.Config
	token      string
	hubAddr    string
	ownedHub   bool
	hubServer  *hub.Server
	state      *StateMachine
	dispatcher *notify.Dispatcher
	httpClient *http.Client

	mu             sync.Mutex
	onUpdate       func(Snapshot)
	demoBusy       bool
	scanBusy       bool
	sseCancel      context.CancelFunc
	sseWG          sync.WaitGroup
	sseIdleTimeout time.Duration
}

// NewController initializes the tray controller, attaching to an already running Hub
// or starting an embedded Hub inside this process if none is listening.
func NewController(opts Options) (*Controller, error) {
	if opts.Version == "" {
		opts.Version = buildinfo.Get()
	}
	if opts.ErrOut == nil {
		opts.ErrOut = io.Discard
	}

	cfg, err := config.Load(opts.PolicyPath, "")
	if err != nil {
		return nil, err
	}
	// Only override policy hub.listen_addr when the caller explicitly provided ListenAddr (MG-090).
	if opts.ListenAddr != "" {
		cfg.Hub.ListenAddr = opts.ListenAddr
	}
	if cfg.Hub.ListenAddr == "" {
		cfg.Hub.ListenAddr = "127.0.0.1:4040"
	}
	if opts.PinsPath != "" {
		cfg.Pinning.StorePath = config.ExpandPath(opts.PinsPath)
	}

	token, err := hub.LoadOrCreateToken(cfg.Hub.TokenPath)
	if err != nil {
		return nil, err
	}

	c := &Controller{
		opts:    opts,
		cfg:     cfg,
		token:   token,
		hubAddr: cfg.Hub.ListenAddr,
		dispatcher: notify.NewDispatcher(notify.Options{
			DebounceWindow: 3 * time.Second,
			NotifyRedacted: true,
		}),
		httpClient: &http.Client{Timeout: 20 * time.Second},
	}

	if hub.CheckHealth(cfg.Hub.ListenAddr) {
		c.ownedHub = false
	} else {
		auditStore, err := audit.NewStore(cfg.Audit.LogPath)
		if err != nil {
			return nil, fmt.Errorf("init audit store: %w", err)
		}
		pinStore, err := pinning.NewStore(cfg.Pinning.StorePath)
		if err != nil {
			return nil, fmt.Errorf("init pin store: %w", err)
		}
		srv := hub.NewServer(hub.ServerOptions{
			ListenAddr:     cfg.Hub.ListenAddr,
			Token:          token,
			Version:        opts.Version,
			SelfBinary:     resolveCLIBinary(),
			AuditStore:     auditStore,
			PinStore:       pinStore,
			DefaultTimeout: time.Duration(cfg.HITL.TimeoutSeconds) * time.Second,
		})
		if err := srv.StartAsync(); err == nil {
			c.ownedHub = true
			c.hubServer = srv
			c.hubAddr = srv.Addr()
		} else {
			// Another daemon/tray may have started concurrently.
			time.Sleep(150 * time.Millisecond)
			if !hub.CheckHealth(cfg.Hub.ListenAddr) {
				return nil, fmt.Errorf("start Hub on %s: %w", cfg.Hub.ListenAddr, err)
			}
			c.ownedHub = false
		}
	}

	c.state = NewStateMachine(c.hubAddr, c.ownedHub)
	return c, nil
}

// SetUpdateCallback registers a callback invoked whenever icon state or tooltip changes.
func (c *Controller) SetUpdateCallback(fn func(Snapshot)) {
	c.mu.Lock()
	c.onUpdate = fn
	c.mu.Unlock()
}

// SetNotifyBackend wires a platform-specific notification backend (such as Win32 Shell_NotifyIconW).
func (c *Controller) SetNotifyBackend(b notify.Backend) {
	c.dispatcher.SetBackend(b)
}

// Snapshot returns the current live tray snapshot.
func (c *Controller) Snapshot() Snapshot {
	return c.state.Snapshot()
}

// ConsoleURL returns the dashboard URL with a validated allowlisted hash route (MG-101).
func (c *Controller) ConsoleURL(hash string) string {
	base := "http://" + c.hubAddr
	hash = strings.TrimSpace(hash)
	if hash == "" || hash == "#overview" {
		return base
	}
	if !strings.HasPrefix(hash, "#") {
		hash = "#" + hash
	}
	switch hash {
	case "#overview", "#traffic", "#approvals", "#pins":
		return base + "/" + hash
	default:
		return base
	}
}

// Close cancels the SSE observer, waits for it to stop, and shuts down the embedded Hub if owned (MG-098).
func (c *Controller) Close() {
	c.mu.Lock()
	cancelSSE := c.sseCancel
	c.sseCancel = nil
	c.mu.Unlock()
	if cancelSSE != nil {
		cancelSSE()
	}
	c.sseWG.Wait()

	if c.ownedHub && c.hubServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.hubServer.Shutdown(ctx)
	}
}

func (c *Controller) notifyUI(snap Snapshot) {
	c.mu.Lock()
	cb := c.onUpdate
	c.mu.Unlock()
	if cb != nil {
		cb(snap)
	}
}

// StartSSEObserver runs a reconnecting SSE observer loop against /api/stream until ctx cancels or Close() is called (MG-098).
func (c *Controller) StartSSEObserver(ctx context.Context) {
	obsCtx, cancel := context.WithCancel(ctx)
	c.mu.Lock()
	c.sseCancel = cancel
	c.mu.Unlock()

	c.sseWG.Add(1)
	go func() {
		defer c.sseWG.Done()
		defer cancel()
		const initialBackoff = 400 * time.Millisecond
		backoff := initialBackoff
		for {
			if obsCtx.Err() != nil {
				return
			}
			connectedOnce, err := c.consumeSSEOnce(obsCtx)
			if obsCtx.Err() != nil {
				return
			}
			if connectedOnce {
				backoff = initialBackoff
			}
			if err != nil {
				snap := c.state.SetConnected(false)
				c.notifyUI(snap)
			}
			select {
			case <-obsCtx.Done():
				return
			case <-time.After(backoff):
				if backoff < 5*time.Second {
					backoff *= 2
					if backoff > 5*time.Second {
						backoff = 5 * time.Second
					}
				}
			}
		}
	}()
}

func (c *Controller) consumeSSEOnce(ctx context.Context) (bool, error) {
	idleTimeout := c.sseIdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = 45 * time.Second // Hub emits : keepalive every 25s
	}

	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()

	// Header timeout prevents hanging indefinitely on an unresponsive server (MG-098).
	headerTimer := time.AfterFunc(10*time.Second, streamCancel)
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, "http://"+c.hubAddr+"/api/stream", nil)
	if err != nil {
		headerTimer.Stop()
		return false, err
	}
	req.Header.Set("Accept", "text/event-stream")
	if c.token != "" {
		req.Header.Set(hub.HeaderAuthToken, c.token)
	}

	sseClient := &http.Client{}
	resp, err := sseClient.Do(req)
	headerTimer.Stop()
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("SSE HTTP %d", resp.StatusCode)
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(ct, "text/event-stream") {
		return false, fmt.Errorf("unexpected SSE content-type %q", ct)
	}

	c.notifyUI(c.state.SetConnected(true))

	// Idle/heartbeat watchdog detects silent half-open TCP disconnects (MG-098).
	idleTimer := time.AfterFunc(idleTimeout, streamCancel)
	defer idleTimer.Stop()

	const (
		maxSSELineBytes  = 1 << 20
		maxSSEDataLines  = 256
		maxSSEEventBytes = 4 << 20
	)
	reader := bufio.NewReaderSize(resp.Body, 64*1024)
	var eventName string
	var dataLines []string
	eventBytes := 0

	dispatchFrame := func() {
		if len(dataLines) == 0 {
			eventName = ""
			eventBytes = 0
			return
		}
		payload := []byte(strings.Join(dataLines, "\n"))
		c.RouteSSEFrame(eventName, payload)
		eventName = ""
		dataLines = nil
		eventBytes = 0
	}

	for {
		rawLine, err := procutil.ReadLineLimited(reader, maxSSELineBytes)
		if err == nil {
			idleTimer.Reset(idleTimeout)
			clean := string(rawLine)
			if clean == "" {
				dispatchFrame()
			} else if strings.HasPrefix(clean, ":") {
				// Keepalive comment resets idle timer above.
			} else if strings.HasPrefix(clean, "event:") {
				eventName = strings.TrimSpace(strings.TrimPrefix(clean, "event:"))
			} else if strings.HasPrefix(clean, "data:") {
				val := strings.TrimPrefix(strings.TrimPrefix(clean, "data:"), " ")
				eventBytes += len(val) + 1
				if len(dataLines) >= maxSSEDataLines || eventBytes > maxSSEEventBytes {
					return true, fmt.Errorf("SSE frame exceeded size limit")
				}
				dataLines = append(dataLines, val)
			}
			continue
		}
		return true, err
	}
}

// RouteSSEFrame parses a single SSE event from the Hub and updates state + notifications.
// Exported for direct deterministic unit testing.
func (c *Controller) RouteSSEFrame(eventName string, data []byte) {
	switch eventName {
	case "init":
		var payload struct {
			Stats     audit.Stats            `json:"stats"`
			Approvals []hitl.ApprovalRequest `json:"approvals"`
			Pins      []pinning.PinRecord    `json:"pins"`
		}
		if err := json.Unmarshal(data, &payload); err == nil {
			snap := c.state.ApplyInit(payload.Stats, payload.Approvals, payload.Pins)
			c.notifyUI(snap)
		}

	case "stats":
		var st audit.Stats
		if err := json.Unmarshal(data, &st); err == nil {
			snap := c.state.ApplyStats(st)
			c.notifyUI(snap)
		}

	case "pins":
		var pins []pinning.PinRecord
		if err := json.Unmarshal(data, &pins); err == nil {
			snap := c.state.ApplyPins(pins)
			c.notifyUI(snap)
		}

	case "approvals":
		var reqs []hitl.ApprovalRequest
		if err := json.Unmarshal(data, &reqs); err == nil {
			snap, newlyArrived := c.state.ApplyApprovals(reqs)
			c.notifyUI(snap)
			for _, req := range newlyArrived {
				c.dispatcher.HandlePendingApproval(req)
			}
		}

	case "event":
		var ev audit.Event
		if err := json.Unmarshal(data, &ev); err == nil {
			snap := c.state.ApplyEvent(ev)
			c.notifyUI(snap)
			c.dispatcher.HandleAuditEvent(ev)
		}
	}
}

// --- Tray Menu Actions ---

// OpenConsole opens the Security Console in standalone app-window mode and clears unread alerts on success (MG-101).
func (c *Controller) OpenConsole(hash string) {
	if err := OpenAppWindow(c.ConsoleURL(hash)); err == nil {
		snap := c.state.ClearAlert()
		c.notifyUI(snap)
	}
}

// OpenInBrowser opens the Security Console in a normal browser tab and clears unread alerts on success (MG-101).
func (c *Controller) OpenInBrowser(hash string) {
	if err := OpenBrowser(c.ConsoleURL(hash)); err == nil {
		snap := c.state.ClearAlert()
		c.notifyUI(snap)
	}
}

// ClearAlert clears unread threat state back to Calm (or Attention if approvals remain).
func (c *Controller) ClearAlert() {
	c.notifyUI(c.state.ClearAlert())
}

// ToggleMute flips OS notification mute state and returns the new value.
func (c *Controller) ToggleMute() bool {
	next := !c.dispatcher.IsMuted()
	c.dispatcher.SetMuted(next)
	return next
}

// IsMuted reports whether OS notifications are muted.
func (c *Controller) IsMuted() bool {
	return c.dispatcher.IsMuted()
}

// IsAutostartEnabled checks current OS autostart status.
func (c *Controller) IsAutostartEnabled() bool {
	st, err := autostart.GetStatus()
	return err == nil && st.Enabled
}

// ToggleAutostart enables or disables OS autostart and returns the new enabled state.
func (c *Controller) ToggleAutostart() (bool, error) {
	st, err := autostart.GetStatus()
	if err != nil {
		return false, err
	}
	if st.Enabled {
		next, err := autostart.Disable()
		return next.Enabled, err
	}
	next, err := autostart.Enable()
	return next.Enabled, err
}

// OpenAuditFolder opens ~/.mcp-guard (or the audit log directory) in the OS file manager.
func (c *Controller) OpenAuditFolder() {
	dir := config.DefaultStateDir()
	if c.cfg != nil && c.cfg.Audit.LogPath != "" {
		dir = filepath.Dir(c.cfg.Audit.LogPath)
	}
	_ = OpenFolder(dir)
}

// ScanAllHarnesses triggers POST /api/scan {"mode":"harnesses"} against the local Hub,
// displays a summary OS notification, and opens the Security Console when issues are found.
func (c *Controller) ScanAllHarnesses(ctx context.Context) {
	c.mu.Lock()
	if c.scanBusy {
		c.mu.Unlock()
		return
	}
	c.scanBusy = true
	c.mu.Unlock()

	go func() {
		defer func() {
			c.mu.Lock()
			c.scanBusy = false
			c.mu.Unlock()
		}()

		reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()

		body := bytes.NewReader([]byte(`{"mode":"harnesses"}`))
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, "http://"+c.hubAddr+"/api/scan", body)
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if c.token != "" {
			req.Header.Set(hub.HeaderAuthToken, c.token)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			_ = c.dispatcher.SendImmediate(notify.Notification{
				Title:   "MCP-Guard: Harness Scan Failed",
				Message: err.Error(),
				Level:   notify.LevelError,
			}, false)
			return
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			msg := strings.TrimSpace(string(errBody))
			if msg == "" {
				msg = resp.Status
			}
			_ = c.dispatcher.SendImmediate(notify.Notification{
				Title:   fmt.Sprintf("MCP-Guard: Harness Scan Failed (HTTP %d)", resp.StatusCode),
				Message: msg,
				Level:   notify.LevelError,
			}, false)
			return
		}

		var rep scanner.Report
		if err := json.NewDecoder(resp.Body).Decode(&rep); err != nil {
			_ = c.dispatcher.SendImmediate(notify.Notification{
				Title:   "MCP-Guard: Harness Scan Error",
				Message: "Invalid response from local Hub: " + err.Error(),
				Level:   notify.LevelError,
			}, false)
			return
		}

		if rep.Incomplete || len(rep.Errors) > 0 {
			_ = c.dispatcher.SendImmediate(notify.Notification{
				Title:      "MCP-Guard: Harness Scan Incomplete",
				Message:    fmt.Sprintf("Scanned %d config(s) with %d error(s) and %d finding(s).", rep.ScannedSources, len(rep.Errors), len(rep.Findings)),
				Level:      notify.LevelWarning,
				TargetHash: "#overview",
			}, false)
			if rep.HasBlockingFindings() || rep.Medium > 0 {
				_ = OpenAppWindow(c.ConsoleURL("#overview"))
			}
			return
		}

		if rep.ScannedSources == 0 && len(rep.Findings) == 0 {
			_ = c.dispatcher.SendImmediate(notify.Notification{
				Title:      "MCP-Guard: No Harness Configs Found",
				Message:    "No readable AI harness configuration files were discovered.",
				Level:      notify.LevelInfo,
				TargetHash: "#overview",
			}, false)
			return
		}

		if len(rep.Findings) == 0 {
			_ = c.dispatcher.SendImmediate(notify.Notification{
				Title:      "MCP-Guard: All Harnesses Clean",
				Message:    fmt.Sprintf("No security issues detected across %d scanned config(s).", rep.ScannedSources),
				Level:      notify.LevelInfo,
				TargetHash: "#overview",
			}, false)
			return
		}

		level := notify.LevelWarning
		if rep.HasBlockingFindings() {
			level = notify.LevelError
		}
		_ = c.dispatcher.SendImmediate(notify.Notification{
			Title:      fmt.Sprintf("MCP-Guard: %d Finding(s) in Harnesses", len(rep.Findings)),
			Message:    fmt.Sprintf("Critical: %d, High: %d, Medium: %d. Opening Security Console.", rep.Critical, rep.High, rep.Medium),
			Level:      level,
			TargetHash: "#overview",
		}, false)

		if rep.HasBlockingFindings() || rep.Medium > 0 {
			_ = OpenAppWindow(c.ConsoleURL("#overview"))
		}
	}()
}

// RunRedTeamDemo executes the 5-attack simulator against the live Hub so users can verify
// tray icon state changes, OS notifications, and live console telemetry in 1 click.
func (c *Controller) RunRedTeamDemo(ctx context.Context) {
	c.mu.Lock()
	if c.demoBusy {
		c.mu.Unlock()
		return
	}
	c.demoBusy = true
	c.mu.Unlock()

	go func() {
		defer func() {
			c.mu.Lock()
			c.demoBusy = false
			c.mu.Unlock()
		}()

		cliBin := resolveCLIBinary()
		if cliBin == "" {
			_ = c.dispatcher.SendImmediate(notify.Notification{
				Title:   "MCP-Guard: CLI Binary Not Found",
				Message: "Place mcp-guard alongside mcp-guard-tray or on PATH to run the Red-Team Demo.",
				Level:   notify.LevelError,
			}, false)
			return
		}

		demoCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
		defer cancel()

		results, err := demo.Run(demoCtx, demo.RunOptions{
			BinaryPath: cliBin,
			HubAddr:    c.hubAddr,
			Dashboard:  false, // Already connected to our running Hub!
			UseColor:   false,
			Out:        io.Discard,
		})
		if err != nil {
			_ = c.dispatcher.SendImmediate(notify.Notification{
				Title:   "MCP-Guard: Red-Team Demo Error",
				Message: err.Error(),
				Level:   notify.LevelError,
			}, false)
			return
		}

		passed := 0
		for _, r := range results {
			if r.Passed {
				passed++
			}
		}
		_ = c.dispatcher.SendImmediate(notify.Notification{
			Title:      "MCP-Guard: Red-Team Demo Complete",
			Message:    fmt.Sprintf("%d/%d simulated attacks intercepted and neutralized. Click to inspect.", passed, len(results)),
			Level:      notify.LevelInfo,
			TargetHash: "#overview",
		}, false)
	}()
}
