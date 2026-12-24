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
	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/demo"
	"github.com/saintose1/mcp-guard/internal/hitl"
	"github.com/saintose1/mcp-guard/internal/hub"
	"github.com/saintose1/mcp-guard/internal/notify"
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

	mu       sync.Mutex
	onUpdate func(Snapshot)
	demoBusy bool
	scanBusy bool
}

// NewController initializes the tray controller, attaching to an already running Hub
// or starting an embedded Hub inside this process if none is listening.
func NewController(opts Options) (*Controller, error) {
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:4040"
	}
	if opts.Version == "" {
		opts.Version = "0.3.0"
	}
	if opts.ErrOut == nil {
		opts.ErrOut = io.Discard
	}

	cfg, err := config.Load(opts.PolicyPath, "")
	if err != nil {
		return nil, err
	}
	cfg.Hub.ListenAddr = opts.ListenAddr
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

// ConsoleURL returns the dashboard URL with an optional hash route (e.g. "#approvals").
func (c *Controller) ConsoleURL(hash string) string {
	base := "http://" + c.hubAddr
	hash = strings.TrimSpace(hash)
	if hash == "" || hash == "#overview" {
		return base
	}
	if !strings.HasPrefix(hash, "#") {
		hash = "#" + hash
	}
	return base + "/" + hash
}

// Close shuts down the embedded Hub only if it was started by this tray process.
func (c *Controller) Close() {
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

// StartSSEObserver runs a reconnecting SSE observer loop against /api/stream until ctx cancels.
func (c *Controller) StartSSEObserver(ctx context.Context) {
	go func() {
		backoff := 400 * time.Millisecond
		for {
			if ctx.Err() != nil {
				return
			}
			err := c.consumeSSEOnce(ctx)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				snap := c.state.SetConnected(false)
				c.notifyUI(snap)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < 5*time.Second {
					backoff *= 2
				}
			}
		}
	}()
}

func (c *Controller) consumeSSEOnce(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+c.hubAddr+"/api/stream", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")

	sseClient := &http.Client{} // Long-lived stream: no global timeout.
	resp, err := sseClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("SSE HTTP %d", resp.StatusCode)
	}

	c.notifyUI(c.state.SetConnected(true))

	reader := bufio.NewReaderSize(resp.Body, 64*1024)
	var eventName string
	var dataLines []string

	dispatchFrame := func() {
		if len(dataLines) == 0 {
			eventName = ""
			return
		}
		payload := []byte(strings.Join(dataLines, "\n"))
		c.RouteSSEFrame(eventName, payload)
		eventName = ""
		dataLines = nil
	}

	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			clean := strings.TrimRight(line, "\r\n")
			if clean == "" {
				dispatchFrame()
			} else if strings.HasPrefix(clean, ":") {
				// Keepalive comment
			} else if strings.HasPrefix(clean, "event:") {
				eventName = strings.TrimSpace(strings.TrimPrefix(clean, "event:"))
			} else if strings.HasPrefix(clean, "data:") {
				dataLines = append(dataLines, strings.TrimPrefix(strings.TrimPrefix(clean, "data:"), " "))
			}
		}
		if err != nil {
			dispatchFrame()
			return err
		}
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

// OpenConsole opens the Security Console in standalone app-window mode and clears unread alerts.
func (c *Controller) OpenConsole(hash string) {
	snap := c.state.ClearAlert()
	c.notifyUI(snap)
	_ = OpenAppWindow(c.ConsoleURL(hash))
}

// OpenInBrowser opens the Security Console in a normal browser tab and clears unread alerts.
func (c *Controller) OpenInBrowser(hash string) {
	snap := c.state.ClearAlert()
	c.notifyUI(snap)
	_ = OpenBrowser(c.ConsoleURL(hash))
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

		var rep scanner.Report
		if err := json.NewDecoder(resp.Body).Decode(&rep); err != nil {
			return
		}

		if len(rep.Findings) == 0 {
			_ = c.dispatcher.SendImmediate(notify.Notification{
				Title:      "MCP-Guard: All Harnesses Clean",
				Message:    "No security issues detected across installed AI harnesses.",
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

		demoCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
		defer cancel()

		results, err := demo.Run(demoCtx, demo.RunOptions{
			BinaryPath: resolveCLIBinary(),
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
