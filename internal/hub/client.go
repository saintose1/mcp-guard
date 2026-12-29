package hub

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/saintose1/mcp-guard/internal/audit"
	"github.com/saintose1/mcp-guard/internal/buildinfo"
	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/hitl"
	"github.com/saintose1/mcp-guard/internal/security/pinning"
	"github.com/saintose1/mcp-guard/internal/security/pipeline"
)

// ClientStats reports asynchronous delivery health for a Hub Client (MG-041).
type ClientStats struct {
	DroppedEvents int64
	HTTPErrors    int64
}

// Client connects a wrap/proxy/demo process to an already running shared MCP-Guard Hub.
type Client struct {
	baseURL       string
	token         string
	httpClient    *http.Client
	fallbackStore *audit.Store
	eventCh       chan audit.Event
	workerCtx     context.Context
	workerCancel  context.CancelFunc

	mu        sync.Mutex
	closed    bool
	wg        sync.WaitGroup
	closeOnce sync.Once

	droppedEvents atomic.Int64
	httpErrors    atomic.Int64
}

// NewClient constructs a Hub HTTP client and starts its background event dispatcher.
func NewClient(addr, token string) *Client {
	return NewClientWithFallback(addr, token, nil)
}

// NewClientWithFallback constructs a Hub HTTP client that falls back to fallbackStore
// if Hub delivery fails or the async queue saturates (MG-041, MG-042).
func NewClientWithFallback(addr, token string, fallbackStore *audit.Store) *Client {
	base := strings.TrimRight(addr, "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		baseURL:       base,
		token:         token,
		fallbackStore: fallbackStore,
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
		},
		eventCh:      make(chan audit.Event, 256),
		workerCtx:    ctx,
		workerCancel: cancel,
	}
	c.wg.Add(1)
	go c.worker()
	return c
}

// Stats returns counts of dropped queue events and HTTP delivery errors (MG-041).
func (c *Client) Stats() ClientStats {
	return ClientStats{
		DroppedEvents: c.droppedEvents.Load(),
		HTTPErrors:    c.httpErrors.Load(),
	}
}

func (c *Client) worker() {
	defer c.wg.Done()
	for ev := range c.eventCh {
		if !c.postEventSync(c.workerCtx, ev) {
			c.httpErrors.Add(1)
			if c.fallbackStore != nil {
				_ = c.fallbackStore.Append(ev)
			}
		}
	}
}

func (c *Client) postEventSync(ctx context.Context, ev audit.Event) bool {
	body, err := json.Marshal(ev)
	if err != nil {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/events", bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set(HeaderAuthToken, c.token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

// PublishEvent enqueues an audit event for non-blocking delivery to the shared Hub.
// Synchronized with Close() so concurrent producers never send on a closed channel (MG-041).
func (c *Client) PublishEvent(ev audit.Event) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		c.droppedEvents.Add(1)
		if c.fallbackStore != nil {
			_ = c.fallbackStore.Append(ev)
		}
		return
	}
	select {
	case c.eventCh <- ev:
		c.mu.Unlock()
	default:
		c.mu.Unlock()
		c.droppedEvents.Add(1)
		if c.fallbackStore != nil {
			_ = c.fallbackStore.Append(ev)
		}
	}
}

// SyncPins pushes updated pin records to the shared Hub (POST /api/pins/sync)
// so a separately running daemon broadcasts live pin updates to connected dashboards.
func (c *Client) SyncPins(records []pinning.PinRecord) {
	if records == nil {
		records = []pinning.PinRecord{}
	}
	body, err := json.Marshal(PinSyncPayload{Pins: records})
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(c.workerCtx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/pins/sync", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set(HeaderAuthToken, c.token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.httpErrors.Add(1)
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		c.httpErrors.Add(1)
	}
}

// Close stops accepting new events and drains the queue within a bounded deadline (MG-041).
func (c *Client) Close() {
	c.CloseWithTimeout(2 * time.Second)
}

// CloseWithTimeout stops accepting events and waits up to drainTimeout before cancelling in-flight HTTP calls.
func (c *Client) CloseWithTimeout(drainTimeout time.Duration) {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		close(c.eventCh)
		c.mu.Unlock()

		done := make(chan struct{})
		go func() {
			c.wg.Wait()
			close(done)
		}()

		if drainTimeout <= 0 {
			drainTimeout = 2 * time.Second
		}
		timer := time.NewTimer(drainTimeout)
		defer timer.Stop()

		select {
		case <-done:
			c.workerCancel()
		case <-timer.C:
			c.workerCancel()
			<-done
		}
	})
}

// RequestApproval submits a blocking HITL approval request to the shared Hub,
// assigning a client-generated request ID upfront and verifying strict echo & EOF (MG-112).
func (c *Client) RequestApproval(ctx context.Context, req hitl.ApprovalRequest) (hitl.ApprovalResponse, error) {
	if strings.TrimSpace(req.ID) == "" {
		var b [8]byte
		_, _ = rand.Read(b[:])
		req.ID = fmt.Sprintf("hitl_%d_%s", time.Now().UTC().UnixMilli(), hex.EncodeToString(b[:]))
	}
	body, err := json.Marshal(req)
	if err != nil {
		return hitl.ApprovalResponse{Decision: hitl.DecisionDeny, Reason: err.Error()}, err
	}

	timeout := 65 * time.Second
	if req.TimeoutSeconds > 0 {
		timeout = time.Duration(req.TimeoutSeconds+5) * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.baseURL+"/api/approvals", bytes.NewReader(body))
	if err != nil {
		return hitl.ApprovalResponse{Decision: hitl.DecisionDeny, Reason: err.Error()}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		httpReq.Header.Set(HeaderAuthToken, c.token)
	}

	longClient := &http.Client{Timeout: timeout + 2*time.Second}
	resp, err := longClient.Do(httpReq)
	if err != nil {
		return hitl.ApprovalResponse{
			Decision: hitl.DecisionDeny,
			Reason:   fmt.Sprintf("Failed contacting Hub for HITL approval (fail-closed): %v", err),
		}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return hitl.ApprovalResponse{
			Decision: hitl.DecisionDeny,
			Reason:   fmt.Sprintf("Hub rejected HITL approval request (HTTP %d)", resp.StatusCode),
		}, fmt.Errorf("hub HTTP %d", resp.StatusCode)
	}

	var out hitl.ApprovalResponse
	dec := json.NewDecoder(io.LimitReader(resp.Body, 64<<10))
	if err := dec.Decode(&out); err != nil {
		return hitl.ApprovalResponse{
			Decision: hitl.DecisionDeny,
			Reason:   fmt.Sprintf("Invalid Hub HITL response (fail-closed): %v", err),
		}, err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return hitl.ApprovalResponse{
			Decision: hitl.DecisionDeny,
			Reason:   "Trailing data in Hub HITL response (fail-closed)",
		}, errors.New("trailing data in HITL response")
	}
	if out.ID != req.ID {
		return hitl.ApprovalResponse{
			Decision: hitl.DecisionDeny,
			Reason:   fmt.Sprintf("Hub HITL response ID mismatch (expected %q, got %q)", req.ID, out.ID),
		}, errors.New("HITL response ID mismatch")
	}
	switch out.Decision {
	case hitl.DecisionAllowOnce, hitl.DecisionAllowSession, hitl.DecisionDeny, hitl.DecisionTimeout:
	default:
		return hitl.ApprovalResponse{
			Decision: hitl.DecisionDeny,
			Reason:   fmt.Sprintf("Unrecognized Hub HITL decision %q (fail-closed)", out.Decision),
		}, fmt.Errorf("invalid HITL decision %q", out.Decision)
	}
	if out.Decision == hitl.DecisionAllowSession && !req.SessionEligible() {
		return hitl.ApprovalResponse{Decision: hitl.DecisionDeny}, fmt.Errorf("Hub returned an unscoped session grant")
	}
	return out, nil
}

// CheckHealth probes whether an MCP-Guard Hub is currently reachable at addr.
func CheckHealth(addr string) bool {
	base := strings.TrimRight(addr, "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	hc := &http.Client{Timeout: 350 * time.Millisecond}
	resp, err := hc.Get(base + "/api/health")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var hr HealthResponse
	if err := json.NewDecoder(resp.Body).Decode(&hr); err != nil {
		return false
	}
	return hr.Service == ServiceName && hr.Status == "ok"
}

// CheckHealthWithToken verifies both reachability and token authorization against a running Hub (MG-042).
func CheckHealthWithToken(addr, token string) (reachable bool, authorized bool) {
	if !CheckHealth(addr) {
		return false, false
	}
	base := strings.TrimRight(addr, "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	req, err := http.NewRequest(http.MethodGet, base+"/api/stats", nil)
	if err != nil {
		return true, false
	}
	if token != "" {
		req.Header.Set(HeaderAuthToken, token)
	}
	hc := &http.Client{Timeout: 500 * time.Millisecond}
	resp, err := hc.Do(req)
	if err != nil {
		return true, false
	}
	defer resp.Body.Close()
	return true, resp.StatusCode == http.StatusOK
}

// ErrHubUnauthorized is returned when a live Hub is listening at the configured address
// but rejects the local hub.token (MG-042).
var ErrHubUnauthorized = errors.New("running Hub rejected local auth token")

// Attachment represents how a proxy process is wired to the local Hub:
// either connected as a client, hosting an embedded Hub, or running standalone.
type Attachment struct {
	Mode         string // "client" | "embedded" | "standalone"
	DashboardURL string
	EventSink    pipeline.EventSink
	Approver     hitl.Approver
	Server       *Server
	Client       *Client
}

// Close flushes client events or shuts down an embedded Hub cleanly.
func (a *Attachment) Close() {
	if a == nil {
		return
	}
	if a.Client != nil {
		a.Client.Close()
	}
	if a.Server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = a.Server.Shutdown(ctx)
	}
}

// ConnectOrStart implements multi-instance Hub discovery:
//  1. If a shared Hub is already listening on cfg.Hub.ListenAddr, verify token authorization
//     before attaching as an authenticated client (with local auditStore fallback).
//  2. Otherwise, if startEmbedded is true, bind and start an embedded Hub (falling back to client if
//     another concurrent wrap process won the port bind race).
//  3. Otherwise, run cleanly in standalone mode without failing.
func ConnectOrStart(
	cfg *config.Config,
	startEmbedded bool,
	auditStore *audit.Store,
	pinStore *pinning.Store,
) (*Attachment, error) {
	addr := cfg.Hub.ListenAddr
	if addr == "" {
		addr = "127.0.0.1:4040"
	}
	dashURL := "http://" + addr

	token, err := LoadOrCreateToken(cfg.Hub.TokenPath)
	if err != nil {
		return nil, err
	}

	// 1. Check if an existing Hub is already running AND accepts our token (MG-042).
	if reachable, authorized := CheckHealthWithToken(addr, token); reachable {
		if !authorized {
			return nil, fmt.Errorf("%w at %s (check %s)", ErrHubUnauthorized, addr, cfg.Hub.TokenPath)
		}
		client := NewClientWithFallback(addr, token, auditStore)
		return &Attachment{
			Mode:         "client",
			DashboardURL: dashURL,
			EventSink:    client,
			Approver:     client,
			Client:       client,
		}, nil
	}

	// 2. Try starting an embedded Hub if requested (e.g. --dashboard).
	if startEmbedded {
		srv := NewServer(ServerOptions{
			ListenAddr:     addr,
			Token:          token,
			Version:        buildinfo.Get(),
			AuditStore:     auditStore,
			PinStore:       pinStore,
			DefaultTimeout: time.Duration(cfg.HITL.TimeoutSeconds) * time.Second,
		})
		if err := srv.StartAsync(); err == nil {
			return &Attachment{
				Mode:         "embedded",
				DashboardURL: "http://" + srv.Addr(),
				EventSink:    srv,
				Approver:     srv.HITLManager(),
				Server:       srv,
			}, nil
		}
		// Another wrap instance may have bound the port concurrently — retry verified health check.
		time.Sleep(120 * time.Millisecond)
		if reachable, authorized := CheckHealthWithToken(addr, token); reachable {
			if !authorized {
				return nil, fmt.Errorf("%w at %s", ErrHubUnauthorized, addr)
			}
			client := NewClientWithFallback(addr, token, auditStore)
			return &Attachment{
				Mode:         "client",
				DashboardURL: dashURL,
				EventSink:    client,
				Approver:     client,
				Client:       client,
			}, nil
		}
	}

	// 3. Standalone mode (local audit store writes directly, no port conflict).
	return &Attachment{
		Mode: "standalone",
	}, nil
}
