package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/saintose1/mcp-guard/internal/audit"
	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/hitl"
	"github.com/saintose1/mcp-guard/internal/security/pinning"
	"github.com/saintose1/mcp-guard/internal/security/pipeline"
)

// Client connects a wrap/proxy/demo process to an already running shared MCP-Guard Hub.
type Client struct {
	baseURL    string
	token      string
	httpClient *http.Client
	eventCh    chan audit.Event
	wg         sync.WaitGroup
	closeOnce  sync.Once
}

// NewClient constructs a Hub HTTP client and starts its background event dispatcher.
func NewClient(addr, token string) *Client {
	base := strings.TrimRight(addr, "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	c := &Client{
		baseURL: base,
		token:   token,
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
		},
		eventCh: make(chan audit.Event, 256),
	}
	c.wg.Add(1)
	go c.worker()
	return c
}

func (c *Client) worker() {
	defer c.wg.Done()
	for ev := range c.eventCh {
		c.postEventSync(ev)
	}
}

func (c *Client) postEventSync(ev audit.Event) {
	body, err := json.Marshal(ev)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, c.baseURL+"/api/events", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set(HeaderAuthToken, c.token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return
	}
	_ = resp.Body.Close()
}

// PublishEvent enqueues an audit event for non-blocking delivery to the shared Hub.
func (c *Client) PublishEvent(ev audit.Event) {
	select {
	case c.eventCh <- ev:
	default:
	}
}

// SyncPins pushes updated pin records to the shared Hub (POST /api/pins/sync)
// so a separately running daemon broadcasts live pin updates to connected dashboards.
func (c *Client) SyncPins(records []pinning.PinRecord) {
	body, err := json.Marshal(PinSyncPayload{Pins: records})
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, c.baseURL+"/api/pins/sync", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set(HeaderAuthToken, c.token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return
	}
	_ = resp.Body.Close()
}

// Close flushes queued events and stops the background worker.
func (c *Client) Close() {
	c.closeOnce.Do(func() {
		close(c.eventCh)
		c.wg.Wait()
	})
}

// RequestApproval submits a blocking HITL approval request to the shared Hub.
func (c *Client) RequestApproval(ctx context.Context, req hitl.ApprovalRequest) (hitl.ApprovalResponse, error) {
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
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return hitl.ApprovalResponse{
			Decision: hitl.DecisionDeny,
			Reason:   fmt.Sprintf("Invalid Hub HITL response (fail-closed): %v", err),
		}, err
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

// Attachment represents how a proxy process is wired to the local Hub:
// either connected as a client, hosting an embedded Hub, or running standalone.
type Attachment struct {
	Mode      string // "client" | "embedded" | "standalone"
	DashboardURL string
	EventSink pipeline.EventSink
	Approver  hitl.Approver
	Server    *Server
	Client    *Client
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
//  1. If a shared Hub is already listening on cfg.Hub.ListenAddr, attach as an authenticated client.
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

	// 1. Check if an existing Hub is already running.
	if CheckHealth(addr) {
		client := NewClient(addr, token)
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
		// Another wrap instance may have bound the port concurrently — retry health check.
		time.Sleep(120 * time.Millisecond)
		if CheckHealth(addr) {
			client := NewClient(addr, token)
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
