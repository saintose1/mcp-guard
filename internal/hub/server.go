package hub

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/saintose1/mcp-guard/internal/audit"
	"github.com/saintose1/mcp-guard/internal/clientcfg"
	"github.com/saintose1/mcp-guard/internal/dashboard"
	"github.com/saintose1/mcp-guard/internal/hitl"
	"github.com/saintose1/mcp-guard/internal/scanner"
	"github.com/saintose1/mcp-guard/internal/security/pinning"
)

type sseEnvelope struct {
	Event string
	Data  []byte
}

// ServerOptions configures a local MCP-Guard Hub and embedded Dashboard server.
type ServerOptions struct {
	ListenAddr     string
	Token          string
	Version        string
	WorkDir        string
	SelfBinary     string
	AuditStore     *audit.Store
	PinStore       *pinning.Store
	HITLManager    *hitl.Manager
	DefaultTimeout time.Duration
}

// Server serves the shared local Hub API, HITL coordinator, SSE event stream,
// and embedded Live Dashboard UI.
type Server struct {
	listenAddr string
	token      string
	version    string
	workDir    string
	selfBinary string
	auditStore *audit.Store
	pinStore   *pinning.Store
	hitlMgr    *hitl.Manager

	mu       sync.Mutex
	subs     map[chan sseEnvelope]struct{}
	httpSrv  *http.Server
	listener net.Listener
}

// NewServer creates a Hub server instance.
func NewServer(opts ServerOptions) *Server {
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:4040"
	}
	if opts.Version == "" {
		opts.Version = "0.2.0"
	}
	hitlMgr := opts.HITLManager
	if hitlMgr == nil {
		timeout := opts.DefaultTimeout
		if timeout <= 0 {
			timeout = 60 * time.Second
		}
		hitlMgr = hitl.NewManager(timeout)
	}

	s := &Server{
		listenAddr: opts.ListenAddr,
		token:      opts.Token,
		version:    opts.Version,
		workDir:    opts.WorkDir,
		selfBinary: opts.SelfBinary,
		auditStore: opts.AuditStore,
		pinStore:   opts.PinStore,
		hitlMgr:    hitlMgr,
		subs:       make(map[chan sseEnvelope]struct{}),
	}

	s.hitlMgr.SetUpdateCallback(func(pending []hitl.ApprovalRequest) {
		s.broadcastJSON("approvals", pending)
	})

	s.httpSrv = &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s
}

// HITLManager returns the underlying HITL approval manager.
func (s *Server) HITLManager() *hitl.Manager {
	return s.hitlMgr
}

// Token returns the local authentication token for this Hub.
func (s *Server) Token() string {
	return s.token
}

// Addr returns the bound listener address once started.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return s.listenAddr
}

// PublishEvent implements pipeline.EventSink: persists the event and broadcasts via SSE.
func (s *Server) PublishEvent(ev audit.Event) {
	if s.auditStore != nil {
		_ = s.auditStore.Append(ev)
	}
	s.broadcastJSON("event", ev)
	if s.auditStore != nil {
		s.broadcastJSON("stats", s.auditStore.Stats())
	}
	if ev.Category == "pinning" && s.pinStore != nil {
		s.broadcastJSON("pins", s.pinStore.List())
	}
}

// SyncPins implements pipeline.PinSyncer for an in-process embedded Hub.
func (s *Server) SyncPins(records []pinning.PinRecord) {
	if s.pinStore == nil {
		return
	}
	if len(records) > 0 {
		_ = s.pinStore.MergeRecords(records)
	} else {
		_ = s.pinStore.Reload()
	}
	s.broadcastJSON("pins", s.pinStore.List())
}

// StartAsync binds the TCP listener and begins serving in a background goroutine.
func (s *Server) StartAsync() error {
	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()

	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			// Serve exited unexpectedly; nothing to write to stdout.
		}
	}()
	return nil
}

// Serve blocks until ctx is cancelled, then gracefully shuts down the Hub.
func (s *Server) Serve(ctx context.Context) error {
	if err := s.StartAsync(); err != nil {
		return err
	}
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return s.Shutdown(shutdownCtx)
}

// Shutdown stops the HTTP server and closes active SSE subscribers.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	for ch := range s.subs {
		delete(s.subs, ch)
		close(ch)
	}
	s.mu.Unlock()
	return s.httpSrv.Shutdown(ctx)
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.Handle("/static/", dashboard.StaticHandler())
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/events", s.handleEvents)
	mux.HandleFunc("/api/stats", s.handleStats)
	mux.HandleFunc("/api/stream", s.handleStream)
	mux.HandleFunc("/api/approvals", s.handleApprovals)
	mux.HandleFunc("/api/approvals/resolve", s.handleResolveApproval)
	mux.HandleFunc("/api/pins", s.handlePins)
	mux.HandleFunc("/api/pins/approve", s.handlePinApprove)
	mux.HandleFunc("/api/pins/revoke", s.handlePinRevoke)
	mux.HandleFunc("/api/pins/reset", s.handlePinReset)
	mux.HandleFunc("/api/pins/sync", s.handlePinSync)
	mux.HandleFunc("/api/harnesses", s.handleHarnesses)
	mux.HandleFunc("/api/telemetry", s.handleTelemetry)
	mux.HandleFunc("/api/scan", s.handleScan)
	mux.HandleFunc("/api/audit/export", s.handleAuditExport)

	return s.securityMiddleware(mux)
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLocalHostHeader(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && !isLocalOrigin(origin) {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) bool {
	if s.token == "" {
		return true
	}
	provided := strings.TrimSpace(r.Header.Get(HeaderAuthToken))
	if provided == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			provided = strings.TrimSpace(auth[7:])
		}
	}
	if subtle.ConstantTimeCompare([]byte(provided), []byte(s.token)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	html := bytes.ReplaceAll(dashboard.IndexHTML(), []byte("__MCP_GUARD_TOKEN__"), []byte(s.token))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(html)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, HealthResponse{
		Status:  "ok",
		Service: ServiceName,
		Version: s.version,
	})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		limit := 500
		if qLimit := r.URL.Query().Get("limit"); qLimit != "" {
			if n, err := strconv.Atoi(qLimit); err == nil && n > 0 {
				limit = n
			}
		}
		var events []audit.Event
		if s.auditStore != nil {
			events = s.auditStore.Query(audit.Filter{
				Server: r.URL.Query().Get("server"),
				Action: r.URL.Query().Get("action"),
				Search: r.URL.Query().Get("search"),
				Limit:  limit,
			})
		}
		if events == nil {
			events = []audit.Event{}
		}
		writeJSON(w, http.StatusOK, events)

	case http.MethodPost:
		if !s.requireAuth(w, r) {
			return
		}
		var ev audit.Event
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&ev); err != nil {
			http.Error(w, fmt.Sprintf("invalid event JSON: %v", err), http.StatusBadRequest)
			return
		}
		s.PublishEvent(ev)
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	if s.auditStore == nil {
		writeJSON(w, http.StatusOK, audit.Stats{ActiveServers: []string{}, ByCategory: map[string]int{}})
		return
	}
	writeJSON(w, http.StatusOK, s.auditStore.Stats())
}

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		pending := s.hitlMgr.ListPending()
		if pending == nil {
			pending = []hitl.ApprovalRequest{}
		}
		writeJSON(w, http.StatusOK, pending)

	case http.MethodPost:
		if !s.requireAuth(w, r) {
			return
		}
		var req hitl.ApprovalRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, fmt.Sprintf("invalid approval request: %v", err), http.StatusBadRequest)
			return
		}
		resp, _ := s.hitlMgr.RequestApproval(r.Context(), req)
		writeJSON(w, http.StatusOK, resp)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleResolveApproval(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireAuth(w, r) {
		return
	}
	var payload ResolveApprovalPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&payload); err != nil {
		http.Error(w, "invalid payload", http.StatusBadRequest)
		return
	}
	if err := s.hitlMgr.Resolve(payload.ID, hitl.DecisionType(payload.Decision), payload.Reason); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "resolved"})
}

func (s *Server) handlePins(w http.ResponseWriter, r *http.Request) {
	if s.pinStore == nil {
		writeJSON(w, http.StatusOK, []pinning.PinRecord{})
		return
	}
	writeJSON(w, http.StatusOK, s.pinStore.List())
}

func (s *Server) handlePinApprove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireAuth(w, r) {
		return
	}
	if s.pinStore == nil {
		http.Error(w, "pin store unavailable", http.StatusServiceUnavailable)
		return
	}
	var p PinMutationPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&p); err != nil {
		http.Error(w, "invalid payload", http.StatusBadRequest)
		return
	}
	rec, err := s.pinStore.Approve(p.Server, p.Tool)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	s.broadcastJSON("pins", s.pinStore.List())
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handlePinRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireAuth(w, r) {
		return
	}
	if s.pinStore == nil {
		http.Error(w, "pin store unavailable", http.StatusServiceUnavailable)
		return
	}
	var p PinMutationPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&p); err != nil {
		http.Error(w, "invalid payload", http.StatusBadRequest)
		return
	}
	rec, err := s.pinStore.Revoke(p.Server, p.Tool)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	s.broadcastJSON("pins", s.pinStore.List())
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handlePinReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireAuth(w, r) {
		return
	}
	if s.pinStore == nil {
		http.Error(w, "pin store unavailable", http.StatusServiceUnavailable)
		return
	}
	var p PinMutationPayload
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&p)
	if err := s.pinStore.Reset(p.Server, p.Tool); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.broadcastJSON("pins", s.pinStore.List())
	writeJSON(w, http.StatusOK, map[string]string{"status": "reset"})
}

func (s *Server) handlePinSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireAuth(w, r) {
		return
	}
	if s.pinStore == nil {
		http.Error(w, "pin store unavailable", http.StatusServiceUnavailable)
		return
	}

	var payload PinSyncPayload
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&payload)
	}

	if len(payload.Pins) > 0 {
		if err := s.pinStore.MergeRecords(payload.Pins); err != nil {
			http.Error(w, fmt.Sprintf("merge synced pins: %v", err), http.StatusInternalServerError)
			return
		}
	} else {
		if err := s.pinStore.Reload(); err != nil {
			http.Error(w, fmt.Sprintf("reload pins: %v", err), http.StatusInternalServerError)
			return
		}
	}

	pins := s.pinStore.List()
	s.broadcastJSON("pins", pins)
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "synced",
		"count":  len(pins),
	})
}

func (s *Server) handleHarnesses(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	active := make(map[string]bool)
	if s.auditStore != nil {
		for _, srv := range s.auditStore.Stats().ActiveServers {
			active[srv] = true
		}
	}
	if s.pinStore != nil {
		for _, rec := range s.pinStore.List() {
			active[rec.Server] = true
		}
	}
	harnesses := clientcfg.DiscoverAllHarnesses(s.workDir, active)
	writeJSON(w, http.StatusOK, harnesses)
}

func (s *Server) handleTelemetry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	winParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("window")))
	var winDur time.Duration
	var bucketCount int
	switch winParam {
	case "1h":
		winParam = "1h"
		winDur = time.Hour
		bucketCount = 12
	case "6h":
		winParam = "6h"
		winDur = 6 * time.Hour
		bucketCount = 12
	default:
		winParam = "24h"
		winDur = 24 * time.Hour
		bucketCount = 24
	}

	now := time.Now().UTC()
	start := now.Add(-winDur)
	prevStart := start.Add(-winDur)
	step := winDur / time.Duration(bucketCount)

	buckets := make([]TelemetryBucket, bucketCount)
	for i := 0; i < bucketCount; i++ {
		bt := start.Add(time.Duration(i) * step)
		buckets[i] = TelemetryBucket{
			Timestamp: bt,
			Label:     bt.Local().Format("15:04"),
		}
	}

	var events []audit.Event
	if s.auditStore != nil {
		events = s.auditStore.Recent(2000)
	}

	incidents := make([]TelemetryIncident, 0)
	summary := TelemetrySummary{}
	prevTotal := 0

	for _, ev := range events {
		ts := ev.Timestamp.UTC()
		action := strings.ToUpper(ev.Action)
		isCall := action == "ALLOWED" || action == "APPROVED" || action == "BLOCKED" || action == "DENIED"

		if !ts.Before(prevStart) && ts.Before(start) {
			if isCall {
				prevTotal++
			}
			continue
		}
		if ts.Before(start) || ts.After(now.Add(time.Second)) {
			continue
		}

		idx := int(ts.Sub(start) / step)
		if idx < 0 {
			idx = 0
		}
		if idx >= bucketCount {
			idx = bucketCount - 1
		}

		switch action {
		case "ALLOWED", "APPROVED":
			buckets[idx].Allowed++
			buckets[idx].Total++
			summary.TotalToday++
			summary.AllowedTotal++
		case "BLOCKED", "DENIED":
			buckets[idx].Blocked++
			buckets[idx].Total++
			summary.TotalToday++
			summary.BlockedTotal++
			incidents = append(incidents, TelemetryIncident{
				BucketIndex: idx,
				Timestamp:   ev.Timestamp,
				Action:      action,
				Server:      ev.Server,
				Tool:        ev.Tool,
				Rule:        ev.Rule,
				Reason:      ev.Reason,
			})
		case "RUG_PULL":
			buckets[idx].RugPull++
			buckets[idx].Blocked++
			buckets[idx].Total++
			summary.BlockedTotal++
			summary.RugPullCount++
			incidents = append(incidents, TelemetryIncident{
				BucketIndex: idx,
				Timestamp:   ev.Timestamp,
				Action:      "RUG_PULL",
				Server:      ev.Server,
				Tool:        ev.Tool,
				Rule:        ev.Rule,
				Reason:      ev.Reason,
			})
		case "REDACTED":
			buckets[idx].Redacted++
			buckets[idx].Total++
			summary.RedactedTotal++
			incidents = append(incidents, TelemetryIncident{
				BucketIndex: idx,
				Timestamp:   ev.Timestamp,
				Action:      "REDACTED",
				Server:      ev.Server,
				Tool:        ev.Tool,
				Rule:        ev.Rule,
				Reason:      ev.Reason,
			})
		}
	}

	if prevTotal > 0 {
		pct := math.Round((float64(summary.TotalToday-prevTotal)/float64(prevTotal))*1000) / 10
		summary.DeltaPct = &pct
	}

	if s.pinStore != nil {
		pins := s.pinStore.List()
		summary.PinnedTotal = len(pins)
		for _, rec := range pins {
			if rec.Status == pinning.StatusApproved || rec.Status == pinning.StatusTOFU {
				summary.PinnedVerified++
			}
		}
	}

	writeJSON(w, http.StatusOK, TelemetryResponse{
		Window:    winParam,
		Buckets:   buckets,
		Incidents: incidents,
		Summary:   summary,
	})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireAuth(w, r) {
		return
	}

	// Strictly disallow unknown fields (e.g. arbitrary "command"/"args") to guarantee allowlist-only execution.
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	var req ScanRequest
	if err := dec.Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid scan request: %v", err), http.StatusBadRequest)
		return
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "harnesses"
	}

	switch mode {
	case "harnesses":
		report, err := scanner.ScanAllHarnesses(s.workDir)
		if err != nil {
			http.Error(w, fmt.Sprintf("harness scan failed: %v", err), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, report)

	case "demo_evil":
		bin := s.selfBinary
		if bin == "" {
			exe, err := os.Executable()
			if err != nil {
				http.Error(w, fmt.Sprintf("locate binary: %v", err), http.StatusInternalServerError)
				return
			}
			bin = exe
		}
		report, err := scanner.ScanStdioServer(r.Context(), "evil-demo", bin, []string{"evil-server"})
		if err != nil {
			http.Error(w, fmt.Sprintf("demo evil-server scan failed: %v", err), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, report)

	case "server":
		harnessID := strings.ToLower(strings.TrimSpace(req.Harness))
		serverName := strings.TrimSpace(req.Server)
		if harnessID == "" || serverName == "" {
			http.Error(w, "mode 'server' requires both 'harness' and 'server' fields", http.StatusBadRequest)
			return
		}
		// Resolve ONLY against allowlisted servers parsed directly from local harness config files.
		harnesses := clientcfg.DiscoverAllHarnesses(s.workDir, nil)
		var matched *clientcfg.ServerInfo
		for _, h := range harnesses {
			if h.ID != harnessID {
				continue
			}
			for i := range h.DetailedServers {
				if h.DetailedServers[i].Name == serverName {
					matched = &h.DetailedServers[i]
					break
				}
			}
		}
		if matched == nil {
			http.Error(w, fmt.Sprintf("server %q not found in local harness %q config", serverName, harnessID), http.StatusNotFound)
			return
		}
		if matched.Transport != "stdio" || strings.TrimSpace(matched.Command) == "" {
			http.Error(w, fmt.Sprintf("server %q uses remote transport and cannot be dynamically spawned over stdio", serverName), http.StatusBadRequest)
			return
		}
		report, err := scanner.ScanStdioServer(r.Context(), matched.Name, matched.Command, matched.Args)
		if err != nil {
			http.Error(w, fmt.Sprintf("server scan failed: %v", err), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, report)

	default:
		http.Error(w, fmt.Sprintf("unsupported scan mode %q (allowed: harnesses, server, demo_evil)", req.Mode), http.StatusBadRequest)
	}
}

func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "csv" {
		http.Error(w, "unsupported format (expected json or csv)", http.StatusBadRequest)
		return
	}

	var events []audit.Event
	if s.auditStore != nil {
		if p := s.auditStore.Path(); p != "" {
			if diskEvents, err := audit.ReadJSONL(p, 0); err == nil && len(diskEvents) > 0 {
				events = diskEvents
			}
		}
		if len(events) == 0 {
			events = s.auditStore.Recent(0)
		}
	}

	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="mcp-guard-audit.csv"`)
		_ = audit.ExportCSV(w, events)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="mcp-guard-audit.json"`)
	_ = audit.ExportJSON(w, events)
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := make(chan sseEnvelope, 64)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		if _, exists := s.subs[ch]; exists {
			delete(s.subs, ch)
			close(ch)
		}
		s.mu.Unlock()
	}()

	// Send initial snapshot payload.
	initPayload := map[string]any{
		"events":    []audit.Event{},
		"stats":     audit.Stats{ActiveServers: []string{}, ByCategory: map[string]int{}},
		"approvals": s.hitlMgr.ListPending(),
		"pins":      []pinning.PinRecord{},
	}
	if s.auditStore != nil {
		initPayload["events"] = s.auditStore.Recent(300)
		initPayload["stats"] = s.auditStore.Stats()
	}
	if s.pinStore != nil {
		initPayload["pins"] = s.pinStore.List()
	}
	if data, err := json.Marshal(initPayload); err == nil {
		_, _ = fmt.Fprintf(w, "event: init\ndata: %s\n\n", data)
		flusher.Flush()
	}

	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		case msg, open := <-ch:
			if !open {
				return
			}
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", msg.Event, msg.Data)
			flusher.Flush()
		}
	}
}

func (s *Server) broadcastJSON(event string, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	env := sseEnvelope{Event: event, Data: data}
	s.mu.Lock()
	for ch := range s.subs {
		select {
		case ch <- env:
		default:
			// Drop slow client event rather than blocking proxy traffic.
		}
	}
	s.mu.Unlock()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func isLocalHostHeader(host string) bool {
	if host == "" {
		return true
	}
	h := host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		h = parsedHost
	}
	h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func isLocalOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return isLocalHostHeader(u.Host)
}
