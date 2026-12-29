package hub

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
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
	"github.com/saintose1/mcp-guard/internal/buildinfo"
	"github.com/saintose1/mcp-guard/internal/clientcfg"
	"github.com/saintose1/mcp-guard/internal/dashboard"
	"github.com/saintose1/mcp-guard/internal/hitl"
	"github.com/saintose1/mcp-guard/internal/scanner"
	"github.com/saintose1/mcp-guard/internal/security/pinning"
)

const (
	sessionCookieName  = "mcp_guard_session"
	browserSessionTTL  = 2 * time.Hour
	maxBrowserSessions = 64
	maxSSESubscribers  = 64
	maxConcurrentScans = 2
	sseWriteTimeout    = 10 * time.Second

	defaultCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
)

type sseEnvelope struct {
	Event string
	Data  []byte
}

type browserSession struct {
	csrfToken string
	expiresAt time.Time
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
	listenAddr     string
	token          string
	version        string
	workDir        string
	selfBinary     string
	auditStore     *audit.Store
	pinStore       *pinning.Store
	hitlMgr        *hitl.Manager
	defaultTimeout time.Duration

	mu       sync.Mutex
	closing  bool
	subs     map[chan sseEnvelope]struct{}
	sessions map[string]browserSession
	seq      uint64
	httpSrv  *http.Server
	listener net.Listener
	scanSem  chan struct{}
}

// NewServer creates a Hub server instance.
func NewServer(opts ServerOptions) *Server {
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:4040"
	}
	if opts.Version == "" {
		opts.Version = buildinfo.Get()
	}
	timeout := opts.DefaultTimeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	hitlMgr := opts.HITLManager
	if hitlMgr == nil {
		hitlMgr = hitl.NewManager(timeout)
	}

	s := &Server{
		listenAddr:     opts.ListenAddr,
		token:          opts.Token,
		version:        opts.Version,
		workDir:        opts.WorkDir,
		selfBinary:     opts.SelfBinary,
		auditStore:     opts.AuditStore,
		pinStore:       opts.PinStore,
		hitlMgr:        hitlMgr,
		defaultTimeout: timeout,
		subs:           make(map[chan sseEnvelope]struct{}),
		sessions:       make(map[string]browserSession),
		scanSem:        make(chan struct{}, maxConcurrentScans),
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

// PublishEvent implements pipeline.EventSink: persists the event with a single unified ID/sequence
// and broadcasts that finalized record via SSE (MG-043).
func (s *Server) PublishEvent(ev audit.Event) {
	_, _ = s.PublishEventWithErr(ev)
}

// PublishEventWithErr persists ev, returning the finalized event and any disk write error (MG-043, MG-047).
func (s *Server) PublishEventWithErr(ev audit.Event) (audit.Event, error) {
	var persistErr error
	if s.auditStore != nil {
		ev, persistErr = s.auditStore.AppendEvent(ev)
	} else {
		s.mu.Lock()
		s.seq++
		if ev.Sequence == 0 {
			ev.Sequence = s.seq
		}
		s.mu.Unlock()
		if ev.Timestamp.IsZero() {
			ev.Timestamp = time.Now().UTC()
		}
		if ev.ID == "" {
			var b [6]byte
			_, _ = rand.Read(b[:])
			ev.ID = fmt.Sprintf("evt_%d_%s", ev.Timestamp.UnixMilli(), hex.EncodeToString(b[:]))
		}
	}

	s.broadcastJSON("event", ev)
	if s.auditStore != nil {
		s.broadcastJSON("stats", s.auditStore.Stats())
	}
	if ev.Category == "pinning" && s.pinStore != nil {
		s.broadcastJSON("pins", s.pinStore.List())
	}
	return ev, persistErr
}

// SyncPins implements pipeline.PinSyncer for an in-process embedded Hub.
func (s *Server) SyncPins(records []pinning.PinRecord) {
	if s.pinStore == nil {
		return
	}
	if len(records) > 0 {
		if err := s.pinStore.MergeRecords(records); err != nil {
			return
		}
	} else {
		if err := s.pinStore.Reload(); err != nil {
			return
		}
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
	s.closing = false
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

// Shutdown stops accepting new SSE subscribers, closes active streams, and shuts down HTTP (MG-044).
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closing = true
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

func (s *Server) boundPort() string {
	s.mu.Lock()
	ln := s.listener
	s.mu.Unlock()
	if ln != nil {
		if _, port, err := net.SplitHostPort(ln.Addr().String()); err == nil {
			return port
		}
	}
	return ""
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expectedPort := s.boundPort()
		if !isAllowedLocalHost(r.Host, expectedPort) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && !isAllowedLocalOrigin(origin, r.Host, expectedPort) {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", defaultCSP)
		if !strings.HasPrefix(r.URL.Path, "/static/") && r.URL.Path != "/api/stream" {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func extractHeaderToken(r *http.Request) string {
	provided := strings.TrimSpace(r.Header.Get(HeaderAuthToken))
	if provided == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			provided = strings.TrimSpace(auth[7:])
		}
	}
	return provided
}

func (s *Server) validHeaderToken(r *http.Request) bool {
	if s.token == "" {
		return true
	}
	provided := extractHeaderToken(r)
	if provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(s.token)) == 1
}

func (s *Server) validBrowserSession(r *http.Request, requireCSRF bool) bool {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie == nil || cookie.Value == "" {
		return false
	}
	now := time.Now().UTC()
	s.mu.Lock()
	sess, ok := s.sessions[cookie.Value]
	if ok && !now.Before(sess.expiresAt) {
		delete(s.sessions, cookie.Value)
		ok = false
	}
	s.mu.Unlock()
	if !ok {
		return false
	}
	if !requireCSRF {
		return true
	}
	provided := extractHeaderToken(r)
	if provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(sess.csrfToken)) == 1
}

// requireReadAuth enforces either the CLI token header OR a valid HttpOnly browser session cookie (MG-039).
func (s *Server) requireReadAuth(w http.ResponseWriter, r *http.Request) bool {
	if s.token == "" {
		return true
	}
	if s.validHeaderToken(r) || s.validBrowserSession(r, false) {
		return true
	}
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return false
}

// requireAuth enforces either the CLI token header OR a valid HttpOnly browser session cookie
// paired with its per-session CSRF header token (MG-039).
func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) bool {
	if s.token == "" {
		return true
	}
	if s.validHeaderToken(r) || s.validBrowserSession(r, true) {
		return true
	}
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return false
}

func (s *Server) issueOrRefreshBrowserSession(w http.ResponseWriter, r *http.Request) string {
	now := time.Now().UTC()
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie != nil && cookie.Value != "" {
		s.mu.Lock()
		if sess, ok := s.sessions[cookie.Value]; ok && now.Before(sess.expiresAt) {
			sess.expiresAt = now.Add(browserSessionTTL)
			s.sessions[cookie.Value] = sess
			s.mu.Unlock()
			return sess.csrfToken
		}
		s.mu.Unlock()
	}

	sid, err := generateToken()
	if err != nil {
		return ""
	}
	csrf, err := generateToken()
	if err != nil {
		return ""
	}

	s.mu.Lock()
	for k, v := range s.sessions {
		if !now.Before(v.expiresAt) {
			delete(s.sessions, k)
		}
	}
	if len(s.sessions) >= maxBrowserSessions {
		// Evict oldest session to keep bounded memory.
		var oldestKey string
		var oldestExp time.Time
		for k, v := range s.sessions {
			if oldestKey == "" || v.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = v.expiresAt
			}
		}
		if oldestKey != "" {
			delete(s.sessions, oldestKey)
		}
	}
	s.sessions[sid] = browserSession{
		csrfToken: csrf,
		expiresAt: now.Add(browserSessionTTL),
	}
	s.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(browserSessionTTL.Seconds()),
	})
	return csrf
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Issue short-lived HttpOnly SameSite=Strict browser session + per-session CSRF token
	// instead of embedding the long-lived CLI hub.token directly in HTML (MG-039, MG-040).
	csrfToken := s.issueOrRefreshBrowserSession(w, r)
	escaped := html.EscapeString(csrfToken)
	doc := bytes.ReplaceAll(dashboard.IndexHTML(), []byte("__MCP_GUARD_TOKEN__"), []byte(escaped))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(doc)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, HealthResponse{
		Status:  "ok",
		Service: ServiceName,
		Version: s.version,
	})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !s.requireReadAuth(w, r) {
			return
		}
		limit := 500
		if qLimit := r.URL.Query().Get("limit"); qLimit != "" {
			if n, err := strconv.Atoi(qLimit); err == nil && n > 0 {
				if n > 2000 {
					n = 2000
				}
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
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		if err := dec.Decode(&ev); err != nil {
			http.Error(w, fmt.Sprintf("invalid event JSON: %v", err), http.StatusBadRequest)
			return
		}
		stored, err := s.PublishEventWithErr(ev)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"status": "persist_failed",
				"id":     stored.ID,
				"error":  err.Error(),
			})
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status": "accepted",
			"id":     stored.ID,
			"seq":    stored.Sequence,
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireReadAuth(w, r) {
		return
	}
	if s.auditStore == nil {
		writeJSON(w, http.StatusOK, audit.Stats{ActiveServers: []string{}, ByCategory: map[string]int{}})
		return
	}
	writeJSON(w, http.StatusOK, s.auditStore.Stats())
}

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !s.requireReadAuth(w, r) {
			return
		}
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
		if !req.SessionEligible() {
			req.ClientSessionID = ""
		}
		resp, err := s.hitlMgr.RequestApproval(r.Context(), req)
		if err != nil {
			switch {
			case errors.Is(err, hitl.ErrDuplicateID):
				http.Error(w, err.Error(), http.StatusConflict)
			case errors.Is(err, hitl.ErrQueueFull):
				http.Error(w, err.Error(), http.StatusTooManyRequests)
			default:
				http.Error(w, "approval cancelled", http.StatusRequestTimeout)
			}
			return
		}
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
	if !decodePinBody(w, r, 64<<10, map[string]any{
		"id":       &payload.ID,
		"decision": &payload.Decision,
		"reason":   &payload.Reason,
	}) || strings.TrimSpace(payload.ID) == "" || strings.TrimSpace(payload.Decision) == "" {
		http.Error(w, "invalid payload", http.StatusBadRequest)
		return
	}
	if err := s.hitlMgr.Resolve(payload.ID, hitl.DecisionType(payload.Decision), payload.Reason); err != nil {
		if errors.Is(err, hitl.ErrExpired) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "resolved"})
}

func (s *Server) handlePins(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireReadAuth(w, r) {
		return
	}
	if s.pinStore == nil {
		writeJSON(w, http.StatusOK, []pinning.PinRecord{})
		return
	}
	records, err := s.pinStore.Snapshot()
	if err != nil {
		http.Error(w, "cannot read pins", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, records)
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
	if !decodePinBody(w, r, 64<<10, map[string]any{
		"server":                &p.Server,
		"tool":                  &p.Tool,
		"expected_pending_hash": &p.ExpectedPendingHash,
		"expected_revision":     &p.ExpectedRevision,
	}) || strings.TrimSpace(p.Server) == "" || strings.TrimSpace(p.Tool) == "" {
		http.Error(w, "invalid payload", http.StatusBadRequest)
		return
	}
	rec, err := s.pinStore.ApproveExpected(p.Server, p.Tool, p.ExpectedPendingHash, p.ExpectedRevision)
	if err != nil {
		if errors.Is(err, pinning.ErrPinConflict) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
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
	if !decodePinBody(w, r, 64<<10, map[string]any{
		"server":            &p.Server,
		"tool":              &p.Tool,
		"expected_revision": &p.ExpectedRevision,
	}) || strings.TrimSpace(p.Server) == "" || strings.TrimSpace(p.Tool) == "" {
		http.Error(w, "invalid payload", http.StatusBadRequest)
		return
	}
	rec, err := s.pinStore.RevokeExpected(p.Server, p.Tool, p.ExpectedRevision)
	if err != nil {
		if errors.Is(err, pinning.ErrPinConflict) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	s.broadcastJSON("pins", s.pinStore.List())
	writeJSON(w, http.StatusOK, rec)
}

// Decode exactly one object. Reject ambiguous duplicate keys and null scopes.
func decodePinBody(w http.ResponseWriter, r *http.Request, limit int64, fields map[string]any) bool {
	if r.Body == nil {
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return false
		}
		name, ok := key.(string)
		dst := fields[name]
		if !ok || dst == nil || dec.Decode(&dst) != nil || dst == nil {
			return false
		}
		delete(fields, name)
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return false
	}
	return dec.Decode(new(any)) == io.EOF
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
	var all bool
	if !decodePinBody(w, r, 64<<10, map[string]any{"server": &p.Server, "tool": &p.Tool, "all": &all}) || !pinning.ValidReset(p.Server, p.Tool, all) {
		http.Error(w, "invalid reset scope", http.StatusBadRequest)
		return
	}
	if err := s.pinStore.Reset(p.Server, p.Tool, all); err != nil {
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
	if !decodePinBody(w, r, 4<<20, map[string]any{"pins": &payload.Pins}) || payload.Pins == nil {
		http.Error(w, "invalid pins", http.StatusBadRequest)
		return
	}
	for _, rec := range payload.Pins {
		if strings.TrimSpace(rec.Server) == "" || strings.TrimSpace(rec.Tool) == "" {
			http.Error(w, "invalid pin scope", http.StatusBadRequest)
			return
		}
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

	pins, err := s.pinStore.Snapshot()
	if err != nil {
		http.Error(w, "cannot read pins", http.StatusInternalServerError)
		return
	}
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
	if !s.requireReadAuth(w, r) {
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
	if !s.requireReadAuth(w, r) {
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
		// Match audit.Store terminal-call semantics: APPROVED is an HITL gate event followed by ALLOWED (MG-082, MG-110).
		isCall := action == "ALLOWED" || action == "BLOCKED" || action == "DENIED"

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
		case "ALLOWED":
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

	// Strictly disallow unknown fields and trailing tokens (MG-045).
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	var req ScanRequest
	if err := dec.Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid scan request: %v", err), http.StatusBadRequest)
		return
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		http.Error(w, "invalid scan request: trailing data", http.StatusBadRequest)
		return
	}

	// Bound concurrent active scans to prevent subprocess exhaustion (MG-045).
	select {
	case s.scanSem <- struct{}{}:
		defer func() { <-s.scanSem }()
	default:
		http.Error(w, "too many concurrent scans", http.StatusTooManyRequests)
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
		if matched.Disabled {
			http.Error(w, fmt.Sprintf("server %q is disabled in harness %q config and will not be spawned", serverName, harnessID), http.StatusBadRequest)
			return
		}
		if matched.Transport != "stdio" || strings.TrimSpace(matched.Command) == "" {
			http.Error(w, fmt.Sprintf("server %q uses remote transport and cannot be dynamically spawned over stdio", serverName), http.StatusBadRequest)
			return
		}
		report, err := scanner.ScanStdioServerWithOptions(r.Context(), matched.Name, matched.Command, matched.Args, matched.Env, s.workDir)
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
	if !s.requireReadAuth(w, r) {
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

	var diskPath string
	var fallback []audit.Event
	if s.auditStore != nil {
		diskPath = s.auditStore.Path()
		fallback = s.auditStore.Recent(0)
	}

	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="mcp-guard-audit.csv"`)
		_ = audit.StreamExportCSV(w, diskPath, fallback)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="mcp-guard-audit.json"`)
	_ = audit.StreamExportJSON(w, diskPath, fallback)
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireReadAuth(w, r) {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	ch := make(chan sseEnvelope, 64)

	// Guard against shutdown and subscriber overflow, capturing initial snapshot consistently (MG-043, MG-044).
	s.mu.Lock()
	if s.closing || len(s.subs) >= maxSSESubscribers {
		s.mu.Unlock()
		http.Error(w, "event stream unavailable", http.StatusServiceUnavailable)
		return
	}
	initPayload := map[string]any{
		"events":                  []audit.Event{},
		"stats":                   audit.Stats{ActiveServers: []string{}, ByCategory: map[string]int{}},
		"approvals":               s.hitlMgr.ListPending(),
		"pins":                    []pinning.PinRecord{},
		"last_seq":                uint64(0),
		"default_timeout_seconds": int(s.defaultTimeout.Seconds()),
	}
	if s.auditStore != nil {
		initPayload["events"] = s.auditStore.Recent(300)
		initPayload["stats"] = s.auditStore.Stats()
		initPayload["last_seq"] = s.auditStore.LatestSequence()
	} else {
		initPayload["last_seq"] = s.seq
	}
	if s.pinStore != nil {
		initPayload["pins"] = s.pinStore.List()
	}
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

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	rc := http.NewResponseController(w)
	writeSSE := func(format string, args ...any) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout))
		_, err := fmt.Fprintf(w, format, args...)
		if err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	if data, err := json.Marshal(initPayload); err == nil {
		if !writeSSE("event: init\ndata: %s\n\n", data) {
			return
		}
	}

	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			if !writeSSE(": ping\n\n") {
				return
			}
		case msg, open := <-ch:
			if !open {
				return
			}
			if !writeSSE("event: %s\ndata: %s\n\n", msg.Event, msg.Data) {
				return
			}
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
			// Slow subscriber fell behind its buffer: disconnect it so EventSource
			// immediately reconnects and receives a fresh synchronized init snapshot (MG-044).
			delete(s.subs, ch)
			close(ch)
		}
	}
	s.mu.Unlock()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func isAllowedLocalHost(host, expectedPort string) bool {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return false
	}
	h := trimmed
	port := ""
	if parsedHost, parsedPort, err := net.SplitHostPort(trimmed); err == nil {
		h = parsedHost
		port = parsedPort
	}
	h = strings.Trim(strings.ToLower(strings.TrimSpace(h)), "[]")
	if h != "127.0.0.1" && h != "localhost" && h != "::1" {
		return false
	}
	if expectedPort != "" && port != "" && port != expectedPort {
		return false
	}
	return true
}

func isAllowedLocalOrigin(origin, reqHost, expectedPort string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	if u.Host == "" || u.User != nil {
		return false
	}
	port := expectedPort
	if port == "" {
		if _, p, err := net.SplitHostPort(strings.TrimSpace(reqHost)); err == nil {
			port = p
		}
	}
	return isAllowedLocalHost(u.Host, port)
}
