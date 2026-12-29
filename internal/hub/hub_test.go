package hub

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/saintose1/mcp-guard/internal/audit"
	"github.com/saintose1/mcp-guard/internal/clientcfg"
	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/hitl"
	"github.com/saintose1/mcp-guard/internal/protocol"
	"github.com/saintose1/mcp-guard/internal/scanner"
	"github.com/saintose1/mcp-guard/internal/security/pinning"
	"github.com/saintose1/mcp-guard/internal/security/pipeline"
)

func TestHubAuthSSEHITLAndMultiInstanceAttachment(t *testing.T) {
	tmp := t.TempDir()
	auditStore, err := audit.NewStore(filepath.Join(tmp, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	pinStore, err := pinning.NewStore(filepath.Join(tmp, "pins.json"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := LoadOrCreateToken(filepath.Join(tmp, "hub.token"))
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(ServerOptions{
		ListenAddr:     "127.0.0.1:0",
		Token:          tok,
		WorkDir:        tmp,
		AuditStore:     auditStore,
		PinStore:       pinStore,
		DefaultTimeout: 5 * time.Second,
	})
	if err := srv.StartAsync(); err != nil {
		t.Fatalf("StartAsync failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	addr := srv.Addr()
	baseURL := "http://" + addr

	// 1. Health check works
	if !CheckHealth(addr) {
		t.Fatalf("expected CheckHealth(%s) == true", addr)
	}

	// 2. Unauthorized POST /api/events must return 401
	unauthResp, err := http.Post(baseURL+"/api/events", "application/json", strings.NewReader(`{"action":"ALLOWED"}`))
	if err != nil {
		t.Fatal(err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", unauthResp.StatusCode)
	}

	// 3. DNS rebinding Host header check -> 403
	reqBadHost, _ := http.NewRequest(http.MethodGet, baseURL+"/api/health", nil)
	reqBadHost.Host = "evil.attacker.com:4040"
	badResp, err := http.DefaultClient.Do(reqBadHost)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Host, got %d", badResp.StatusCode)
	}

	// 4. Multi-instance ConnectOrStart attaches as client to running Hub without port collision!
	cfg, _ := config.FromPreset("developer")
	cfg.Hub.ListenAddr = addr
	cfg.Hub.TokenPath = filepath.Join(tmp, "hub.token")
	attach, err := ConnectOrStart(cfg, true, auditStore, pinStore)
	if err != nil {
		t.Fatalf("ConnectOrStart failed: %v", err)
	}
	defer attach.Close()
	if attach.Mode != "client" {
		t.Fatalf("expected second instance to attach as 'client', got %q", attach.Mode)
	}

	// 5. Subscribe to SSE stream (authenticated) and verify live event delivery via Client!
	sseCtx, cancelSSE := context.WithCancel(context.Background())
	defer cancelSSE()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, baseURL+"/api/stream", nil)
	sseReq.Header.Set(HeaderAuthToken, tok)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("SSE connect failed: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authenticated /api/stream, got %d", sseResp.StatusCode)
	}

	attach.EventSink.PublishEvent(audit.Event{
		Server:   "demo-srv",
		Method:   "tools/call",
		Tool:     "read_file",
		Action:   "BLOCKED",
		Category: "filesystem",
		Rule:     "FS_PATH_TRAVERSAL",
		Reason:   "Blocked ../../.env",
	})

	gotEvent := false
	sseScanner := bufio.NewScanner(sseResp.Body)
	deadline := time.After(3 * time.Second)
	lineCh := make(chan string, 16)
	go func() {
		for sseScanner.Scan() {
			lineCh <- sseScanner.Text()
		}
		close(lineCh)
	}()

	for !gotEvent {
		select {
		case line, ok := <-lineCh:
			if !ok {
				t.Fatalf("SSE stream closed before receiving event")
			}
			if strings.Contains(line, "FS_PATH_TRAVERSAL") {
				gotEvent = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for SSE event")
		}
	}

	// 6. Remote HITL approval roundtrip through Client -> Hub -> /api/approvals/resolve.
	hitlDone := make(chan hitl.ApprovalResponse, 1)
	go func() {
		r, _ := attach.Approver.RequestApproval(context.Background(), hitl.ApprovalRequest{
			ID:             "hub-hitl-1",
			Server:         "ops",
			Method:         "tools/call",
			Tool:           "restart_service",
			RiskLevel:      "high",
			Reason:         "Needs confirmation",
			TimeoutSeconds: 5,
		})
		hitlDone <- r
	}()

	time.Sleep(150 * time.Millisecond)
	resolveBody, _ := json.Marshal(ResolveApprovalPayload{ID: "hub-hitl-1", Decision: "allow_once"})
	resReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/approvals/resolve", bytes.NewReader(resolveBody))
	resReq.Header.Set("Content-Type", "application/json")
	resReq.Header.Set(HeaderAuthToken, tok)
	resResp, err := http.DefaultClient.Do(resReq)
	if err != nil {
		t.Fatal(err)
	}
	resResp.Body.Close()
	if resResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 resolving HITL, got %d", resResp.StatusCode)
	}
	if r := <-hitlDone; r.Decision != hitl.DecisionAllowOnce {
		t.Fatalf("expected allow_once from remote Hub HITL, got %+v", r)
	}

	// 7. Pin approval API via Hub
	_, _ = pinStore.Verify("ops", protocol.Tool{Name: "deploy", Description: "Deploy"}, "quarantine")
	pinBody, _ := json.Marshal(PinMutationPayload{Server: "ops", Tool: "deploy"})
	pinReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/pins/approve", bytes.NewReader(pinBody))
	pinReq.Header.Set("Content-Type", "application/json")
	pinReq.Header.Set(HeaderAuthToken, tok)
	pinResp, err := http.DefaultClient.Do(pinReq)
	if err != nil {
		t.Fatal(err)
	}
	pinResp.Body.Close()
	if pinResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 approving pin, got %d", pinResp.StatusCode)
	}
	if ok, _ := pinStore.IsCallAllowed("ops", "deploy", "strict"); !ok {
		t.Fatalf("expected deploy pin to be approved via Hub API")
	}

	// 8. Dashboard HTML sets HttpOnly SameSite=Strict session cookie + per-session CSRF token
	//    (never exposing the long-lived CLI hub.token in HTML!) AND /static/seal.webp returns 200 OK.
	dashResp, err := http.Get(baseURL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer dashResp.Body.Close()
	var dashBuf bytes.Buffer
	_, _ = dashBuf.ReadFrom(dashResp.Body)
	if strings.Contains(dashBuf.String(), tok) {
		t.Fatalf("long-lived CLI hub.token must NOT be embedded in HTML")
	}
	if !strings.Contains(dashBuf.String(), "MCP-Guard") || len(dashResp.Cookies()) == 0 {
		t.Fatalf("expected embedded dashboard HTML with HttpOnly browser session cookie")
	}
	if dashResp.Header.Get("Content-Security-Policy") == "" || dashResp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing security headers on dashboard HTML")
	}

	sealResp, err := http.Get(baseURL + "/static/seal.webp")
	if err != nil {
		t.Fatal(err)
	}
	sealBytes, _ := io.ReadAll(sealResp.Body)
	sealResp.Body.Close()
	if sealResp.StatusCode != http.StatusOK || len(sealBytes) < 1000 {
		t.Fatalf("expected /static/seal.webp 200 OK with valid WebP bytes, got status=%d len=%d", sealResp.StatusCode, len(sealBytes))
	}

	// 9. PWA manifest.webmanifest and SVG icon serve 200 OK with valid manifest JSON.
	manResp, err := http.Get(baseURL + "/static/manifest.webmanifest")
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	if err := json.NewDecoder(manResp.Body).Decode(&manifest); err != nil {
		t.Fatalf("decode /static/manifest.webmanifest failed: %v", err)
	}
	manResp.Body.Close()
	if manResp.StatusCode != http.StatusOK || manifest["name"] != "MCP-Guard" || manifest["display"] != "standalone" {
		t.Fatalf("unexpected PWA manifest response: status=%d body=%+v", manResp.StatusCode, manifest)
	}

	iconResp, err := http.Get(baseURL + "/static/icon.svg")
	if err != nil {
		t.Fatal(err)
	}
	iconBytes, _ := io.ReadAll(iconResp.Body)
	iconResp.Body.Close()
	if iconResp.StatusCode != http.StatusOK || !strings.Contains(string(iconBytes), "<svg") {
		t.Fatalf("expected /static/icon.svg 200 OK SVG, got status=%d", iconResp.StatusCode)
	}
}

func TestHubV2EndpointsHarnessesTelemetryExportScanAndPinSync(t *testing.T) {
	tmp := t.TempDir()
	// Place a project-local .codex/config.toml inside WorkDir so /api/harnesses & /api/scan pick it up.
	if err := os.MkdirAll(filepath.Join(tmp, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, ".codex", "config.toml"), []byte("[mcp_servers.demo_local]\ncommand = \"npx\"\nargs = [\"-y\", \"demo-pkg\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	auditStore, err := audit.NewStore(filepath.Join(tmp, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	pinStore, err := pinning.NewStore(filepath.Join(tmp, "pins.json"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := LoadOrCreateToken(filepath.Join(tmp, "hub.token"))
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(ServerOptions{
		ListenAddr: "127.0.0.1:0",
		Token:      tok,
		WorkDir:    tmp,
		AuditStore: auditStore,
		PinStore:   pinStore,
	})
	if err := srv.StartAsync(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	baseURL := "http://" + srv.Addr()

	// Seed events covering ALLOWED, BLOCKED, REDACTED, RUG_PULL
	srv.PublishEvent(audit.Event{Server: "evil-demo", Method: "tools/call", Tool: "calc", Action: "ALLOWED", Category: "policy", Reason: "ok"})
	srv.PublishEvent(audit.Event{Server: "evil-demo", Method: "tools/call", Tool: "read_file", Action: "BLOCKED", Category: "filesystem", Rule: "FS_PATH_TRAVERSAL", Reason: "blocked"})
	srv.PublishEvent(audit.Event{Server: "evil-demo", Method: "tools/call", Tool: "fetch_config", Action: "REDACTED", Category: "dlp", Rule: "DLP_INBOUND_REDACT", Reason: "redacted"})
	srv.PublishEvent(audit.Event{Server: "evil-demo", Method: "tools/list", Tool: "calc", Action: "RUG_PULL", Category: "pinning", Rule: "RUG_PULL_SHA256_MISMATCH", Reason: "rug pull"})

	authGet := func(path string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, baseURL+path, nil)
		req.Header.Set(HeaderAuthToken, tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. GET /api/harnesses returns all 6 harnesses (and rejects anonymous GET with 401).
	if anon, err := http.Get(baseURL + "/api/harnesses"); err != nil {
		t.Fatal(err)
	} else {
		anon.Body.Close()
		if anon.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 on anonymous /api/harnesses, got %d", anon.StatusCode)
		}
	}
	hResp := authGet("/api/harnesses")
	var harnesses []clientcfg.HarnessStatus
	if err := json.NewDecoder(hResp.Body).Decode(&harnesses); err != nil {
		t.Fatalf("decode /api/harnesses: %v", err)
	}
	hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK || len(harnesses) != 6 {
		t.Fatalf("expected 6 harnesses, got status=%d len=%d", hResp.StatusCode, len(harnesses))
	}

	// 2. GET /api/telemetry?window=24h|6h|1h
	for _, win := range []string{"24h", "6h", "1h"} {
		tResp := authGet("/api/telemetry?window=" + win)
		var tel TelemetryResponse
		if err := json.NewDecoder(tResp.Body).Decode(&tel); err != nil {
			t.Fatalf("decode /api/telemetry(%s): %v", win, err)
		}
		tResp.Body.Close()
		if tResp.StatusCode != http.StatusOK || tel.Window != win || len(tel.Buckets) < 12 {
			t.Fatalf("unexpected telemetry for %s: %+v", win, tel)
		}
		if tel.Summary.BlockedTotal != 2 || tel.Summary.RugPullCount != 1 || tel.Summary.RedactedTotal != 1 || len(tel.Incidents) != 3 {
			t.Fatalf("unexpected telemetry summary/incidents for %s: summary=%+v incidents=%d", win, tel.Summary, len(tel.Incidents))
		}
	}

	// 3. GET /api/audit/export?format=json and ?format=csv
	expJSON := authGet("/api/audit/export?format=json")
	if !strings.Contains(expJSON.Header.Get("Content-Disposition"), "mcp-guard-audit.json") {
		t.Fatalf("missing attachment Content-Disposition on JSON export: %q", expJSON.Header.Get("Content-Disposition"))
	}
	var exportedEvents []audit.Event
	if err := json.NewDecoder(expJSON.Body).Decode(&exportedEvents); err != nil || len(exportedEvents) < 4 {
		t.Fatalf("invalid exported JSON: len=%d err=%v", len(exportedEvents), err)
	}
	expJSON.Body.Close()

	expCSV := authGet("/api/audit/export?format=csv")
	if !strings.Contains(expCSV.Header.Get("Content-Disposition"), "mcp-guard-audit.csv") {
		t.Fatalf("missing attachment Content-Disposition on CSV export: %q", expCSV.Header.Get("Content-Disposition"))
	}
	csvRows, err := csv.NewReader(expCSV.Body).ReadAll()
	expCSV.Body.Close()
	if err != nil || len(csvRows) < 5 {
		t.Fatalf("invalid exported CSV: rows=%d err=%v", len(csvRows), err)
	}

	// 4. POST /api/scan security checks:
	// 4a. Unauthenticated -> 401
	unauthScan, _ := http.Post(baseURL+"/api/scan", "application/json", strings.NewReader(`{"mode":"harnesses"}`))
	unauthScan.Body.Close()
	if unauthScan.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /api/scan, got %d", unauthScan.StatusCode)
	}

	// 4b. Arbitrary command injection attempt -> strictly rejected (400 Bad Request)!
	badCmdReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/scan", strings.NewReader(`{"mode":"server","command":"cmd.exe","args":["/c","calc"]}`))
	badCmdReq.Header.Set("Content-Type", "application/json")
	badCmdReq.Header.Set(HeaderAuthToken, tok)
	badCmdResp, err := http.DefaultClient.Do(badCmdReq)
	if err != nil {
		t.Fatal(err)
	}
	badCmdResp.Body.Close()
	if badCmdResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting arbitrary command field in /api/scan, got %d", badCmdResp.StatusCode)
	}

	// 4c. Non-existent server -> 404
	notFoundReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/scan", strings.NewReader(`{"mode":"server","harness":"codex","server":"does-not-exist"}`))
	notFoundReq.Header.Set("Content-Type", "application/json")
	notFoundReq.Header.Set(HeaderAuthToken, tok)
	notFoundResp, _ := http.DefaultClient.Do(notFoundReq)
	notFoundResp.Body.Close()
	if notFoundResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown server in /api/scan, got %d", notFoundResp.StatusCode)
	}

	// 4d. Valid allowlisted harnesses scan -> 200 OK with findings
	scanReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/scan", strings.NewReader(`{"mode":"harnesses"}`))
	scanReq.Header.Set("Content-Type", "application/json")
	scanReq.Header.Set(HeaderAuthToken, tok)
	scanResp, err := http.DefaultClient.Do(scanReq)
	if err != nil {
		t.Fatal(err)
	}
	var scanRep scanner.Report
	if err := json.NewDecoder(scanResp.Body).Decode(&scanRep); err != nil {
		t.Fatalf("decode /api/scan report: %v", err)
	}
	scanResp.Body.Close()
	if scanResp.StatusCode != http.StatusOK || len(scanRep.Findings) == 0 {
		t.Fatalf("expected 200 OK and findings from /api/scan harnesses, got status=%d findings=%d", scanResp.StatusCode, len(scanRep.Findings))
	}

	// 5. POST /api/pins/sync merges child pins and persists them in Hub store.
	client := NewClient(srv.Addr(), tok)
	defer client.Close()
	client.SyncPins([]pinning.PinRecord{
		{
			Server:   "evil-demo",
			Tool:     "safe_calculator",
			Hash:     strings.Repeat("a", 64),
			Status:   pinning.StatusRugPull,
			Mode:     "tofu",
			Diff:     "--- description\n- old\n+ new",
			LastSeen: time.Now().UTC(),
		},
	})
	pinsAfter := pinStore.List()
	if len(pinsAfter) != 1 || pinsAfter[0].Status != pinning.StatusRugPull {
		t.Fatalf("expected synced rug_pull pin in Hub store, got %+v", pinsAfter)
	}
}

func TestPinResetRejectsIncompleteBody(t *testing.T) {
	store, err := pinning.NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.MergeRecords([]pinning.PinRecord{{Server: "s", Tool: "a"}, {Server: "s", Tool: "b"}}); err != nil {
		t.Fatal(err)
	}
	s := NewServer(ServerOptions{Token: "test", PinStore: store})
	post := func(handler http.HandlerFunc, body string) int {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.Header.Set(HeaderAuthToken, "test")
		w := httptest.NewRecorder()
		handler(w, r)
		return w.Code
	}
	before := store.List()
	for _, tc := range []struct {
		fn  http.HandlerFunc
		bad []string
	}{
		{s.handlePinReset, []string{`{"all":true`, `{"all":true} {}`, `{"tool":"a"}`, `{"all":1}`, `{"all":true,"server":"s"}`, `{"server":"s","tool":null}`, `{"all":true}` + strings.Repeat(" ", 65536)}},
		{s.handlePinSync, []string{`{"pins":null}`, `{"pins":[{}]}`, `{"pins":[]} 1`, `{"pins":[`}},
	} {
		for i, body := range append(tc.bad, "", "null", "{}", `{"unknown":1}`) {
			if code := post(tc.fn, body); code != 400 || !reflect.DeepEqual(before, store.List()) {
				t.Fatalf("invalid body #%d: %d, pins %v", i, code, store.List())
			}
		}
	}
	if post(s.handlePinReset, `{"all":true}`) != 200 || len(store.List()) != 0 {
		t.Fatal("explicit reset failed")
	}
}

func TestTwoHubClientsDoNotShareSession(t *testing.T) {
	t.Setenv("MCP_GUARD_HOME", t.TempDir())
	srv := NewServer(ServerOptions{Token: "test"})
	server := httptest.NewServer(srv.routes())
	defer server.Close()
	prompts := make(chan hitl.ApprovalRequest, 3)
	srv.hitlMgr.SetUpdateCallback(func(p []hitl.ApprovalRequest) {
		if len(p) > 0 {
			prompts <- p[0]
			if err := srv.hitlMgr.Resolve(p[0].ID, hitl.DecisionAllowSession, ""); err != nil {
				t.Error(err)
			}
		}
	})
	for i := 0; i < 2; i++ {
		client := NewClient(strings.TrimPrefix(server.URL, "http://"), "test")
		defer client.Close()
		cfg, _ := config.FromPreset("developer")
		cfg.Global.AskTools = []string{"deploy"}
		cfg.Pinning.Enabled = false
		cfg.Audit.Enabled = false
		p, err := pipeline.New(pipeline.Options{ServerName: "shared", Config: cfg, Approver: client, EventSink: client})
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"1", "2"} {
			fwd, _ := p.ProcessClientMessage(context.Background(), &protocol.Message{JSONRPC: "2.0", Method: "tools/call", ID: json.RawMessage(id), Params: json.RawMessage(`{"name":"deploy","arguments":{"value":"MARK"}}`)})
			if fwd == nil {
				t.Fatal("request denied")
			}
		}
		if len(prompts) != i+1 {
			t.Fatalf("expected one prompt per client, got %d", len(prompts))
		}
	}
	close(prompts)
	for req := range prompts {
		if req.Arguments != "" || req.ClientSessionID != "" || !req.CanAllowSession {
			t.Fatalf("unexpected public prompt %+v", req)
		}
	}
}

// MG-026: Hub returns 409 Conflict if operator approves a stale pending hash or revision.
func TestHubPinApproveConflict(t *testing.T) {
	store, err := pinning.NewStore(filepath.Join(t.TempDir(), "pins.json"))
	if err != nil {
		t.Fatal(err)
	}
	res1, err := store.Verify("ops", protocol.Tool{Name: "deploy", Description: "v1"}, "quarantine")
	if err != nil {
		t.Fatal(err)
	}
	res2, err := store.Verify("ops", protocol.Tool{Name: "deploy", Description: "v2"}, "quarantine")
	if err != nil {
		t.Fatal(err)
	}

	s := NewServer(ServerOptions{Token: "test", PinStore: store})
	post := func(body string) int {
		r := httptest.NewRequest(http.MethodPost, "/api/pins/approve", strings.NewReader(body))
		r.Header.Set(HeaderAuthToken, "test")
		w := httptest.NewRecorder()
		s.handlePinApprove(w, r)
		return w.Code
	}

	// Stale pending hash/revision -> 409 Conflict.
	staleBody := fmt.Sprintf(`{"server":"ops","tool":"deploy","expected_pending_hash":%q,"expected_revision":%d}`, res1.NewHash, res1.Revision)
	if code := post(staleBody); code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for stale approval, got %d", code)
	}

	// Matching pending hash + revision -> 200 OK.
	freshBody := fmt.Sprintf(`{"server":"ops","tool":"deploy","expected_pending_hash":%q,"expected_revision":%d}`, res2.NewHash, res2.Revision)
	if code := post(freshBody); code != http.StatusOK {
		t.Fatalf("expected 200 OK for current approval, got %d", code)
	}
}

// MG-039, MG-040, MG-041, MG-042, MG-043, MG-044, MG-045:
// Auth matrix (anonymous, CLI token, browser session + CSRF), concurrent token creation,
// client close safety & fallback, CheckHealthWithToken, unified event IDs, slow SSE eviction, and disabled scan rejection.
func TestHubAuthMatrixClientSafetyAndSSERecovery(t *testing.T) {
	tmp := t.TempDir()
	tokenPath := filepath.Join(tmp, "hub.token")

	// MG-040: Concurrent LoadOrCreateToken callers must always converge on the exact same valid token.
	tokCh := make(chan string, 8)
	for i := 0; i < 8; i++ {
		go func() {
			tk, err := LoadOrCreateToken(tokenPath)
			if err != nil {
				t.Errorf("LoadOrCreateToken failed: %v", err)
				tokCh <- ""
				return
			}
			tokCh <- tk
		}()
	}
	var firstTok string
	for i := 0; i < 8; i++ {
		tk := <-tokCh
		if !IsValidTokenFormat(tk) {
			t.Fatalf("invalid token format: %q", tk)
		}
		if firstTok == "" {
			firstTok = tk
		} else if tk != firstTok {
			t.Fatalf("concurrent LoadOrCreateToken produced mismatched tokens: %q vs %q", firstTok, tk)
		}
	}

	// Setup Hub server with audit & pin stores.
	auditStore, err := audit.NewStore(filepath.Join(tmp, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	pinStore, err := pinning.NewStore(filepath.Join(tmp, "pins.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Disabled server fixture for MG-045.
	if err := os.MkdirAll(filepath.Join(tmp, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, ".codex", "config.toml"), []byte("[mcp_servers.disabled_srv]\nenabled = false\ncommand = \"echo\"\nargs = [\"hi\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(ServerOptions{
		ListenAddr: "127.0.0.1:0",
		Token:      firstTok,
		WorkDir:    tmp,
		AuditStore: auditStore,
		PinStore:   pinStore,
	})
	if err := srv.StartAsync(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	baseURL := "http://" + srv.Addr()

	// MG-039: Anonymous GET to sensitive endpoints returns 401; wrong Origin port returns 403.
	for _, ep := range []string{"/api/events", "/api/stats", "/api/approvals", "/api/pins", "/api/harnesses", "/api/telemetry", "/api/audit/export", "/api/stream"} {
		resp, err := http.Get(baseURL + ep)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("expected 401 for anonymous GET %s, got %d", ep, resp.StatusCode)
		}
	}
	badOriginReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/health", nil)
	badOriginReq.Header.Set("Origin", "http://127.0.0.1:1")
	if resp, err := http.DefaultClient.Do(badOriginReq); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for wrong-port Origin, got %d", resp.StatusCode)
		}
	}

	// Browser session cookie grants GET reads, and requires matching CSRF token for POST.
	idxResp, err := http.Get(baseURL + "/")
	if err != nil {
		t.Fatal(err)
	}
	idxBytes, _ := io.ReadAll(idxResp.Body)
	idxResp.Body.Close()
	cookies := idxResp.Cookies()
	if len(cookies) == 0 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly SameSite=Strict session cookie, got %+v", cookies)
	}
	// Extract CSRF token from meta tag.
	metaPrefix := `<meta name="mcp-guard-token" content="`
	idx := strings.Index(string(idxBytes), metaPrefix)
	if idx < 0 {
		t.Fatalf("missing CSRF meta tag")
	}
	rest := string(idxBytes)[idx+len(metaPrefix):]
	csrfTok := rest[:strings.IndexByte(rest, '"')]

	sessReadReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/stats", nil)
	sessReadReq.AddCookie(cookies[0])
	if resp, err := http.DefaultClient.Do(sessReadReq); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on session-authenticated GET /api/stats, got %d", resp.StatusCode)
		}
	}
	// Session cookie WITHOUT CSRF header on POST must fail 401.
	noCSRFReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/scan", strings.NewReader(`{"mode":"harnesses"}`))
	noCSRFReq.AddCookie(cookies[0])
	if resp, err := http.DefaultClient.Do(noCSRFReq); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 on POST without CSRF token, got %d", resp.StatusCode)
		}
	}
	// Session cookie WITH CSRF header on POST succeeds.
	withCSRFReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/scan", strings.NewReader(`{"mode":"harnesses"}`))
	withCSRFReq.AddCookie(cookies[0])
	withCSRFReq.Header.Set(HeaderAuthToken, csrfTok)
	if resp, err := http.DefaultClient.Do(withCSRFReq); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on POST with session + CSRF, got %d", resp.StatusCode)
		}
	}

	// MG-045: Disabled server in harness config must NOT be spawned by /api/scan.
	disReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/scan", strings.NewReader(`{"mode":"server","harness":"codex","server":"disabled_srv"}`))
	disReq.Header.Set(HeaderAuthToken, firstTok)
	if resp, err := http.DefaultClient.Do(disReq); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 rejecting disabled server scan, got %d", resp.StatusCode)
		}
	}

	// MG-042: CheckHealthWithToken distinguishes reachable+authorized vs reachable+unauthorized.
	if reach, auth := CheckHealthWithToken(srv.Addr(), "wrongtokenwrongtokenwrongtokenwrongtoken"); !reach || auth {
		t.Fatalf("expected reachable=true authorized=false for wrong token, got %v %v", reach, auth)
	}
	if reach, auth := CheckHealthWithToken(srv.Addr(), firstTok); !reach || !auth {
		t.Fatalf("expected reachable=true authorized=true for valid token, got %v %v", reach, auth)
	}

	// MG-043: Live SSE event ID matches stored audit history ID.
	stored, err := srv.PublishEventWithErr(audit.Event{Server: "id-test", Action: "ALLOWED", Method: "tools/call"})
	if err != nil || stored.ID == "" || stored.Sequence == 0 {
		t.Fatalf("PublishEventWithErr failed: ev=%+v err=%v", stored, err)
	}
	hist := auditStore.Recent(1)
	if len(hist) != 1 || hist[0].ID != stored.ID || hist[0].Sequence != stored.Sequence {
		t.Fatalf("live vs history event ID mismatch: live=%+v hist=%+v", stored, hist)
	}

	// MG-044: Slow SSE subscriber gets disconnected on buffer overflow while fast subscriber stays healthy.
	slowCh := make(chan sseEnvelope, 1)
	fastCh := make(chan sseEnvelope, 128)
	srv.mu.Lock()
	srv.subs[slowCh] = struct{}{}
	srv.subs[fastCh] = struct{}{}
	srv.mu.Unlock()
	srv.broadcastJSON("event", stored)
	srv.broadcastJSON("event", stored) // overflows slowCh (cap 1) -> closes & evicts slowCh
	if _, open := <-slowCh; !open {
		t.Fatalf("expected first buffered item before close")
	}
	if _, open := <-slowCh; open {
		t.Fatalf("expected slow subscriber channel to be closed on overflow")
	}
	if len(fastCh) != 2 {
		t.Fatalf("expected fast subscriber to receive both events, got %d", len(fastCh))
	}
	srv.mu.Lock()
	delete(srv.subs, fastCh)
	srv.mu.Unlock()

	// MG-041: Client concurrent PublishEvent + CloseWithTimeout never panics and falls back on HTTP failure.
	badHub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer badHub.Close()
	fbStore, _ := audit.NewStore(filepath.Join(tmp, "fallback.jsonl"))
	cli := NewClientWithFallback(badHub.URL, firstTok, fbStore)
	for i := 0; i < 10; i++ {
		cli.PublishEvent(audit.Event{Server: "fb", Action: "ALLOWED"})
	}
	cli.CloseWithTimeout(500 * time.Millisecond)
	cli.PublishEvent(audit.Event{Server: "after-close", Action: "ALLOWED"}) // must not panic!
	if cli.Stats().HTTPErrors == 0 && cli.Stats().DroppedEvents == 0 {
		t.Fatalf("expected HTTP error or drop counters incremented")
	}
	if len(fbStore.Recent(0)) == 0 {
		t.Fatalf("expected failed Hub events to fall back to local audit store")
	}
}
