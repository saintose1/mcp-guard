package hub

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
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

	// 5. Subscribe to SSE stream and verify live event delivery via Client!
	sseCtx, cancelSSE := context.WithCancel(context.Background())
	defer cancelSSE()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, baseURL+"/api/stream", nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("SSE connect failed: %v", err)
	}
	defer sseResp.Body.Close()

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

	// 8. Dashboard HTML serves with embedded token AND /static/seal.webp returns 200 OK.
	dashResp, err := http.Get(baseURL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer dashResp.Body.Close()
	var dashBuf bytes.Buffer
	_, _ = dashBuf.ReadFrom(dashResp.Body)
	if !strings.Contains(dashBuf.String(), tok) || !strings.Contains(dashBuf.String(), "MCP-Guard") {
		t.Fatalf("expected embedded dashboard HTML with injected session token")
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

	// 1. GET /api/harnesses returns all 6 harnesses.
	hResp, err := http.Get(baseURL + "/api/harnesses")
	if err != nil {
		t.Fatal(err)
	}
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
		tResp, err := http.Get(baseURL + "/api/telemetry?window=" + win)
		if err != nil {
			t.Fatal(err)
		}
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
	expJSON, err := http.Get(baseURL + "/api/audit/export?format=json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(expJSON.Header.Get("Content-Disposition"), "mcp-guard-audit.json") {
		t.Fatalf("missing attachment Content-Disposition on JSON export: %q", expJSON.Header.Get("Content-Disposition"))
	}
	var exportedEvents []audit.Event
	if err := json.NewDecoder(expJSON.Body).Decode(&exportedEvents); err != nil || len(exportedEvents) < 4 {
		t.Fatalf("invalid exported JSON: len=%d err=%v", len(exportedEvents), err)
	}
	expJSON.Body.Close()

	expCSV, err := http.Get(baseURL + "/api/audit/export?format=csv")
	if err != nil {
		t.Fatal(err)
	}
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
			Hash:     "aaaaaaaaaaaaaaaa",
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
