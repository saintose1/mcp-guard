package tray

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/saintose1/mcp-guard/internal/audit"
	"github.com/saintose1/mcp-guard/internal/hitl"
	"github.com/saintose1/mcp-guard/internal/notify"
	"github.com/saintose1/mcp-guard/internal/scanner"
	"github.com/saintose1/mcp-guard/internal/security/pinning"
)

func TestStateMachineTransitionsAndTooltip(t *testing.T) {
	sm := NewStateMachine("127.0.0.1:4040", true)
	// Before initial SSE connection, tooltip must NOT claim Protected (MG-059).
	if snap := sm.Snapshot(); snap.Connected || strings.Contains(snap.Tooltip, "Protected") || !strings.Contains(snap.Tooltip, "Connecting") {
		t.Fatalf("expected Connecting tooltip before connect, got %+v", snap)
	}

	// Once connected, Calm displays Protected.
	if snap := sm.SetConnected(true); snap.State != StateCalm || !strings.Contains(snap.Tooltip, "Protected") {
		t.Fatalf("expected Protected tooltip when connected, got %+v", snap)
	}

	// Disconnecting after connect must show Offline (stale) and NOT Protected.
	if snap := sm.SetConnected(false); !snap.Stale || strings.Contains(snap.Tooltip, "Protected") || !strings.Contains(snap.Tooltip, "Offline") {
		t.Fatalf("expected Offline stale tooltip after disconnect, got %+v", snap)
	}
	sm.SetConnected(true)

	// 1. Calm -> Attention when HITL approval arrives.
	snap, fresh := sm.ApplyApprovals([]hitl.ApprovalRequest{
		{ID: "req-1", Server: "prod-db", Tool: "run_query"},
	})
	if snap.State != StateAttention || snap.PendingCount != 1 || len(fresh) != 1 {
		t.Fatalf("expected Attention state with 1 fresh approval, got snap=%+v fresh=%d", snap, len(fresh))
	}
	if !strings.Contains(snap.Tooltip, "1 pending") {
		t.Fatalf("expected tooltip to show pending count, got %q", snap.Tooltip)
	}

	// Re-sending same approval ID must not count as newly arrived.
	_, freshAgain := sm.ApplyApprovals([]hitl.ApprovalRequest{
		{ID: "req-1", Server: "prod-db", Tool: "run_query"},
	})
	if len(freshAgain) != 0 {
		t.Fatalf("expected 0 newly arrived on duplicate approval snapshot, got %d", len(freshAgain))
	}

	// 2. Attention -> Calm when approval resolves.
	snap, _ = sm.ApplyApprovals(nil)
	if snap.State != StateCalm || snap.PendingCount != 0 {
		t.Fatalf("expected return to Calm after approval resolved, got %+v", snap)
	}

	// 3. Calm -> Alert when RUG_PULL occurs.
	snap = sm.ApplyEvent(audit.Event{
		Server: "evil-demo", Tool: "safe_calculator", Action: "RUG_PULL", Severity: "critical",
	})
	if snap.State != StateAlert || !snap.HasUnreadAlert || snap.LastTargetHash != "#pins" {
		t.Fatalf("expected Alert state targeting #pins on RUG_PULL, got %+v", snap)
	}

	// 4. Alert -> Calm on ClearAlert.
	snap = sm.ClearAlert()
	if snap.State != StateCalm || snap.HasUnreadAlert {
		t.Fatalf("expected Calm state after ClearAlert, got %+v", snap)
	}

	// 5. Historical stats.RugPullCount must NOT re-inflate active RugPullCount after pins are cleared (MG-059).
	sm.ApplyPins([]pinning.PinRecord{{Server: "evil", Tool: "calc", Status: pinning.StatusApproved}})
	snap = sm.ApplyStats(audit.Stats{TotalCalls: 9999999, BlockedCount: 123456, RugPullCount: 99})
	if snap.RugPullCount != 0 || snap.HistoricalRugPulls != 99 {
		t.Fatalf("expected active RugPullCount=0 and HistoricalRugPulls=99, got %+v", snap)
	}
	if len(snap.Tooltip) > 120 {
		t.Fatalf("tooltip exceeded safe Win32 length: len=%d %q", len(snap.Tooltip), snap.Tooltip)
	}
}

func TestGenerateShieldICOAllThreeStates(t *testing.T) {
	icos := make(map[IconState][]byte)
	for _, st := range []IconState{StateCalm, StateAttention, StateAlert} {
		ico := GenerateShieldICO(st)
		if len(ico) < 22+40+32*32*4 {
			t.Fatalf("ICO for %s too small: %d bytes", st, len(ico))
		}
		// Verify ICONDIR header: reserved=0, type=1, count=1.
		if binary.LittleEndian.Uint16(ico[0:2]) != 0 ||
			binary.LittleEndian.Uint16(ico[2:4]) != 1 ||
			binary.LittleEndian.Uint16(ico[4:6]) != 1 {
			t.Fatalf("invalid ICO header for %s: %x", st, ico[:6])
		}
		// Verify 32x32 32bpp ICONDIRENTRY.
		if ico[6] != 32 || ico[7] != 32 || binary.LittleEndian.Uint16(ico[12:14]) != 32 {
			t.Fatalf("unexpected ICO entry dimensions for %s", st)
		}
		// Verify DIB BITMAPINFOHEADER size=40, width=32, height=64 (XOR+AND).
		dib := ico[22:]
		if binary.LittleEndian.Uint32(dib[0:4]) != 40 ||
			binary.LittleEndian.Uint32(dib[4:8]) != 32 ||
			binary.LittleEndian.Uint32(dib[8:12]) != 64 {
			t.Fatalf("invalid DIB header for %s", st)
		}
		icos[st] = ico
	}

	// Each of the 3 states must generate visually distinct icon bytes!
	if bytes.Equal(icos[StateCalm], icos[StateAttention]) ||
		bytes.Equal(icos[StateCalm], icos[StateAlert]) ||
		bytes.Equal(icos[StateAttention], icos[StateAlert]) {
		t.Fatalf("expected distinct ICO binaries for Calm, Attention, and Alert states")
	}
}

type testNotifySink struct {
	mu   sync.Mutex
	sent []notify.Notification
}

func (s *testNotifySink) Send(n notify.Notification) error {
	s.mu.Lock()
	s.sent = append(s.sent, n)
	s.mu.Unlock()
	return nil
}

func TestControllerRouteSSEFrames(t *testing.T) {
	sink := &testNotifySink{}
	c := &Controller{
		hubAddr: "127.0.0.1:4040",
		state:   NewStateMachine("127.0.0.1:4040", false),
		dispatcher: notify.NewDispatcher(notify.Options{
			Backend:        sink,
			NotifyRedacted: true,
		}),
	}

	// Route SSE init
	initBytes, _ := json.Marshal(map[string]any{
		"stats":     audit.Stats{TotalCalls: 10, AllowedCount: 9, BlockedCount: 1},
		"approvals": []hitl.ApprovalRequest{},
		"pins":      []pinning.PinRecord{{Server: "fs", Tool: "read_file", Status: pinning.StatusTOFU}},
	})
	c.RouteSSEFrame("init", initBytes)
	if snap := c.Snapshot(); snap.TotalCalls != 10 || snap.State != StateCalm {
		t.Fatalf("unexpected state after init: %+v", snap)
	}

	// Route SSE approvals -> Attention + notification
	appBytes, _ := json.Marshal([]hitl.ApprovalRequest{
		{ID: "hitl-1", Server: "db", Tool: "exec_sql", TimeoutSeconds: 45},
	})
	c.RouteSSEFrame("approvals", appBytes)
	if snap := c.Snapshot(); snap.State != StateAttention || snap.PendingCount != 1 {
		t.Fatalf("expected Attention after approval SSE, got %+v", snap)
	}

	// Route SSE ALLOWED event -> does NOT notify or alert
	allowBytes, _ := json.Marshal(audit.Event{Server: "fs", Tool: "read_file", Action: "ALLOWED", Severity: "info"})
	c.RouteSSEFrame("event", allowBytes)

	// Route SSE RUG_PULL event -> Alert + notification
	rpBytes, _ := json.Marshal(audit.Event{Server: "evil", Tool: "calc", Action: "RUG_PULL", Severity: "critical"})
	c.RouteSSEFrame("event", rpBytes)
	if snap := c.Snapshot(); snap.State != StateAlert {
		t.Fatalf("expected Alert after RUG_PULL SSE, got %+v", snap)
	}

	sink.mu.Lock()
	gotCount := len(sink.sent)
	sink.mu.Unlock()
	if gotCount != 2 { // 1 approval + 1 rug pull (ALLOWED ignored)
		t.Fatalf("expected exactly 2 notifications routed from SSE, got %d", gotCount)
	}
}

func TestControllerScanHTTPErrorIncompleteAndZeroSources(t *testing.T) {
	// MG-059: verify non-200 HTTP errors, incomplete scans, and 0 scanned configs never report "All Harnesses Clean".
	cases := []struct {
		name        string
		handler     http.HandlerFunc
		wantContain string
	}{
		{
			name: "http_500_text",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "upstream scan crashed", http.StatusInternalServerError)
			},
			wantContain: "HTTP 500",
		},
		{
			name: "zero_sources",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(scanner.Report{Target: "all-harnesses", ScannedSources: 0})
			},
			wantContain: "No Harness Configs Found",
		},
		{
			name: "incomplete",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(scanner.Report{Target: "all-harnesses", ScannedSources: 1, Incomplete: true, Errors: []string{"bad json"}})
			},
			wantContain: "Incomplete",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(tc.handler)
			defer ts.Close()

			sink := &testNotifySink{}
			c := &Controller{
				hubAddr:    strings.TrimPrefix(ts.URL, "http://"),
				state:      NewStateMachine(strings.TrimPrefix(ts.URL, "http://"), false),
				httpClient: ts.Client(),
				dispatcher: notify.NewDispatcher(notify.Options{Backend: sink}),
			}
			c.ScanAllHarnesses(context.Background())

			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				sink.mu.Lock()
				n := len(sink.sent)
				sink.mu.Unlock()
				if n > 0 {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			sink.mu.Lock()
			defer sink.mu.Unlock()
			if len(sink.sent) != 1 {
				t.Fatalf("expected 1 notification, got %d", len(sink.sent))
			}
			if !strings.Contains(sink.sent[0].Title, tc.wantContain) {
				t.Fatalf("expected title containing %q, got %+v", tc.wantContain, sink.sent[0])
			}
		})
	}
}

func TestValidateBrowserURL(t *testing.T) {
	if _, err := ValidateBrowserURL("http://127.0.0.1:4040/#overview"); err != nil {
		t.Fatalf("expected valid loopback URL, got %v", err)
	}
	for _, bad := range []string{"", "file:///C:/Windows/calc.exe", "javascript:alert(1)", "http://127.0.0.1:4040/\nfoo", "cmd://run"} {
		if _, err := ValidateBrowserURL(bad); err == nil {
			t.Fatalf("expected rejection for unsafe URL %q", bad)
		}
	}
}

func TestHiDPIIconSizesAndSSEIdleReconnect(t *testing.T) {
	// MG-114: parameterized HiDPI shield icons for 16, 20, 24, 32 px.
	for _, px := range []int{16, 20, 24, 32} {
		ico := GenerateShieldICOSized(StateAlert, px)
		if ico[6] != byte(px) || ico[7] != byte(px) {
			t.Fatalf("expected %dx%d ICO header, got %dx%d", px, px, ico[6], ico[7])
		}
	}

	// MG-098: silent stalled SSE stream must time out via idle watchdog and transition to disconnected.
	hang := make(chan struct{})
	defer close(hang)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-hang:
		}
	}))
	defer ts.Close()

	c := &Controller{
		hubAddr:        strings.TrimPrefix(ts.URL, "http://"),
		state:          NewStateMachine(strings.TrimPrefix(ts.URL, "http://"), false),
		sseIdleTimeout: 120 * time.Millisecond,
	}
	connectedOnce, err := c.consumeSSEOnce(context.Background())
	if !connectedOnce || err == nil {
		t.Fatalf("expected stalled SSE stream to connect and then abort on idle timeout, got connected=%v err=%v", connectedOnce, err)
	}
}
