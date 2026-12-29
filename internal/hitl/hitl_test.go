package hitl

import (
	"context"
	"testing"
	"time"
)

func TestHITLTimeoutFailClosed(t *testing.T) {
	mgr := NewManager(1 * time.Second)
	start := time.Now()
	resp, err := mgr.RequestApproval(context.Background(), ApprovalRequest{
		Server:         "shell",
		Method:         "tools/call",
		Tool:           "run_shell",
		TimeoutSeconds: 1,
		RiskLevel:      "high",
		Reason:         "Requires operator review",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Decision != DecisionTimeout {
		t.Fatalf("expected DecisionTimeout (fail-closed), got %+v", resp)
	}
	if time.Since(start) < 900*time.Millisecond {
		t.Fatalf("timeout fired too early")
	}
	if len(mgr.ListPending()) != 0 {
		t.Fatalf("expected pending queue cleaned after timeout")
	}
}

func TestHITLAllowOnceAllowSessionAndDeny(t *testing.T) {
	mgr := NewManager(5 * time.Second)

	// 1. Allow Once -> resolves, next call STILL asks.
	done1 := make(chan ApprovalResponse, 1)
	go func() {
		r, _ := mgr.RequestApproval(context.Background(), ApprovalRequest{
			ID:     "req-once",
			Server: "git",
			Method: "tools/call",
			Tool:   "git_push",
		})
		done1 <- r
	}()

	waitForPending(t, mgr, "req-once")
	if err := mgr.Resolve("req-once", DecisionAllowOnce, ""); err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if r := <-done1; r.Decision != DecisionAllowOnce {
		t.Fatalf("expected allow_once, got %+v", r)
	}

	// 2. Allow for Session -> resolves AND subsequent call auto-approves immediately!
	done2 := make(chan ApprovalResponse, 1)
	go func() {
		r, _ := mgr.RequestApproval(context.Background(), ApprovalRequest{
			ID: "req-sess", ClientSessionID: "1234567890abcdef1234567890abcdef",
			Server: "git",
			Method: "tools/call",
			Tool:   "git_push",
		})
		done2 <- r
	}()

	waitForPending(t, mgr, "req-sess")
	if err := mgr.Resolve("req-sess", DecisionAllowSession, ""); err != nil {
		t.Fatalf("Resolve session failed: %v", err)
	}
	if r := <-done2; r.Decision != DecisionAllowSession {
		t.Fatalf("expected allow_session, got %+v", r)
	}

	// Immediate follow-up for same server/tool must succeed without waiting.
	r3, err := mgr.RequestApproval(context.Background(), ApprovalRequest{ClientSessionID: "1234567890abcdef1234567890abcdef",
		Server:         "git",
		Method:         "tools/call",
		Tool:           "git_push",
		TimeoutSeconds: 1,
	})
	if err != nil || r3.Decision != DecisionAllowSession {
		t.Fatalf("expected instant session approval, got %+v err=%v", r3, err)
	}

	// 3. Deny on a different tool.
	done4 := make(chan ApprovalResponse, 1)
	go func() {
		r, _ := mgr.RequestApproval(context.Background(), ApprovalRequest{
			ID:     "req-deny",
			Server: "db",
			Method: "tools/call",
			Tool:   "exec_sql",
		})
		done4 <- r
	}()
	waitForPending(t, mgr, "req-deny")
	if err := mgr.Resolve("req-deny", DecisionDeny, "Not authorized"); err != nil {
		t.Fatal(err)
	}
	if r := <-done4; r.Decision != DecisionDeny || r.Reason != "Not authorized" {
		t.Fatalf("expected deny with custom reason, got %+v", r)
	}
}

func waitForPending(t *testing.T, mgr *Manager, id string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, p := range mgr.ListPending() {
			if p.ID == id {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for pending approval %s", id)
}

func TestNoAnonymousSession(t *testing.T) {
	m := NewManager(time.Second)
	m.SetUpdateCallback(func(p []ApprovalRequest) {
		if len(p) > 0 {
			if err := m.Resolve(p[0].ID, DecisionAllowSession, ""); err != nil {
				t.Error(err)
			}
		}
	})
	for _, uri := range []string{"file:///a", "file:///b"} {
		r, err := m.RequestApproval(context.Background(), ApprovalRequest{Server: "s", Method: "resources/read", ResourceURI: uri})
		if err != nil || r.Decision != DecisionAllowOnce {
			t.Errorf("anonymous grant: %v %v", r, err)
		}
	}
}

func TestSessionScopeAndExpiry(t *testing.T) {
	m := NewManager(time.Second)
	prompts := 0
	m.SetUpdateCallback(func(p []ApprovalRequest) {
		if len(p) > 0 {
			if p[0].ClientSessionID != "" {
				t.Error("session ID leaked to observers")
			}
			prompts++
			if err := m.Resolve(p[0].ID, DecisionAllowSession, ""); err != nil {
				t.Error(err)
			}
		}
	})
	r := ApprovalRequest{Server: "s", ClientSessionID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Method: "tools/call", Tool: "tool", RiskLevel: "low", Rule: "r"}
	ask := func(want int) {
		t.Helper()
		resp, err := m.RequestApproval(context.Background(), r)
		if err != nil || resp.Decision != DecisionAllowSession || prompts != want {
			t.Fatalf("prompts=%d want %d %v", prompts, want, err)
		}
	}
	ask(1)
	ask(1)
	r.ClientSessionID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	ask(2)
	r.RiskLevel = "critical"
	ask(3)
	r.Rule = "changed"
	ask(4)
	r.Method = "resources/read"
	r.Tool = ""
	r.ResourceURI = "file:///a"
	ask(5)
	r.ResourceURI = "file:///b"
	ask(6)
	key, _ := r.sessionKey()
	m.sessionAllowed[key] = time.Now().Add(-time.Second)
	ask(7)
}

// MG-037: Expired or cancelled approvals cannot receive late Resolve or leak session grants.
func TestApprovalLinearizationExpiryAndCancel(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	m := NewManager(2 * time.Second)
	m.nowFn = func() time.Time { return now }

	entered := make(chan struct{})
	release := make(chan struct{})
	m.SetUpdateCallback(func(p []ApprovalRequest) {
		if len(p) > 0 && p[0].ID == "exp-1" {
			select {
			case <-entered:
			default:
				close(entered)
				<-release
			}
		}
	})

	req := ApprovalRequest{
		ID:              "exp-1",
		ClientSessionID: "11111111111111111111111111111111",
		Server:          "ops",
		Method:          "tools/call",
		Tool:            "deploy",
		TimeoutSeconds:  2,
	}
	resCh := make(chan ApprovalResponse, 1)
	go func() {
		resp, _ := m.RequestApproval(context.Background(), req)
		resCh <- resp
	}()

	<-entered
	// Advance fake clock past deadline while callback is still running, then try Resolve(AllowSession).
	now = now.Add(5 * time.Second)
	resolveErr := m.Resolve("exp-1", DecisionAllowSession, "")
	close(release)

	if resolveErr == nil {
		t.Fatalf("expected Resolve on expired approval to fail")
	}
	resp := <-resCh
	if resp.Decision != DecisionTimeout {
		t.Fatalf("expected DecisionTimeout, got %+v", resp)
	}
	// Verify NO leaked session grant was recorded.
	if len(m.sessionAllowed) != 0 {
		t.Fatalf("expired Resolve leaked session grant: %+v", m.sessionAllowed)
	}
	if len(m.ListPending()) != 0 {
		t.Fatalf("pending queue not empty after expiry")
	}
}

// MG-038: Duplicate approval IDs are rejected without overwriting active waiters; queue caps enforced.
func TestApprovalDuplicateIDAndQueueLimits(t *testing.T) {
	m := NewManager(5 * time.Second)
	m.SetLimits(2, 2)

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	done1 := make(chan ApprovalResponse, 1)
	go func() {
		r, _ := m.RequestApproval(ctx1, ApprovalRequest{ID: "dup-id", Server: "s", Method: "tools/call", Tool: "t1"})
		done1 <- r
	}()
	waitForPending(t, m, "dup-id")

	// Duplicate ID must fail with ErrDuplicateID without replacing first waiter.
	if _, err := m.RequestApproval(context.Background(), ApprovalRequest{ID: "dup-id", Server: "s", Method: "tools/call", Tool: "t2"}); err != ErrDuplicateID {
		t.Fatalf("expected ErrDuplicateID, got %v", err)
	}

	// Second distinct ID fills queue to cap=2.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	done2 := make(chan ApprovalResponse, 1)
	go func() {
		r, _ := m.RequestApproval(ctx2, ApprovalRequest{ID: "ok-2", Server: "s", Method: "tools/call", Tool: "t2"})
		done2 <- r
	}()
	waitForPending(t, m, "ok-2")

	// Third request must be rejected with ErrQueueFull.
	if _, err := m.RequestApproval(context.Background(), ApprovalRequest{ID: "overflow-3", Server: "s", Method: "tools/call", Tool: "t3"}); err != ErrQueueFull {
		t.Fatalf("expected ErrQueueFull, got %v", err)
	}

	// Resolve first request to verify original waiter was intact.
	if err := m.Resolve("dup-id", DecisionAllowOnce, ""); err != nil {
		t.Fatalf("Resolve original waiter failed: %v", err)
	}
	if r := <-done1; r.Decision != DecisionAllowOnce {
		t.Fatalf("expected allow_once on original waiter, got %+v", r)
	}
	cancel2()
	<-done2
}
