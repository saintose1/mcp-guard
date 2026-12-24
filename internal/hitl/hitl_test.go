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
			ID:     "req-sess",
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
	r3, err := mgr.RequestApproval(context.Background(), ApprovalRequest{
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
