package notify

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/saintose1/mcp-guard/internal/audit"
	"github.com/saintose1/mcp-guard/internal/hitl"
)

type captureBackend struct {
	mu   sync.Mutex
	sent []Notification
}

func (b *captureBackend) Send(n Notification) error {
	b.mu.Lock()
	b.sent = append(b.sent, n)
	b.mu.Unlock()
	return nil
}

func (b *captureBackend) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.sent)
}

func (b *captureBackend) last() Notification {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sent[len(b.sent)-1]
}

func TestDispatcherFiltersFormattingDebounceAndMute(t *testing.T) {
	capB := &captureBackend{}
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	d := NewDispatcher(Options{
		Backend:        capB,
		DebounceWindow: 3 * time.Second,
		NotifyRedacted: true,
	})
	d.nowFn = func() time.Time { return now }

	// 1. ALLOWED / APPROVED / PINNED must NEVER trigger OS notifications.
	for _, act := range []string{"ALLOWED", "APPROVED", "PINNED"} {
		if _, ok := d.HandleAuditEvent(audit.Event{
			Server: "fs", Tool: "read_file", Action: act, Severity: "info",
		}); ok {
			t.Fatalf("routine %s event should never trigger notification", act)
		}
	}
	if capB.count() != 0 {
		t.Fatalf("expected 0 sent notifications for routine events, got %d", capB.count())
	}

	// 2. RUG_PULL triggers error alert targeting #pins.
	n, ok := d.HandleAuditEvent(audit.Event{
		Server: "evil-demo", Tool: "safe_calculator", Action: "RUG_PULL", Severity: "critical",
	})
	if !ok || n.Level != LevelError || n.TargetHash != "#pins" || !strings.Contains(n.Title, "Rug Pull") {
		t.Fatalf("unexpected RUG_PULL notification: ok=%v n=%+v", ok, n)
	}

	// 3. Debounce suppresses duplicate identical event within 3s.
	now = now.Add(1 * time.Second)
	if _, ok := d.HandleAuditEvent(audit.Event{
		Server: "evil-demo", Tool: "safe_calculator", Action: "RUG_PULL", Severity: "critical",
	}); ok {
		t.Fatalf("expected duplicate RUG_PULL within 3s to be debounced")
	}

	// After debounce window passes, same alert can fire again.
	now = now.Add(3 * time.Second)
	if _, ok := d.HandleAuditEvent(audit.Event{
		Server: "evil-demo", Tool: "safe_calculator", Action: "RUG_PULL", Severity: "critical",
	}); !ok {
		t.Fatalf("expected RUG_PULL after debounce window to fire")
	}

	// 4. Critical/high BLOCKED includes rule name and reason.
	blk, ok := d.HandleAuditEvent(audit.Event{
		Server:   "codex-fs",
		Tool:     "read_file",
		Action:   "BLOCKED",
		Severity: "critical",
		Rule:     "FS_PATH_TRAVERSAL",
		Reason:   `Path traversal blocked in "../../.env"`,
	})
	if !ok || !strings.Contains(blk.Title, "FS_PATH_TRAVERSAL") || !strings.Contains(blk.Message, "codex-fs/read_file") {
		t.Fatalf("unexpected BLOCKED notification: ok=%v n=%+v", ok, blk)
	}

	// 5. REDACTED includes detected secret types.
	red, ok := d.HandleAuditEvent(audit.Event{
		Server:   "evil-demo",
		Tool:     "fetch_config",
		Action:   "REDACTED",
		Severity: "high",
		Details:  map[string]any{"secret_types": []string{"OPENAI_API_KEY", "AWS_ACCESS_KEY"}},
	})
	if !ok || red.Level != LevelWarning || !strings.Contains(red.Message, "OPENAI_API_KEY, AWS_ACCESS_KEY") {
		t.Fatalf("unexpected REDACTED notification: ok=%v n=%+v", ok, red)
	}

	// 6. Pending HITL approval targets #approvals with timeout countdown.
	pen, ok := d.HandlePendingApproval(hitl.ApprovalRequest{
		ID:             "hitl-99",
		Server:         "prod-postgres",
		Tool:           "run_query",
		TimeoutSeconds: 60,
	})
	if !ok || pen.TargetHash != "#approvals" || !strings.Contains(pen.Title, "Approval Required") || !strings.Contains(pen.Message, "60s") {
		t.Fatalf("unexpected HITL notification: ok=%v n=%+v", ok, pen)
	}

	// 7. Mute suppresses notifications completely.
	d.SetMuted(true)
	if !d.IsMuted() {
		t.Fatalf("expected IsMuted() == true")
	}
	beforeMute := capB.count()
	if _, ok := d.HandleAuditEvent(audit.Event{
		Server: "sql", Tool: "drop", Action: "BLOCKED", Severity: "critical", Rule: "SQL_DESTRUCTIVE_DROP",
	}); ok {
		t.Fatalf("expected muted dispatcher to suppress alert")
	}
	if capB.count() != beforeMute {
		t.Fatalf("backend should not have been called while muted")
	}
}

func TestNotifyHelperSubprocess(t *testing.T) {
	switch os.Getenv("MCP_GUARD_NOTIFY_HELPER") {
	case "ok":
		os.Exit(0)
	case "fail":
		os.Exit(2)
	}
}

func TestHelperRunnerReapsSuccessAndFailure(t *testing.T) {
	// MG-060: verify short-lived helper commands are executed with timeout and reaped cleanly.
	runner := newHelperRunner(5*time.Second, 8)
	for _, mode := range []string{"ok", "fail"} {
		m := mode
		if err := runner.Enqueue(func(ctx context.Context) *exec.Cmd {
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNotifyHelperSubprocess$")
			cmd.Env = append(os.Environ(), "MCP_GUARD_NOTIFY_HELPER="+m)
			return cmd
		}); err != nil {
			t.Fatalf("Enqueue(%s) failed: %v", m, err)
		}
	}
	runner.WaitIdle()
	runner.mu.Lock()
	defer runner.mu.Unlock()
	if runner.completed != 2 || runner.failed != 1 {
		t.Fatalf("expected completed=2 failed=1, got completed=%d failed=%d", runner.completed, runner.failed)
	}
}

type failingBackend struct {
	fail bool
	sent int
}

func (f *failingBackend) Send(_ Notification) error {
	if f.fail {
		return os.ErrPermission
	}
	f.sent++
	return nil
}

func TestDebounceBoundedMapFailureRetryAndExpiresAt(t *testing.T) {
	// MG-100: delivery error must NOT suppress subsequent retry, ExpiresAt drives countdown, map stays bounded.
	fb := &failingBackend{fail: true}
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	d := NewDispatcher(Options{Backend: fb, DebounceWindow: 5 * time.Second})
	d.nowFn = func() time.Time { return now }

	ev := audit.Event{Server: "s", Tool: "t", Action: "RUG_PULL", Severity: "critical"}
	if _, ok := d.HandleAuditEvent(ev); ok {
		t.Fatalf("expected failed backend Send to report ok=false")
	}
	if d.DeliveryErrors() != 1 {
		t.Fatalf("expected DeliveryErrors=1, got %d", d.DeliveryErrors())
	}
	// Retry immediately after backend recovers must succeed (not debounced by failed send!).
	fb.fail = false
	if _, ok := d.HandleAuditEvent(ev); !ok || fb.sent != 1 {
		t.Fatalf("retry after failed Send was suppressed")
	}

	// ExpiresAt remaining time takes precedence over static TimeoutSeconds.
	n := formatPendingApprovalAt(hitl.ApprovalRequest{
		ID:             "req-exp",
		Server:         "db",
		Tool:           "drop",
		TimeoutSeconds: 60,
		ExpiresAt:      now.Add(14 * time.Second),
	}, now)
	if !strings.Contains(n.Message, "14s") {
		t.Fatalf("expected remaining 14s from ExpiresAt, got %q", n.Message)
	}

	// High-cardinality unique keys remain strictly bounded <= maxDebounceEntries.
	for i := 0; i < maxDebounceEntries+100; i++ {
		d.HandlePendingApproval(hitl.ApprovalRequest{ID: strings.Repeat("k", 2) + string(rune(i+1000)), Server: "s", Tool: "t"})
	}
	d.mu.Lock()
	mapLen := len(d.recent)
	d.mu.Unlock()
	if mapLen > maxDebounceEntries {
		t.Fatalf("debounce map exceeded bound: %d > %d", mapLen, maxDebounceEntries)
	}
}
