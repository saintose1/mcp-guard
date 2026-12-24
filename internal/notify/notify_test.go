package notify

import (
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
