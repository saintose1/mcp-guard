package notify

import (
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/saintose1/mcp-guard/internal/audit"
	"github.com/saintose1/mcp-guard/internal/hitl"
)

const maxDebounceEntries = 512

// Level classifies notification urgency.
type Level string

const (
	LevelInfo    Level = "info"
	LevelWarning Level = "warning"
	LevelError   Level = "error"
)

// Notification is a desktop alert generated from an MCP-Guard security event.
type Notification struct {
	Title      string
	Message    string
	Level      Level
	Key        string // Deduplication / debounce key
	TargetHash string // Dashboard view hash to open on click (e.g. "#approvals", "#pins")
}

// Backend delivers a Notification to the host operating system.
type Backend interface {
	Send(n Notification) error
}

// Dispatcher translates MCP-Guard audit and HITL events into debounced OS notifications.
type Dispatcher struct {
	mu             sync.Mutex
	backend        Backend
	muted          bool
	notifyRedacted bool
	debounce       time.Duration
	recent         map[string]time.Time
	lastPrune      time.Time
	deliveryErrors int64
	nowFn          func() time.Time
}

// Options configures a Dispatcher.
type Options struct {
	Backend        Backend
	DebounceWindow time.Duration
	NotifyRedacted bool
}

// NewDispatcher creates a thread-safe notification dispatcher with anti-spam debouncing.
func NewDispatcher(opts Options) *Dispatcher {
	debounce := opts.DebounceWindow
	if debounce <= 0 {
		debounce = 3 * time.Second
	}
	backend := opts.Backend
	if backend == nil {
		backend = newDefaultOSBackend()
	}
	return &Dispatcher{
		backend:        backend,
		notifyRedacted: opts.NotifyRedacted,
		debounce:       debounce,
		recent:         make(map[string]time.Time),
		nowFn:          time.Now,
	}
}

// SetBackend swaps the delivery backend (for instance, wiring the Win32 tray NIF_INFO backend).
func (d *Dispatcher) SetBackend(b Backend) {
	if b == nil {
		return
	}
	d.mu.Lock()
	d.backend = b
	d.mu.Unlock()
}

// SetMuted toggles silent mode.
func (d *Dispatcher) SetMuted(muted bool) {
	d.mu.Lock()
	d.muted = muted
	d.mu.Unlock()
}

// IsMuted reports whether notifications are currently muted.
func (d *Dispatcher) IsMuted() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.muted
}

// SendImmediate delivers an operator-initiated notification (such as a scan summary),
// bypassing event debouncing while respecting mute when honorMute is true.
func (d *Dispatcher) SendImmediate(n Notification, honorMute bool) error {
	d.mu.Lock()
	if honorMute && d.muted {
		d.mu.Unlock()
		return nil
	}
	backend := d.backend
	d.mu.Unlock()
	if backend == nil {
		return nil
	}
	return backend.Send(n)
}

// HandleAuditEvent evaluates an audit event and emits an OS notification when warranted.
// Routine ALLOWED/APPROVED/PINNED traffic never triggers notifications.
func (d *Dispatcher) HandleAuditEvent(ev audit.Event) (Notification, bool) {
	n, ok := FormatAuditEvent(ev, d.notifyRedacted)
	if !ok {
		return Notification{}, false
	}
	if !d.allowAndDispatch(n) {
		return Notification{}, false
	}
	return n, true
}

// DeliveryErrors returns the number of failed OS notification backend deliveries (MG-100).
func (d *Dispatcher) DeliveryErrors() int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.deliveryErrors
}

// HandlePendingApproval emits an OS notification for a paused HITL approval request.
func (d *Dispatcher) HandlePendingApproval(req hitl.ApprovalRequest) (Notification, bool) {
	n := formatPendingApprovalAt(req, d.nowFn())
	if !d.allowAndDispatch(n) {
		return Notification{}, false
	}
	return n, true
}

func (d *Dispatcher) allowAndDispatch(n Notification) bool {
	now := d.nowFn()
	d.mu.Lock()
	if d.muted {
		d.mu.Unlock()
		return false
	}
	if last, exists := d.recent[n.Key]; exists && now.Sub(last) < d.debounce {
		d.mu.Unlock()
		return false
	}
	backend := d.backend
	d.mu.Unlock()

	if backend != nil {
		if err := backend.Send(n); err != nil {
			// Do not record debounce timestamp on delivery failure so retries are not suppressed (MG-100).
			d.mu.Lock()
			d.deliveryErrors++
			d.mu.Unlock()
			return false
		}
	}

	d.mu.Lock()
	d.recent[n.Key] = now
	// Periodically prune expired keys and strictly bound map size under high-cardinality ID floods (MG-100).
	if len(d.recent) > maxDebounceEntries || (!d.lastPrune.IsZero() && now.Sub(d.lastPrune) >= d.debounce*2) {
		d.pruneDebounceLocked(now)
	} else if d.lastPrune.IsZero() {
		d.lastPrune = now
	}
	d.mu.Unlock()
	return true
}

func (d *Dispatcher) pruneDebounceLocked(now time.Time) {
	d.lastPrune = now
	for k, ts := range d.recent {
		if now.Sub(ts) >= d.debounce {
			delete(d.recent, k)
		}
	}
	for len(d.recent) > maxDebounceEntries {
		var oldestKey string
		var oldestTS time.Time
		for k, ts := range d.recent {
			if oldestKey == "" || ts.Before(oldestTS) {
				oldestKey = k
				oldestTS = ts
			}
		}
		if oldestKey == "" {
			break
		}
		delete(d.recent, oldestKey)
	}
}

// FormatAuditEvent converts a security-relevant audit event into a user-facing Notification.
// Returns (_, false) for routine allowed/pinned events that must never spam notifications.
func FormatAuditEvent(ev audit.Event, includeRedacted bool) (Notification, bool) {
	action := strings.ToUpper(strings.TrimSpace(ev.Action))
	target := formatTarget(ev.Server, ev.Tool, ev.ResourceURI, ev.Method)

	switch action {
	case "ALLOWED", "APPROVED", "PINNED", "PENDING", "":
		// ALLOWED never spams; PENDING is notified via HandlePendingApproval with timeout details.
		return Notification{}, false

	case "RUG_PULL":
		return Notification{
			Title:      "MCP-Guard: Supply-Chain Rug Pull Blocked",
			Message:    truncateMsg(fmt.Sprintf("%s mutated its definition and was quarantined.", target), 220),
			Level:      LevelError,
			Key:        fmt.Sprintf("rug_pull::%s::%s", ev.Server, ev.Tool),
			TargetHash: "#pins",
		}, true

	case "BLOCKED":
		sev := strings.ToLower(strings.TrimSpace(ev.Severity))
		if sev != "" && sev != "critical" && sev != "high" {
			return Notification{}, false
		}
		rule := ev.Rule
		if rule == "" {
			rule = strings.ToUpper(ev.Category)
		}
		if rule == "" {
			rule = "POLICY"
		}
		reason := strings.TrimSpace(ev.Reason)
		if reason == "" {
			reason = "Blocked by Zero-Trust security policy"
		}
		return Notification{
			Title:      truncateMsg(fmt.Sprintf("MCP-Guard: Threat Blocked (%s)", rule), 62),
			Message:    truncateMsg(fmt.Sprintf("%s: %s", target, reason), 220),
			Level:      LevelError,
			Key:        fmt.Sprintf("blocked::%s::%s::%s", ev.Server, ev.Tool, rule),
			TargetHash: "#traffic",
		}, true

	case "REDACTED":
		if !includeRedacted {
			return Notification{}, false
		}
		sev := strings.ToLower(strings.TrimSpace(ev.Severity))
		if sev != "" && sev != "critical" && sev != "high" {
			return Notification{}, false
		}
		types := extractSecretTypes(ev)
		msg := fmt.Sprintf("Redacted sensitive credentials in %s", target)
		if types != "" {
			msg = fmt.Sprintf("Redacted %s in %s", types, target)
		}
		return Notification{
			Title:      "MCP-Guard: Secret Redacted",
			Message:    truncateMsg(msg, 220),
			Level:      LevelWarning,
			Key:        fmt.Sprintf("redacted::%s::%s::%s", ev.Server, ev.Tool, types),
			TargetHash: "#traffic",
		}, true

	default:
		return Notification{}, false
	}
}

// FormatPendingApproval builds a high-priority HITL review notification.
func FormatPendingApproval(req hitl.ApprovalRequest) Notification {
	return formatPendingApprovalAt(req, time.Now())
}

func formatPendingApprovalAt(req hitl.ApprovalRequest, now time.Time) Notification {
	tool := req.Tool
	if tool == "" {
		tool = req.ResourceURI
	}
	if tool == "" {
		tool = req.Method
	}
	// Prefer actual remaining duration computed from ExpiresAt over static TimeoutSeconds (MG-100).
	var timeout int
	if !req.ExpiresAt.IsZero() {
		rem := int(req.ExpiresAt.Sub(now).Seconds())
		if rem < 0 {
			rem = 0
		}
		timeout = rem
	} else if req.TimeoutSeconds > 0 {
		timeout = req.TimeoutSeconds
	} else {
		timeout = 60
	}
	srv := req.Server
	if srv == "" {
		srv = "mcp-server"
	}
	key := "pending::" + req.ID
	if req.ID == "" {
		key = fmt.Sprintf("pending::%s::%s", srv, tool)
	}
	return Notification{
		Title:      "MCP-Guard: Approval Required",
		Message:    truncateMsg(fmt.Sprintf("%s -> %s wants to execute (expires in %ds). Click to review.", srv, tool, timeout), 220),
		Level:      LevelWarning,
		Key:        key,
		TargetHash: "#approvals",
	}
}

func formatTarget(server, tool, uri, method string) string {
	s := strings.TrimSpace(server)
	t := strings.TrimSpace(tool)
	if t == "" {
		t = strings.TrimSpace(uri)
	}
	if t == "" {
		t = strings.TrimSpace(method)
	}
	if s != "" && t != "" {
		return s + "/" + t
	}
	if t != "" {
		return t
	}
	if s != "" {
		return s
	}
	return "mcp-server"
}

func extractSecretTypes(ev audit.Event) string {
	if ev.Details == nil {
		return ""
	}
	raw, ok := ev.Details["secret_types"]
	if !ok {
		return ""
	}
	switch v := raw.(type) {
	case []string:
		return strings.Join(v, ", ")
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ", ")
	}
	return ""
}

// truncateMsg shortens notification text on whole UTF-8 rune boundaries so multi-byte
// characters and emoji are never split mid-sequence (MG-097).
func truncateMsg(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		end := 0
		for idx := range s {
			if idx > maxLen {
				break
			}
			end = idx
		}
		return s[:end]
	}
	limit := maxLen - 3
	end := 0
	for idx, r := range s {
		next := idx + utf8.RuneLen(r)
		if next > limit {
			break
		}
		end = next
	}
	return s[:end] + "..."
}
