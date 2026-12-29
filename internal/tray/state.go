package tray

import (
	"fmt"
	"strings"
	"sync"

	"github.com/saintose1/mcp-guard/internal/audit"
	"github.com/saintose1/mcp-guard/internal/hitl"
	"github.com/saintose1/mcp-guard/internal/security/pinning"
)

// IconState represents the visual state of the MCP-Guard system tray shield icon.
type IconState int

const (
	StateCalm IconState = iota
	StateAttention
	StateAlert
)

// String returns a human-readable state name.
func (s IconState) String() string {
	switch s {
	case StateCalm:
		return "calm"
	case StateAttention:
		return "attention"
	case StateAlert:
		return "alert"
	default:
		return "unknown"
	}
}

// Snapshot is an immutable view of live tray state for rendering tooltips, icons, and menus.
type Snapshot struct {
	State              IconState
	TotalCalls         int
	BlockedCount       int
	RedactedCount      int
	PendingCount       int
	RugPullCount       int // Currently active rug-pull pins only (MG-059)
	HistoricalRugPulls int // Cumulative historical rug-pull audit events
	HasUnreadAlert     bool
	LastTargetHash     string
	HubAddr            string
	OwnedHub           bool
	Connected          bool
	EverConnected      bool
	Stale              bool
	Tooltip            string
}

// StateMachine tracks live Hub telemetry and transitions tray icon state cleanly:
//   - Calm (green shield): normal operation, no pending HITL approvals or unread alerts.
//   - Attention (amber shield): one or more HITL approval requests waiting in Pending gate.
//   - Alert (crimson shield): Rug Pull or critical/high threat blocked (cleared on console open or ClearAlert).
type StateMachine struct {
	mu       sync.Mutex
	snap     Snapshot
	seenReqs map[string]struct{}
}

// NewStateMachine initializes a tray state machine for hubAddr.
func NewStateMachine(hubAddr string, ownedHub bool) *StateMachine {
	sm := &StateMachine{
		snap: Snapshot{
			State:          StateCalm,
			HubAddr:        hubAddr,
			OwnedHub:       ownedHub,
			LastTargetHash: "#overview",
		},
		seenReqs: make(map[string]struct{}),
	}
	sm.recomputeLocked()
	return sm
}

// Snapshot returns the current immutable state snapshot.
func (m *StateMachine) Snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snap
}

// SetConnected updates SSE stream connectivity status.
func (m *StateMachine) SetConnected(connected bool) Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.snap.Connected = connected
	if connected {
		m.snap.EverConnected = true
		m.snap.Stale = false
	} else if m.snap.EverConnected {
		m.snap.Stale = true
	}
	m.recomputeLocked()
	return m.snap
}

// ApplyInit hydrates initial state from the SSE `init` event without triggering spurious alerts.
func (m *StateMachine) ApplyInit(stats audit.Stats, approvals []hitl.ApprovalRequest, pins []pinning.PinRecord) Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.snap.Connected = true
	m.snap.EverConnected = true
	m.snap.Stale = false
	m.snap.TotalCalls = stats.TotalCalls
	m.snap.BlockedCount = stats.BlockedCount
	m.snap.RedactedCount = stats.RedactedCount
	m.snap.HistoricalRugPulls = stats.RugPullCount
	m.snap.PendingCount = len(approvals)

	rugPulls := 0
	for _, p := range pins {
		if p.Status == pinning.StatusRugPull {
			rugPulls++
		}
	}
	m.snap.RugPullCount = rugPulls
	// Replace seenReqs completely on SSE init so stale IDs across reconnects never accumulate (MG-098).
	m.seenReqs = make(map[string]struct{}, len(approvals))
	for _, a := range approvals {
		if a.ID != "" {
			m.seenReqs[a.ID] = struct{}{}
		}
	}
	if rugPulls > 0 {
		m.snap.HasUnreadAlert = true
		m.snap.LastTargetHash = "#pins"
	} else if len(approvals) > 0 {
		m.snap.LastTargetHash = "#approvals"
	}
	m.recomputeLocked()
	return m.snap
}

// ApplyStats updates aggregated counters from an SSE `stats` event without clobbering
// active rug-pull pin counts with historical event totals (MG-059).
func (m *StateMachine) ApplyStats(stats audit.Stats) Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.snap.TotalCalls = stats.TotalCalls
	m.snap.BlockedCount = stats.BlockedCount
	m.snap.RedactedCount = stats.RedactedCount
	m.snap.HistoricalRugPulls = stats.RugPullCount
	m.recomputeLocked()
	return m.snap
}

// ApplyPins updates Rug Pull count from an SSE `pins` event.
func (m *StateMachine) ApplyPins(pins []pinning.PinRecord) Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	rugPulls := 0
	for _, p := range pins {
		if p.Status == pinning.StatusRugPull {
			rugPulls++
		}
	}
	if rugPulls > m.snap.RugPullCount {
		m.snap.HasUnreadAlert = true
		m.snap.LastTargetHash = "#pins"
	}
	m.snap.RugPullCount = rugPulls
	m.recomputeLocked()
	return m.snap
}

// ApplyApprovals updates pending HITL count and returns newly arrived requests not yet seen.
func (m *StateMachine) ApplyApprovals(approvals []hitl.ApprovalRequest) (Snapshot, []hitl.ApprovalRequest) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var newlyArrived []hitl.ApprovalRequest
	activeIDs := make(map[string]struct{}, len(approvals))
	for _, req := range approvals {
		if req.ID != "" {
			activeIDs[req.ID] = struct{}{}
			if _, seen := m.seenReqs[req.ID]; !seen {
				m.seenReqs[req.ID] = struct{}{}
				newlyArrived = append(newlyArrived, req)
			}
		} else {
			newlyArrived = append(newlyArrived, req)
		}
	}
	// Clean resolved IDs from seen map.
	for id := range m.seenReqs {
		if _, active := activeIDs[id]; !active {
			delete(m.seenReqs, id)
		}
	}

	m.snap.PendingCount = len(approvals)
	if len(approvals) > 0 {
		m.snap.LastTargetHash = "#approvals"
	}
	m.recomputeLocked()
	return m.snap, newlyArrived
}

// ApplyEvent processes a live SSE `event` and raises Alert state on Rug Pulls or critical/high blocks.
func (m *StateMachine) ApplyEvent(ev audit.Event) Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()

	action := strings.ToUpper(strings.TrimSpace(ev.Action))
	sev := strings.ToLower(strings.TrimSpace(ev.Severity))

	switch action {
	case "RUG_PULL":
		m.snap.HasUnreadAlert = true
		m.snap.LastTargetHash = "#pins"
	case "BLOCKED":
		if sev == "" || sev == "critical" || sev == "high" {
			m.snap.HasUnreadAlert = true
			m.snap.LastTargetHash = "#traffic"
		}
	}
	m.recomputeLocked()
	return m.snap
}

// ClearAlert resets unread threat state back to Calm (or Attention if approvals are still pending).
func (m *StateMachine) ClearAlert() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.snap.HasUnreadAlert = false
	if m.snap.PendingCount > 0 {
		m.snap.LastTargetHash = "#approvals"
	} else {
		m.snap.LastTargetHash = "#overview"
	}
	m.recomputeLocked()
	return m.snap
}

func (m *StateMachine) recomputeLocked() {
	switch {
	case m.snap.HasUnreadAlert:
		m.snap.State = StateAlert
	case m.snap.PendingCount > 0 || !m.snap.Connected && m.snap.Stale:
		m.snap.State = StateAttention
	default:
		m.snap.State = StateCalm
	}
	m.snap.Tooltip = formatTooltip(m.snap)
}

func formatTooltip(s Snapshot) string {
	var statusLabel string
	switch {
	case !s.Connected && s.EverConnected:
		statusLabel = "Offline (stale)"
	case !s.Connected:
		statusLabel = "Connecting"
	case s.State == StateAlert:
		statusLabel = "Alert"
	case s.State == StateAttention:
		statusLabel = "Pending Gate"
	default:
		statusLabel = "Protected"
	}

	var details []string
	details = append(details, fmt.Sprintf("%d calls", s.TotalCalls))
	if s.BlockedCount > 0 {
		details = append(details, fmt.Sprintf("%d blocked", s.BlockedCount))
	}
	if s.PendingCount > 0 {
		details = append(details, fmt.Sprintf("%d pending", s.PendingCount))
	}
	if s.RugPullCount > 0 {
		details = append(details, fmt.Sprintf("%d rug pull", s.RugPullCount))
	}

	tip := fmt.Sprintf("MCP-Guard • %s (%s)", statusLabel, strings.Join(details, ", "))
	// Win32 NOTIFYICONDATAW.szTip supports at most 127 UTF-16 code units + NUL.
	if len(tip) > 120 {
		tip = tip[:117] + "..."
	}
	return tip
}
