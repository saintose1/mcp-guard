package hitl

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// DecisionType represents the outcome of a Human-in-the-Loop approval prompt.
type DecisionType string

const (
	DecisionAllowOnce    DecisionType = "allow_once"
	DecisionAllowSession DecisionType = "allow_session"
	DecisionDeny         DecisionType = "deny"
	DecisionTimeout      DecisionType = "timeout"
)

// ApprovalRequest describes a paused MCP operation awaiting operator review.
type ApprovalRequest struct {
	ID             string    `json:"id"`
	Server         string    `json:"server"`
	Method         string    `json:"method"`
	Tool           string    `json:"tool,omitempty"`
	ResourceURI    string    `json:"resource_uri,omitempty"`
	Arguments      string    `json:"arguments,omitempty"`
	RiskLevel      string    `json:"risk_level"` // medium | high | critical
	Rule           string    `json:"rule"`
	Reason         string    `json:"reason"`
	TimeoutSeconds int       `json:"timeout_seconds"`
	CreatedAt      time.Time `json:"created_at"`
	ExpiresAt      time.Time `json:"expires_at"`
}

// ApprovalResponse represents the operator's decision or fail-closed timeout.
type ApprovalResponse struct {
	ID       string       `json:"id"`
	Decision DecisionType `json:"decision"`
	Reason   string       `json:"reason,omitempty"`
}

// Approver is implemented by both the in-process HITL Manager and the Hub HTTP client.
type Approver interface {
	RequestApproval(ctx context.Context, req ApprovalRequest) (ApprovalResponse, error)
}

type pendingItem struct {
	req ApprovalRequest
	ch  chan ApprovalResponse
}

// Manager coordinates pending HITL approvals, session allowlists, and fail-closed timeouts.
type Manager struct {
	mu             sync.Mutex
	defaultTimeout time.Duration
	pending        map[string]*pendingItem
	sessionAllowed map[string]bool
	onUpdate       func(pending []ApprovalRequest)
}

// NewManager creates an in-process HITL approval manager.
func NewManager(defaultTimeout time.Duration) *Manager {
	if defaultTimeout <= 0 {
		defaultTimeout = 60 * time.Second
	}
	return &Manager{
		defaultTimeout: defaultTimeout,
		pending:        make(map[string]*pendingItem),
		sessionAllowed: make(map[string]bool),
	}
}

// SetUpdateCallback registers a callback fired whenever the pending queue changes.
func (m *Manager) SetUpdateCallback(fn func(pending []ApprovalRequest)) {
	m.mu.Lock()
	m.onUpdate = fn
	m.mu.Unlock()
}

func sessionKey(server, tool, method string) string {
	target := tool
	if target == "" {
		target = method
	}
	return server + "::" + target
}

// RequestApproval pauses execution until an operator resolves the request or the timeout expires.
// Timeouts and context cancellations are strictly fail-closed (DecisionTimeout / Deny).
func (m *Manager) RequestApproval(ctx context.Context, req ApprovalRequest) (ApprovalResponse, error) {
	if req.ID == "" {
		req.ID = newApprovalID()
	}
	timeout := m.defaultTimeout
	if req.TimeoutSeconds > 0 {
		timeout = time.Duration(req.TimeoutSeconds) * time.Second
	} else {
		req.TimeoutSeconds = int(timeout.Seconds())
	}

	now := time.Now().UTC()
	req.CreatedAt = now
	req.ExpiresAt = now.Add(timeout)

	sKey := sessionKey(req.Server, req.Tool, req.Method)

	m.mu.Lock()
	if m.sessionAllowed[sKey] {
		m.mu.Unlock()
		return ApprovalResponse{
			ID:       req.ID,
			Decision: DecisionAllowSession,
			Reason:   "Previously approved for this session",
		}, nil
	}
	item := &pendingItem{
		req: req,
		ch:  make(chan ApprovalResponse, 1),
	}
	m.pending[req.ID] = item
	cb := m.onUpdate
	snapshot := m.listPendingLocked()
	m.mu.Unlock()

	if cb != nil {
		cb(snapshot)
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case resp := <-item.ch:
		return resp, nil
	case <-timer.C:
		m.removePending(req.ID)
		return ApprovalResponse{
			ID:       req.ID,
			Decision: DecisionTimeout,
			Reason:   fmt.Sprintf("HITL approval timed out after %ds (fail-closed deny)", int(timeout.Seconds())),
		}, nil
	case <-ctx.Done():
		m.removePending(req.ID)
		return ApprovalResponse{
			ID:       req.ID,
			Decision: DecisionDeny,
			Reason:   "HITL approval cancelled (fail-closed deny)",
		}, ctx.Err()
	}
}

// Resolve delivers an operator decision to a waiting approval request.
func (m *Manager) Resolve(id string, decision DecisionType, reason string) error {
	switch decision {
	case DecisionAllowOnce, DecisionAllowSession, DecisionDeny:
	default:
		return fmt.Errorf("invalid HITL decision %q", decision)
	}

	m.mu.Lock()
	item, exists := m.pending[id]
	if !exists {
		m.mu.Unlock()
		return errors.New("approval request not found or already resolved")
	}
	delete(m.pending, id)
	if decision == DecisionAllowSession {
		m.sessionAllowed[sessionKey(item.req.Server, item.req.Tool, item.req.Method)] = true
	}
	cb := m.onUpdate
	snapshot := m.listPendingLocked()
	m.mu.Unlock()

	if reason == "" {
		switch decision {
		case DecisionAllowOnce:
			reason = "Approved once by operator"
		case DecisionAllowSession:
			reason = "Approved for session by operator"
		case DecisionDeny:
			reason = "Denied by operator"
		}
	}

	select {
	case item.ch <- ApprovalResponse{
		ID:       id,
		Decision: decision,
		Reason:   reason,
	}:
	default:
	}

	if cb != nil {
		cb(snapshot)
	}
	return nil
}

// ListPending returns all currently awaiting HITL approval requests sorted by creation time.
func (m *Manager) ListPending() []ApprovalRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listPendingLocked()
}

func (m *Manager) listPendingLocked() []ApprovalRequest {
	out := make([]ApprovalRequest, 0, len(m.pending))
	for _, item := range m.pending {
		out = append(out, item.req)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

func (m *Manager) removePending(id string) {
	m.mu.Lock()
	_, exists := m.pending[id]
	if exists {
		delete(m.pending, id)
	}
	cb := m.onUpdate
	snapshot := m.listPendingLocked()
	m.mu.Unlock()

	if exists && cb != nil {
		cb(snapshot)
	}
}

func newApprovalID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("hitl_%d_%s", time.Now().UTC().UnixMilli(), hex.EncodeToString(b[:]))
}
