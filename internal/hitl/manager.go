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

const (
	// DefaultMaxPendingGlobal bounds total concurrent waiting approvals (MG-038).
	DefaultMaxPendingGlobal = 256
	// DefaultMaxPendingPerClient bounds concurrent waiting approvals per client session (MG-038).
	DefaultMaxPendingPerClient = 32
	// DefaultMaxTimeout caps operator wait durations so requests cannot stall indefinitely (MG-038).
	DefaultMaxTimeout = 10 * time.Minute

	sessionTTL = 15 * time.Minute
)

var (
	// ErrDuplicateID is returned when an explicit approval ID is already active in the pending queue.
	ErrDuplicateID = errors.New("approval request ID already pending")
	// ErrQueueFull is returned when global or per-client pending approval limits are reached.
	ErrQueueFull = errors.New("approval queue full")
	// ErrExpired is returned when Resolve targets a request whose deadline has already elapsed.
	ErrExpired = errors.New("approval request expired")
)

// ApprovalRequest describes a paused MCP operation awaiting operator review.
type ApprovalRequest struct {
	ID                 string    `json:"id"`
	ClientSessionID    string    `json:"client_session_id,omitempty"`
	ResourceDigest     string    `json:"resource_digest,omitempty"`
	ArgumentsDigest    string    `json:"arguments_digest,omitempty"`
	ArgumentsTruncated bool      `json:"arguments_truncated,omitempty"`
	CanAllowSession    bool      `json:"can_allow_session,omitempty"`
	Server             string    `json:"server"`
	Method             string    `json:"method"`
	Tool               string    `json:"tool,omitempty"`
	ResourceURI        string    `json:"resource_uri,omitempty"`
	Arguments          string    `json:"arguments,omitempty"`
	RiskLevel          string    `json:"risk_level"` // medium | high | critical
	Rule               string    `json:"rule"`
	Reason             string    `json:"reason"`
	TimeoutSeconds     int       `json:"timeout_seconds"`
	CreatedAt          time.Time `json:"created_at"`
	ExpiresAt          time.Time `json:"expires_at"`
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
	req      ApprovalRequest
	ctx      context.Context
	resolved bool
	resp     ApprovalResponse
	err      error
	done     chan struct{}
}

// Manager coordinates pending HITL approvals, session allowlists, and fail-closed timeouts.
// State transitions (pending -> resolved/timeout/cancelled) are linearized atomically under mu (MG-037).
type Manager struct {
	mu                 sync.Mutex
	defaultTimeout     time.Duration
	maxTimeout         time.Duration
	maxPendingGlobal   int
	maxPendingPerOwner int
	nowFn              func() time.Time
	pending            map[string]*pendingItem
	sessionAllowed     map[grant]time.Time
	onUpdate           func(pending []ApprovalRequest)
}

// NewManager creates an in-process HITL approval manager.
func NewManager(defaultTimeout time.Duration) *Manager {
	if defaultTimeout <= 0 {
		defaultTimeout = 60 * time.Second
	}
	if defaultTimeout > DefaultMaxTimeout {
		defaultTimeout = DefaultMaxTimeout
	}
	return &Manager{
		defaultTimeout:     defaultTimeout,
		maxTimeout:         DefaultMaxTimeout,
		maxPendingGlobal:   DefaultMaxPendingGlobal,
		maxPendingPerOwner: DefaultMaxPendingPerClient,
		nowFn:              time.Now,
		pending:            make(map[string]*pendingItem),
		sessionAllowed:     make(map[grant]time.Time),
	}
}

// SetUpdateCallback registers a callback fired whenever the pending queue changes.
func (m *Manager) SetUpdateCallback(fn func(pending []ApprovalRequest)) {
	m.mu.Lock()
	m.onUpdate = fn
	m.mu.Unlock()
}

// SetLimits configures global and per-client pending queue limits (primarily for tests/tuning).
func (m *Manager) SetLimits(maxGlobal, maxPerClient int) {
	m.mu.Lock()
	if maxGlobal > 0 {
		m.maxPendingGlobal = maxGlobal
	}
	if maxPerClient > 0 {
		m.maxPendingPerOwner = maxPerClient
	}
	m.mu.Unlock()
}

type grant struct{ session, server, method, tool, uri, digest, risk, rule string }

func (r ApprovalRequest) sessionKey() (grant, bool) {
	b, err := hex.DecodeString(r.ClientSessionID)
	if err != nil || len(b) != 16 || r.Server == "" || r.Method == "" {
		return grant{}, false
	}
	switch r.Method {
	case "tools/call":
		if r.Tool == "" {
			return grant{}, false
		}
	case "resources/read":
		if r.ResourceURI == "" {
			d, err := hex.DecodeString(r.ResourceDigest)
			if err != nil || len(d) != 32 {
				return grant{}, false
			}
		}
	default:
		return grant{}, false
	}
	return grant{r.ClientSessionID, r.Server, r.Method, r.Tool, r.ResourceURI, r.ResourceDigest, r.RiskLevel, r.Rule}, true
}

func (r ApprovalRequest) SessionEligible() bool {
	_, ok := r.sessionKey()
	return ok
}

func ownerKey(req ApprovalRequest) string {
	if req.ClientSessionID != "" {
		return "sess:" + req.ClientSessionID
	}
	return "srv:" + req.Server
}

func (m *Manager) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn().UTC()
	}
	return time.Now().UTC()
}

// RequestApproval pauses execution until an operator resolves the request or the timeout expires.
// Timeouts, cancellations, duplicate IDs, and queue overflows are strictly fail-closed (MG-037, MG-038).
func (m *Manager) RequestApproval(ctx context.Context, req ApprovalRequest) (ApprovalResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ApprovalResponse{
			ID:       req.ID,
			Decision: DecisionDeny,
			Reason:   "HITL approval cancelled before enqueue (fail-closed deny)",
		}, err
	}

	timeout := m.defaultTimeout
	if req.TimeoutSeconds > 0 {
		timeout = time.Duration(req.TimeoutSeconds) * time.Second
	}
	if timeout > m.maxTimeout {
		timeout = m.maxTimeout
	}
	req.TimeoutSeconds = int(timeout.Seconds())
	if req.TimeoutSeconds <= 0 && timeout > 0 {
		req.TimeoutSeconds = 1
	}

	sKey, valid := req.sessionKey()

	m.mu.Lock()
	now := m.now()
	for k, until := range m.sessionAllowed {
		if !now.Before(until) {
			delete(m.sessionAllowed, k)
		}
	}
	// Prune any already-expired pending items while under lock.
	m.expireStaleLocked(now)

	if req.ID == "" {
		for {
			cand := newApprovalID()
			if _, dup := m.pending[cand]; !dup {
				req.ID = cand
				break
			}
		}
	} else if _, dup := m.pending[req.ID]; dup {
		m.mu.Unlock()
		return ApprovalResponse{
			ID:       req.ID,
			Decision: DecisionDeny,
			Reason:   "Duplicate approval request ID rejected (fail-closed deny)",
		}, ErrDuplicateID
	}

	if valid && now.Before(m.sessionAllowed[sKey]) {
		m.mu.Unlock()
		return ApprovalResponse{
			ID:       req.ID,
			Decision: DecisionAllowSession,
			Reason:   "Previously approved for this session",
		}, nil
	}

	if len(m.pending) >= m.maxPendingGlobal {
		m.mu.Unlock()
		return ApprovalResponse{
			ID:       req.ID,
			Decision: DecisionDeny,
			Reason:   "Global HITL pending queue full (fail-closed deny)",
		}, ErrQueueFull
	}
	owner := ownerKey(req)
	ownerCount := 0
	for _, existing := range m.pending {
		if ownerKey(existing.req) == owner {
			ownerCount++
		}
	}
	if ownerCount >= m.maxPendingPerOwner {
		m.mu.Unlock()
		return ApprovalResponse{
			ID:       req.ID,
			Decision: DecisionDeny,
			Reason:   "Per-client HITL pending queue full (fail-closed deny)",
		}, ErrQueueFull
	}

	req.CreatedAt = now
	req.ExpiresAt = now.Add(timeout)
	item := &pendingItem{
		req:  req,
		ctx:  ctx,
		done: make(chan struct{}),
	}
	m.pending[req.ID] = item
	cb := m.onUpdate
	snapshot := m.listPendingLocked()
	m.mu.Unlock()

	if cb != nil {
		cb(snapshot)
	}

	// Compute remaining time AFTER callback returns so slow callbacks cannot extend the deadline (MG-037).
	remaining := item.req.ExpiresAt.Sub(m.now())
	if remaining <= 0 {
		return m.finalizeItem(item, ApprovalResponse{
			ID:       req.ID,
			Decision: DecisionTimeout,
			Reason:   fmt.Sprintf("HITL approval timed out after %ds (fail-closed deny)", req.TimeoutSeconds),
		}, nil)
	}

	timer := time.NewTimer(remaining)
	defer timer.Stop()

	select {
	case <-item.done:
		return m.readFinalized(item)
	case <-timer.C:
		return m.finalizeItem(item, ApprovalResponse{
			ID:       req.ID,
			Decision: DecisionTimeout,
			Reason:   fmt.Sprintf("HITL approval timed out after %ds (fail-closed deny)", req.TimeoutSeconds),
		}, nil)
	case <-ctx.Done():
		return m.finalizeItem(item, ApprovalResponse{
			ID:       req.ID,
			Decision: DecisionDeny,
			Reason:   "HITL approval cancelled (fail-closed deny)",
		}, ctx.Err())
	}
}

// Resolve delivers an operator decision to a waiting approval request atomically under mu.
// Expired or cancelled requests fail cleanly without recording any session grant (MG-037).
func (m *Manager) Resolve(id string, decision DecisionType, reason string) error {
	switch decision {
	case DecisionAllowOnce, DecisionAllowSession, DecisionDeny:
	default:
		return fmt.Errorf("invalid HITL decision %q", decision)
	}

	m.mu.Lock()
	item, exists := m.pending[id]
	if !exists || item.resolved {
		m.mu.Unlock()
		return errors.New("approval request not found or already resolved")
	}

	now := m.now()
	// Check expiration & caller cancellation BEFORE transitioning or creating any session grant.
	if !now.Before(item.req.ExpiresAt) {
		m.resolveLocked(item, ApprovalResponse{
			ID:       id,
			Decision: DecisionTimeout,
			Reason:   fmt.Sprintf("HITL approval timed out after %ds (fail-closed deny)", item.req.TimeoutSeconds),
		}, nil)
		cb := m.onUpdate
		snapshot := m.listPendingLocked()
		m.mu.Unlock()
		if cb != nil {
			cb(snapshot)
		}
		return ErrExpired
	}
	if err := item.ctx.Err(); err != nil {
		m.resolveLocked(item, ApprovalResponse{
			ID:       id,
			Decision: DecisionDeny,
			Reason:   "HITL approval cancelled (fail-closed deny)",
		}, err)
		cb := m.onUpdate
		snapshot := m.listPendingLocked()
		m.mu.Unlock()
		if cb != nil {
			cb(snapshot)
		}
		return errors.New("approval request already cancelled")
	}

	if decision == DecisionAllowSession {
		if key, ok := item.req.sessionKey(); ok {
			m.sessionAllowed[key] = now.Add(sessionTTL)
		} else {
			decision = DecisionAllowOnce
			reason = ""
		}
	}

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

	m.resolveLocked(item, ApprovalResponse{
		ID:       id,
		Decision: decision,
		Reason:   reason,
	}, nil)
	cb := m.onUpdate
	snapshot := m.listPendingLocked()
	m.mu.Unlock()

	if cb != nil {
		cb(snapshot)
	}
	return nil
}

func (m *Manager) finalizeItem(item *pendingItem, fallbackResp ApprovalResponse, fallbackErr error) (ApprovalResponse, error) {
	m.mu.Lock()
	if item.resolved {
		resp, err := item.resp, item.err
		m.mu.Unlock()
		return resp, err
	}
	m.resolveLocked(item, fallbackResp, fallbackErr)
	resp, err := item.resp, item.err
	cb := m.onUpdate
	snapshot := m.listPendingLocked()
	m.mu.Unlock()

	if cb != nil {
		cb(snapshot)
	}
	return resp, err
}

func (m *Manager) readFinalized(item *pendingItem) (ApprovalResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return item.resp, item.err
}

func (m *Manager) resolveLocked(item *pendingItem, resp ApprovalResponse, err error) {
	if item.resolved {
		return
	}
	item.resolved = true
	item.resp = resp
	item.err = err
	if cur, ok := m.pending[item.req.ID]; ok && cur == item {
		delete(m.pending, item.req.ID)
	}
	close(item.done)
}

func (m *Manager) expireStaleLocked(now time.Time) {
	for _, item := range m.pending {
		if !now.Before(item.req.ExpiresAt) {
			m.resolveLocked(item, ApprovalResponse{
				ID:       item.req.ID,
				Decision: DecisionTimeout,
				Reason:   fmt.Sprintf("HITL approval timed out after %ds (fail-closed deny)", item.req.TimeoutSeconds),
			}, nil)
		}
	}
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
		if item.resolved {
			continue
		}
		req := item.req
		req.CanAllowSession = req.SessionEligible()
		req.ClientSessionID = ""
		out = append(out, req)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func newApprovalID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("hitl_%d_%s", time.Now().UTC().UnixMilli(), hex.EncodeToString(b[:]))
}
