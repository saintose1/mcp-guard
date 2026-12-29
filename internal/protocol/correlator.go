package protocol

import (
	"context"
	"encoding/json"
	"sync"
	"time"
)

// PendingRequest stores contextual metadata about an in-flight JSON-RPC request
// so responses can be correlated back to their method and invoked tool/resource.
type PendingRequest struct {
	stop        func()
	Method      string
	ToolName    string
	ResourceURI string
	CreatedAt   time.Time
}

const MaxInFlight = 1024
const PendingTTL = 5 * time.Minute

// Correlator tracks in-flight JSON-RPC requests by canonical ID.
type Correlator struct {
	mu      sync.Mutex
	pending map[string]*PendingRequest
}

// NewCorrelator returns a thread-safe request/response correlator.
func NewCorrelator() *Correlator {
	return &Correlator{
		pending: make(map[string]*PendingRequest),
	}
}

// Track registers an outbound request so its future response can be correlated.
// Notifications, invalid IDs and already active IDs return nil without mutation.
func (c *Correlator) Track(msg *Message, _ string) *PendingRequest {
	return c.TrackContext(context.Background(), msg)
}
func (c *Correlator) TrackContext(ctx context.Context, msg *Message) *PendingRequest {
	if msg == nil || !msg.IsRequest() {
		return nil
	}
	key, ok := CanonicalIDKey(msg.ID)
	if !ok {
		return nil
	}

	req := &PendingRequest{
		Method:    msg.Method,
		CreatedAt: time.Now().UTC(),
	}

	switch msg.Method {
	case MethodToolsCall:
		if p, err := ParseToolCallParams(msg.Params); err == nil {
			req.ToolName = p.Name
		}
	case MethodResourcesRead:
		if p, err := ParseResourceReadParams(msg.Params); err == nil {
			req.ResourceURI = p.URI
		}
	}

	if len(req.Method)+len(req.ToolName)+len(req.ResourceURI) > 16<<10 {
		return nil
	}
	c.mu.Lock()
	if len(c.pending) >= MaxInFlight {
		c.mu.Unlock()
		c.PruneOlderThan(PendingTTL)
		c.mu.Lock()
	}
	if _, exists := c.pending[key]; exists || len(c.pending) >= MaxInFlight || ctx.Err() != nil {
		c.mu.Unlock()
		return nil
	}
	expire := func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.pending[key] == req {
			c.removeLocked(key)
		}
	}
	timer := time.AfterFunc(PendingTTL, expire)
	stop := context.AfterFunc(ctx, expire)
	req.stop = func() { timer.Stop(); stop() }
	c.pending[key] = req
	c.mu.Unlock()

	return req
}

// Resolve removes and returns the tracked request corresponding to a response ID.
func (c *Correlator) Resolve(id json.RawMessage) (*PendingRequest, bool) {
	key, ok := CanonicalIDKey(id)
	if !ok {
		return nil, false
	}
	c.mu.Lock()
	req, exists := c.pending[key]
	if exists {
		c.removeLocked(key)
		if time.Since(req.CreatedAt) >= PendingTTL {
			req = nil
			exists = false
		}
	}
	c.mu.Unlock()
	return req, exists
}

// Peek returns the tracked request without removing it.
func (c *Correlator) Peek(id json.RawMessage) (*PendingRequest, bool) {
	key, ok := CanonicalIDKey(id)
	if !ok {
		return nil, false
	}
	c.mu.Lock()
	req, exists := c.pending[key]
	if exists && time.Since(req.CreatedAt) >= PendingTTL {
		c.removeLocked(key)
		req = nil
		exists = false
	}
	c.mu.Unlock()
	return req, exists
}

// Remove cancels tracking for an ID (for instance, when a request is blocked locally).
func (c *Correlator) Remove(id json.RawMessage) {
	key, ok := CanonicalIDKey(id)
	if !ok {
		return
	}
	c.mu.Lock()
	c.removeLocked(key)
	c.mu.Unlock()
}

// PruneOlderThan removes stale pending entries older than ttl and returns the count removed.
func (c *Correlator) PruneOlderThan(ttl time.Duration) int {
	if ttl <= 0 {
		return 0
	}
	cutoff := time.Now().UTC().Add(-ttl)
	c.mu.Lock()
	defer c.mu.Unlock()
	removed := 0
	for k, v := range c.pending {
		if v.CreatedAt.Before(cutoff) {
			c.removeLocked(k)
			removed++
		}
	}
	return removed
}

// Len returns the number of currently tracked in-flight requests.
func (c *Correlator) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pending)
}

// Clear drops unresolved requests when an HTTP exchange ends.
func (c *Correlator) Clear() {
	c.mu.Lock()
	for k := range c.pending {
		c.removeLocked(k)
	}
	c.mu.Unlock()
}

func (c *Correlator) removeLocked(key string) {
	if req := c.pending[key]; req != nil {
		req.stop()
		delete(c.pending, key)
	}
}
