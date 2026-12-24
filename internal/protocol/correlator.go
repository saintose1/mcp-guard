package protocol

import (
	"encoding/json"
	"sync"
	"time"
)

// PendingRequest stores contextual metadata about an in-flight JSON-RPC request
// so responses can be correlated back to their method and invoked tool/resource.
type PendingRequest struct {
	IDKey       string
	RawID       json.RawMessage
	Method      string
	ToolName    string
	ResourceURI string
	Arguments   json.RawMessage
	ServerName  string
	CreatedAt   time.Time
}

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
// Notifications (messages without an ID) are ignored and return nil.
func (c *Correlator) Track(msg *Message, serverName string) *PendingRequest {
	if msg == nil || !msg.IsRequest() {
		return nil
	}
	key, ok := CanonicalIDKey(msg.ID)
	if !ok {
		return nil
	}

	req := &PendingRequest{
		IDKey:      key,
		RawID:      append(json.RawMessage(nil), msg.ID...),
		Method:     msg.Method,
		ServerName: serverName,
		CreatedAt:  time.Now().UTC(),
	}

	switch msg.Method {
	case MethodToolsCall:
		if p, err := ParseToolCallParams(msg.Params); err == nil {
			req.ToolName = p.Name
			if len(p.Arguments) > 0 {
				req.Arguments = append(json.RawMessage(nil), p.Arguments...)
			}
		}
	case MethodResourcesRead:
		if p, err := ParseResourceReadParams(msg.Params); err == nil {
			req.ResourceURI = p.URI
		}
	}

	c.mu.Lock()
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
		delete(c.pending, key)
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
	delete(c.pending, key)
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
			delete(c.pending, k)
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
