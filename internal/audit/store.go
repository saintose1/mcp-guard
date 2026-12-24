package audit

import (
	"bufio"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Event represents a single auditable MCP security or traffic event.
type Event struct {
	ID              string         `json:"id"`
	Timestamp       time.Time      `json:"timestamp"`
	Server          string         `json:"server"`
	Direction       string         `json:"direction"` // client->server | server->client | system
	Method          string         `json:"method"`
	Tool            string         `json:"tool,omitempty"`
	ResourceURI     string         `json:"resource_uri,omitempty"`
	Action          string         `json:"action"`   // ALLOWED | BLOCKED | REDACTED | WARNED | PENDING | APPROVED | DENIED | PINNED | RUG_PULL
	Category        string         `json:"category"` // policy | pinning | poisoning | dlp | filesystem | shell | sql | network | ratelimit | hitl | protocol
	Severity        string         `json:"severity"` // info | low | medium | high | critical
	Rule            string         `json:"rule,omitempty"`
	Reason          string         `json:"reason,omitempty"`
	LatencyMs       int64          `json:"latency_ms,omitempty"`
	RequestPreview  string         `json:"request_preview,omitempty"`
	ResponsePreview string         `json:"response_preview,omitempty"`
	Details         map[string]any `json:"details,omitempty"`
}

// Filter restricts returned events in Query.
type Filter struct {
	Server string
	Action string
	Search string
	Limit  int
}

// Stats aggregates counters for dashboard metrics.
type Stats struct {
	TotalCalls      int            `json:"total_calls"`
	AllowedCount    int            `json:"allowed_count"`
	BlockedCount    int            `json:"blocked_count"`
	RedactedCount   int            `json:"redacted_count"`
	WarnedCount     int            `json:"warned_count"`
	RugPullCount    int            `json:"rug_pull_count"`
	ActiveServers   []string       `json:"active_servers"`
	ByCategory      map[string]int `json:"by_category"`
}

// Store provides thread-safe JSONL persistence plus an in-memory ring buffer.
type Store struct {
	mu         sync.Mutex
	path       string
	maxMemory  int
	ring       []Event
	servers    map[string]struct{}
	stats      Stats
	persistErr error
}

// NewStore creates a JSONL-backed audit store. If path is empty, it runs in memory only.
func NewStore(path string) (*Store, error) {
	s := &Store{
		path:      path,
		maxMemory: 2000,
		ring:      make([]Event, 0, 256),
		servers:   make(map[string]struct{}),
		stats: Stats{
			ByCategory: make(map[string]int),
		},
	}
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("create audit directory: %w", err)
		}
		// Warm in-memory ring buffer with recent persisted events if file exists.
		if existing, err := ReadJSONL(path, s.maxMemory); err == nil {
			for _, ev := range existing {
				s.recordMemoryLocked(ev)
			}
		}
	}
	return s, nil
}

// Append stores an audit event in memory and appends it as a single JSON line to disk.
func (s *Store) Append(ev Event) error {
	if ev.ID == "" {
		ev.ID = newEventID()
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.Severity == "" {
		ev.Severity = "info"
	}

	line, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal audit event: %w", err)
	}
	line = append(line, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()

	s.recordMemoryLocked(ev)

	if s.path == "" {
		return nil
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		s.persistErr = err
		return fmt.Errorf("open audit log: %w", err)
	}
	_, writeErr := f.Write(line)
	closeErr := f.Close()
	if writeErr != nil {
		s.persistErr = writeErr
		return fmt.Errorf("write audit log: %w", writeErr)
	}
	if closeErr != nil {
		s.persistErr = closeErr
		return fmt.Errorf("close audit log: %w", closeErr)
	}
	return nil
}

func (s *Store) recordMemoryLocked(ev Event) {
	if len(s.ring) >= s.maxMemory {
		copy(s.ring, s.ring[1:])
		s.ring[len(s.ring)-1] = ev
	} else {
		s.ring = append(s.ring, ev)
	}

	if ev.Server != "" {
		s.servers[ev.Server] = struct{}{}
	}
	if ev.Category != "" {
		s.stats.ByCategory[ev.Category]++
	}

	switch strings.ToUpper(ev.Action) {
	case "ALLOWED", "APPROVED":
		s.stats.TotalCalls++
		s.stats.AllowedCount++
	case "BLOCKED", "DENIED":
		s.stats.TotalCalls++
		s.stats.BlockedCount++
	case "REDACTED":
		s.stats.RedactedCount++
	case "WARNED":
		s.stats.WarnedCount++
	case "RUG_PULL":
		s.stats.BlockedCount++
		s.stats.RugPullCount++
	}
}

// Path returns the configured JSONL file path (empty when in-memory only).
func (s *Store) Path() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.path
}

// Recent returns up to limit most recent events from memory (newest last).
func (s *Store) Recent(limit int) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 || limit >= len(s.ring) {
		out := make([]Event, len(s.ring))
		copy(out, s.ring)
		return out
	}
	out := make([]Event, limit)
	copy(out, s.ring[len(s.ring)-limit:])
	return out
}

// Query filters recent in-memory events.
func (s *Store) Query(f Filter) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	search := strings.ToLower(strings.TrimSpace(f.Search))
	actionFilter := strings.ToUpper(strings.TrimSpace(f.Action))
	serverFilter := strings.TrimSpace(f.Server)

	matched := make([]Event, 0, len(s.ring))
	for _, ev := range s.ring {
		if serverFilter != "" && ev.Server != serverFilter {
			continue
		}
		if actionFilter != "" && actionFilter != "ALL" && strings.ToUpper(ev.Action) != actionFilter {
			continue
		}
		if search != "" {
			haystack := strings.ToLower(strings.Join([]string{
				ev.Server, ev.Method, ev.Tool, ev.ResourceURI, ev.Action,
				ev.Category, ev.Rule, ev.Reason, ev.RequestPreview, ev.ResponsePreview,
			}, " "))
			if !strings.Contains(haystack, search) {
				continue
			}
		}
		matched = append(matched, ev)
	}
	if f.Limit > 0 && len(matched) > f.Limit {
		return matched[len(matched)-f.Limit:]
	}
	return matched
}

// Stats returns a snapshot of aggregated telemetry counters.
func (s *Store) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := Stats{
		TotalCalls:    s.stats.TotalCalls,
		AllowedCount:  s.stats.AllowedCount,
		BlockedCount:  s.stats.BlockedCount,
		RedactedCount: s.stats.RedactedCount,
		WarnedCount:   s.stats.WarnedCount,
		RugPullCount:  s.stats.RugPullCount,
		ActiveServers: make([]string, 0, len(s.servers)),
		ByCategory:    make(map[string]int, len(s.stats.ByCategory)),
	}
	for srv := range s.servers {
		cp.ActiveServers = append(cp.ActiveServers, srv)
	}
	for k, v := range s.stats.ByCategory {
		cp.ByCategory[k] = v
	}
	return cp
}

// ReadJSONL reads up to tail events from a JSONL audit log file.
// If tail <= 0, all valid events in the file are returned.
func ReadJSONL(path string, tail int) ([]Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var events []Event
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		events = append(events, ev)
	}
	if err := scanner.Err(); err != nil {
		return events, err
	}
	if tail > 0 && len(events) > tail {
		return events[len(events)-tail:], nil
	}
	return events, nil
}

// ExportJSON writes events as pretty-printed JSON array.
func ExportJSON(w io.Writer, events []Event) error {
	if events == nil {
		events = []Event{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(events)
}

// ExportCSV writes events as RFC 4180 CSV.
func ExportCSV(w io.Writer, events []Event) error {
	cw := csv.NewWriter(w)
	header := []string{
		"id", "timestamp", "server", "direction", "method", "tool",
		"resource_uri", "action", "category", "severity", "rule", "reason", "latency_ms",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, ev := range events {
		row := []string{
			ev.ID,
			ev.Timestamp.UTC().Format(time.RFC3339Nano),
			ev.Server,
			ev.Direction,
			ev.Method,
			ev.Tool,
			ev.ResourceURI,
			ev.Action,
			ev.Category,
			ev.Severity,
			ev.Rule,
			ev.Reason,
			fmt.Sprintf("%d", ev.LatencyMs),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// TruncatePreview shortens long JSON/text previews safely for audit logs and dashboard display.
func TruncatePreview(s string, maxLen int) string {
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

func newEventID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("evt_%d_%s", time.Now().UTC().UnixMilli(), hex.EncodeToString(b[:4]))
}
