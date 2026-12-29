package audit

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/saintose1/mcp-guard/internal/filetxn"
)

const (
	// DefaultMaxMemoryEvents bounds the circular in-memory ring buffer.
	DefaultMaxMemoryEvents = 2000
	// DefaultMaxFileBytes triggers size-based JSONL log rotation (MG-046).
	DefaultMaxFileBytes int64 = 50 << 20 // 50 MiB
	// maxJSONLLineBytes skips malformed/oversized lines safely without aborting tail reads (MG-046).
	maxJSONLLineBytes = 8 << 20 // 8 MiB
)

// Event represents a single auditable MCP security or traffic event.
type Event struct {
	ID              string         `json:"id"`
	Sequence        uint64         `json:"seq,omitempty"`
	CallID          string         `json:"call_id,omitempty"`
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
	TotalCalls    int            `json:"total_calls"`
	AllowedCount  int            `json:"allowed_count"`
	ApprovedCount int            `json:"approved_count,omitempty"`
	BlockedCount  int            `json:"blocked_count"`
	RedactedCount int            `json:"redacted_count"`
	WarnedCount   int            `json:"warned_count"`
	RugPullCount  int            `json:"rug_pull_count"`
	ActiveServers []string       `json:"active_servers"`
	ByCategory    map[string]int `json:"by_category"`
	FailedWrites  int64          `json:"failed_writes,omitempty"`
	PersistError  string         `json:"persist_error,omitempty"`
}

// Store provides thread-safe JSONL persistence plus an O(1) circular in-memory ring buffer.
type Store struct {
	mu           sync.Mutex
	path         string
	maxMemory    int
	maxFileBytes int64
	ring         []Event
	head         int
	count        int
	seq          uint64
	servers      map[string]struct{}
	stats        Stats
	persistErr   error
	failedWrites int64
}

// NewStore creates a JSONL-backed audit store. If path is empty, it runs in memory only.
func NewStore(path string) (*Store, error) {
	s := &Store{
		path:         path,
		maxMemory:    DefaultMaxMemoryEvents,
		maxFileBytes: DefaultMaxFileBytes,
		ring:         make([]Event, DefaultMaxMemoryEvents),
		servers:      make(map[string]struct{}),
		stats: Stats{
			ByCategory: make(map[string]int),
		},
	}
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("create audit directory: %w", err)
		}
		// Warm in-memory circular ring buffer with O(maxMemory) memory usage (MG-046).
		if existing, err := ReadJSONL(path, s.maxMemory); err == nil {
			for _, ev := range existing {
				if ev.Sequence > s.seq {
					s.seq = ev.Sequence
				}
				s.recordMemoryLocked(ev)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			s.persistErr = err
		}
	}
	return s, nil
}

// SetMaxFileBytes overrides the rotation threshold (primarily for testing).
func (s *Store) SetMaxFileBytes(n int64) {
	s.mu.Lock()
	if n > 0 {
		s.maxFileBytes = n
	}
	s.mu.Unlock()
}

// PersistStatus returns the last persistence error (if any) and total failed write count (MG-047).
func (s *Store) PersistStatus() (error, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.persistErr, s.failedWrites
}

// Append persists ev and records it in memory. Use AppendEvent to retrieve the finalized ID & Sequence.
func (s *Store) Append(ev Event) error {
	_, err := s.AppendEvent(ev)
	return err
}

// AppendEvent normalizes ID, Timestamp, Severity, and monotonic Sequence ONCE before writing
// to disk and memory, returning the finalized Event for consistent live SSE broadcasting (MG-043, MG-047).
func (s *Store) AppendEvent(ev Event) (Event, error) {
	if ev.ID == "" {
		ev.ID = newEventID()
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.Severity == "" {
		ev.Severity = "info"
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.seq++
	if ev.Sequence == 0 {
		ev.Sequence = s.seq
	} else if ev.Sequence > s.seq {
		s.seq = ev.Sequence
	}

	line, err := json.Marshal(ev)
	if err != nil {
		s.persistErr = err
		s.failedWrites++
		return ev, fmt.Errorf("marshal audit event: %w", err)
	}
	line = append(line, '\n')

	if s.path != "" {
		if err := s.appendToDiskLocked(line); err != nil {
			s.persistErr = err
			s.failedWrites++
			// Still keep in-memory visibility for operator inspection, while signaling failure clearly (MG-047).
			s.recordMemoryLocked(ev)
			return ev, err
		}
		s.persistErr = nil
	}

	s.recordMemoryLocked(ev)
	return ev, nil
}

func (s *Store) appendToDiskLocked(line []byte) error {
	lock, err := filetxn.Lock(s.path)
	if err != nil {
		return fmt.Errorf("lock audit log: %w", err)
	}
	defer lock.Close()

	// Size-based rotation under cross-process file lock (MG-046).
	if s.maxFileBytes > 0 {
		if info, statErr := os.Stat(s.path); statErr == nil && info.Size()+int64(len(line)) > s.maxFileBytes {
			rotated := s.path + ".1"
			_ = os.Remove(rotated)
			_ = os.Rename(s.path, rotated)
		}
	}

	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	_, writeErr := f.Write(line)
	closeErr := f.Close()
	if writeErr != nil {
		return fmt.Errorf("write audit log: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close audit log: %w", closeErr)
	}
	return nil
}

func (s *Store) recordMemoryLocked(ev Event) {
	if s.maxMemory > 0 {
		if s.count < s.maxMemory {
			idx := (s.head + s.count) % s.maxMemory
			s.ring[idx] = ev
			s.count++
		} else {
			s.ring[s.head] = ev
			s.head = (s.head + 1) % s.maxMemory
		}
	}

	if ev.Server != "" {
		s.servers[ev.Server] = struct{}{}
	}
	if ev.Category != "" {
		s.stats.ByCategory[ev.Category]++
	}

	// Terminal call outcomes increment TotalCalls once; HITL approval gate events
	// track ApprovedCount separately so approved calls are not double-counted (MG-082).
	switch strings.ToUpper(ev.Action) {
	case "ALLOWED":
		s.stats.TotalCalls++
		s.stats.AllowedCount++
	case "APPROVED":
		s.stats.ApprovedCount++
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

func (s *Store) snapshotRingLocked(limit int) []Event {
	n := s.count
	if n == 0 {
		return []Event{}
	}
	startOffset := 0
	if limit > 0 && limit < n {
		startOffset = n - limit
		n = limit
	}
	out := make([]Event, n)
	for i := 0; i < n; i++ {
		out[i] = s.ring[(s.head+startOffset+i)%s.maxMemory]
	}
	return out
}

// Path returns the configured JSONL file path (empty when in-memory only).
func (s *Store) Path() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.path
}

// LatestSequence returns the highest assigned monotonic sequence number.
func (s *Store) LatestSequence() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seq
}

// Recent returns up to limit most recent events from memory (newest last).
func (s *Store) Recent(limit int) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotRingLocked(limit)
}

// Query filters recent in-memory events.
func (s *Store) Query(f Filter) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	search := strings.ToLower(strings.TrimSpace(f.Search))
	actionFilter := strings.ToUpper(strings.TrimSpace(f.Action))
	serverFilter := strings.TrimSpace(f.Server)

	matched := make([]Event, 0, s.count)
	for i := 0; i < s.count; i++ {
		ev := s.ring[(s.head+i)%s.maxMemory]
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

// Stats returns a snapshot of aggregated telemetry counters including persistence health (MG-047).
func (s *Store) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := Stats{
		TotalCalls:    s.stats.TotalCalls,
		AllowedCount:  s.stats.AllowedCount,
		ApprovedCount: s.stats.ApprovedCount,
		BlockedCount:  s.stats.BlockedCount,
		RedactedCount: s.stats.RedactedCount,
		WarnedCount:   s.stats.WarnedCount,
		RugPullCount:  s.stats.RugPullCount,
		ActiveServers: make([]string, 0, len(s.servers)),
		ByCategory:    make(map[string]int, len(s.stats.ByCategory)),
		FailedWrites:  s.failedWrites,
	}
	if s.persistErr != nil {
		cp.PersistError = s.persistErr.Error()
	}
	for srv := range s.servers {
		cp.ActiveServers = append(cp.ActiveServers, srv)
	}
	sort.Strings(cp.ActiveServers)
	for k, v := range s.stats.ByCategory {
		cp.ByCategory[k] = v
	}
	return cp
}

// ReadJSONL reads up to tail events from a JSONL audit log file using O(tail) bounded memory
// when tail > 0, and safely skips oversized or corrupt lines without aborting the read (MG-046).
func ReadJSONL(path string, tail int) ([]Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if tail > 0 {
		ring := make([]Event, tail)
		head, count := 0, 0
		err := scanJSONLEvents(f, func(ev Event) error {
			if count < tail {
				ring[(head+count)%tail] = ev
				count++
			} else {
				ring[head] = ev
				head = (head + 1) % tail
			}
			return nil
		})
		out := make([]Event, count)
		for i := 0; i < count; i++ {
			out[i] = ring[(head+i)%tail]
		}
		return out, err
	}

	var events []Event
	err = scanJSONLEvents(f, func(ev Event) error {
		events = append(events, ev)
		return nil
	})
	return events, err
}

// scanJSONLEvents streams JSONL records from r with a strict per-line byte bound,
// skipping malformed or oversized lines instead of allocating unbounded memory.
func scanJSONLEvents(r io.Reader, visit func(Event) error) error {
	br := bufio.NewReaderSize(r, 64*1024)
	var lineBuf []byte
	discarding := false

	for {
		frag, isPrefix, err := br.ReadLine()
		if len(frag) > 0 && !discarding {
			if len(lineBuf)+len(frag) > maxJSONLLineBytes {
				lineBuf = lineBuf[:0]
				discarding = true
			} else {
				lineBuf = append(lineBuf, frag...)
			}
		}
		if !isPrefix {
			if !discarding && len(lineBuf) > 0 {
				trimmed := bytes.TrimSpace(lineBuf)
				if len(trimmed) > 0 {
					var ev Event
					if json.Unmarshal(trimmed, &ev) == nil {
						if verr := visit(ev); verr != nil {
							return verr
						}
					}
				}
			}
			lineBuf = lineBuf[:0]
			discarding = false
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// StreamExportJSON streams events from a JSONL file directly to w in O(1) memory,
// falling back to in-memory events when path is empty or unreadable (MG-046).
func StreamExportJSON(w io.Writer, path string, fallback []Event) error {
	if path != "" {
		if f, err := os.Open(path); err == nil {
			defer f.Close()
			if _, err := io.WriteString(w, "[\n"); err != nil {
				return err
			}
			first := true
			err = scanJSONLEvents(f, func(ev Event) error {
				if !first {
					if _, err := io.WriteString(w, ",\n"); err != nil {
						return err
					}
				}
				first = false
				b, merr := json.Marshal(ev)
				if merr != nil {
					return merr
				}
				_, werr := w.Write(b)
				return werr
			})
			if err != nil {
				return err
			}
			_, err = io.WriteString(w, "\n]\n")
			return err
		}
	}
	return ExportJSON(w, fallback)
}

// StreamExportCSV streams events from a JSONL file directly to w in O(1) memory,
// safely neutralizing spreadsheet formula prefixes (MG-046, MG-083).
func StreamExportCSV(w io.Writer, path string, fallback []Event) error {
	if path != "" {
		if f, err := os.Open(path); err == nil {
			defer f.Close()
			cw := csv.NewWriter(w)
			if err := writeCSVHeader(cw); err != nil {
				return err
			}
			err = scanJSONLEvents(f, func(ev Event) error {
				return writeCSVRow(cw, ev)
			})
			cw.Flush()
			if err != nil {
				return err
			}
			return cw.Error()
		}
	}
	return ExportCSV(w, fallback)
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

// ExportCSV writes events as RFC 4180 CSV with spreadsheet formula neutralization (MG-083).
func ExportCSV(w io.Writer, events []Event) error {
	cw := csv.NewWriter(w)
	if err := writeCSVHeader(cw); err != nil {
		return err
	}
	for _, ev := range events {
		if err := writeCSVRow(cw, ev); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func writeCSVHeader(cw *csv.Writer) error {
	return cw.Write([]string{
		"id", "timestamp", "server", "direction", "method", "tool",
		"resource_uri", "action", "category", "severity", "rule", "reason", "latency_ms",
	})
}

func writeCSVRow(cw *csv.Writer, ev Event) error {
	return cw.Write([]string{
		safeCSVCell(ev.ID),
		ev.Timestamp.UTC().Format(time.RFC3339Nano),
		safeCSVCell(ev.Server),
		safeCSVCell(ev.Direction),
		safeCSVCell(ev.Method),
		safeCSVCell(ev.Tool),
		safeCSVCell(ev.ResourceURI),
		safeCSVCell(ev.Action),
		safeCSVCell(ev.Category),
		safeCSVCell(ev.Severity),
		safeCSVCell(ev.Rule),
		safeCSVCell(ev.Reason),
		fmt.Sprintf("%d", ev.LatencyMs),
	})
}

// safeCSVCell neutralizes spreadsheet formula injection prefixes (=, +, -, @, tab, CR) (MG-083).
func safeCSVCell(s string) string {
	if s == "" {
		return s
	}
	trimmed := strings.TrimLeft(s, " \t\r\n")
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@':
			return "'" + s
		}
	}
	if s[0] == '\t' || s[0] == '\r' {
		return "'" + s
	}
	return s
}

// TruncatePreview shortens long JSON/text previews safely on whole UTF-8 rune
// boundaries so multi-byte characters (Cyrillic, CJK, emoji) are never split (MG-086).
func TruncatePreview(s string, maxLen int) string {
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		// Fit within maxLen bytes on rune boundaries.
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

func newEventID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("evt_%d_%s", time.Now().UTC().UnixMilli(), hex.EncodeToString(b[:4]))
}
