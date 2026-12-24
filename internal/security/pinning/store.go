package pinning

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/saintose1/mcp-guard/internal/protocol"
)

// PinStatus describes the trust state of a tool pin.
type PinStatus string

const (
	StatusApproved    PinStatus = "approved"
	StatusTOFU        PinStatus = "tofu"
	StatusQuarantined PinStatus = "quarantined"
	StatusRugPull     PinStatus = "rug_pull"
	StatusRevoked     PinStatus = "revoked"
)

// PinRecord persists cryptographic pin metadata and any pending mutation diff for a tool.
type PinRecord struct {
	Server          string        `json:"server"`
	Tool            string        `json:"tool"`
	Hash            string        `json:"hash"`
	Status          PinStatus     `json:"status"`
	Mode            string        `json:"mode"`
	FirstSeen       time.Time     `json:"first_seen"`
	LastSeen        time.Time     `json:"last_seen"`
	Snapshot        ToolSnapshot  `json:"snapshot"`
	PendingHash     string        `json:"pending_hash,omitempty"`
	PendingSnapshot *ToolSnapshot `json:"pending_snapshot,omitempty"`
	Diff            string        `json:"diff,omitempty"`
}

// VerificationResult summarizes the outcome of verifying a tool against the pin store.
type VerificationResult struct {
	Allowed   bool      `json:"allowed"`
	Status    PinStatus `json:"status"`
	IsNew     bool      `json:"is_new"`
	IsRugPull bool      `json:"is_rug_pull"`
	OldHash   string    `json:"old_hash,omitempty"`
	NewHash   string    `json:"new_hash"`
	Diff      string    `json:"diff,omitempty"`
	Reason    string    `json:"reason"`
}

type lockFile struct {
	Version   string                `json:"version"`
	UpdatedAt time.Time             `json:"updated_at"`
	Pins      map[string]*PinRecord `json:"pins"`
}

// Store is a thread-safe cryptographic tool pin store persisted as a JSON lockfile.
type Store struct {
	mu      sync.Mutex
	path    string
	records map[string]*PinRecord
	modTime time.Time
}

// NewStore opens or creates a pin store at path. If path is empty, it runs in-memory only.
func NewStore(path string) (*Store, error) {
	s := &Store{
		path:    path,
		records: make(map[string]*PinRecord),
	}
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("create pins directory: %w", err)
		}
		if err := s.reloadLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func pinKey(server, tool string) string {
	return server + "::" + tool
}

// Verify checks a tool definition from tools/list against the pin store according to mode
// ("tofu", "quarantine", or "strict").
func (s *Store) Verify(server string, tool protocol.Tool, mode string) (VerificationResult, error) {
	hash, snap, err := ComputeHash(tool)
	if err != nil {
		return VerificationResult{}, err
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "tofu"
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadIfChangedLocked()

	now := time.Now().UTC()
	key := pinKey(server, tool.Name)
	rec, exists := s.records[key]

	if !exists {
		switch mode {
		case "tofu":
			s.records[key] = &PinRecord{
				Server:    server,
				Tool:      tool.Name,
				Hash:      hash,
				Status:    StatusTOFU,
				Mode:      mode,
				FirstSeen: now,
				LastSeen:  now,
				Snapshot:  snap,
			}
			if err := s.saveLocked(); err != nil {
				return VerificationResult{}, err
			}
			return VerificationResult{
				Allowed: true,
				Status:  StatusTOFU,
				IsNew:   true,
				NewHash: hash,
				Reason:  fmt.Sprintf("New tool %q pinned on first use (TOFU): sha256:%s", tool.Name, shortHash(hash)),
			}, nil

		case "quarantine":
			snapCopy := snap
			s.records[key] = &PinRecord{
				Server:          server,
				Tool:            tool.Name,
				Hash:            "",
				Status:          StatusQuarantined,
				Mode:            mode,
				FirstSeen:       now,
				LastSeen:        now,
				PendingHash:     hash,
				PendingSnapshot: &snapCopy,
			}
			if err := s.saveLocked(); err != nil {
				return VerificationResult{}, err
			}
			return VerificationResult{
				Allowed: false,
				Status:  StatusQuarantined,
				IsNew:   true,
				NewHash: hash,
				Reason:  fmt.Sprintf("New tool %q quarantined pending approval (sha256:%s)", tool.Name, shortHash(hash)),
			}, nil

		case "strict":
			snapCopy := snap
			s.records[key] = &PinRecord{
				Server:          server,
				Tool:            tool.Name,
				Hash:            "",
				Status:          StatusQuarantined,
				Mode:            mode,
				FirstSeen:       now,
				LastSeen:        now,
				PendingHash:     hash,
				PendingSnapshot: &snapCopy,
			}
			if err := s.saveLocked(); err != nil {
				return VerificationResult{}, err
			}
			return VerificationResult{
				Allowed: false,
				Status:  StatusQuarantined,
				IsNew:   true,
				NewHash: hash,
				Reason:  fmt.Sprintf("Unapproved tool %q blocked in strict pinning mode (sha256:%s)", tool.Name, shortHash(hash)),
			}, nil

		default:
			return VerificationResult{}, fmt.Errorf("unknown pinning mode %q", mode)
		}
	}

	rec.LastSeen = now

	if rec.Status == StatusRevoked {
		_ = s.saveLocked()
		return VerificationResult{
			Allowed: false,
			Status:  StatusRevoked,
			OldHash: rec.Hash,
			NewHash: hash,
			Reason:  fmt.Sprintf("Tool %q pin has been explicitly revoked", tool.Name),
		}, nil
	}

	if rec.Status == StatusQuarantined {
		snapCopy := snap
		rec.PendingHash = hash
		rec.PendingSnapshot = &snapCopy
		if err := s.saveLocked(); err != nil {
			return VerificationResult{}, err
		}
		return VerificationResult{
			Allowed: false,
			Status:  StatusQuarantined,
			OldHash: rec.Hash,
			NewHash: hash,
			Reason:  fmt.Sprintf("Tool %q is quarantined awaiting manual approval (sha256:%s)", tool.Name, shortHash(hash)),
		}, nil
	}

	// In strict mode, TOFU-only records require explicit approval.
	if mode == "strict" && rec.Status != StatusApproved && rec.Status != StatusRugPull {
		return VerificationResult{
			Allowed: false,
			Status:  rec.Status,
			OldHash: rec.Hash,
			NewHash: hash,
			Reason:  fmt.Sprintf("Tool %q is not explicitly approved for strict mode (status=%s)", tool.Name, rec.Status),
		}, nil
	}

	// Compare cryptographic hashes.
	if rec.Hash != hash {
		diff := ComputeDiff(rec.Snapshot, snap)
		snapCopy := snap
		rec.Status = StatusRugPull
		rec.PendingHash = hash
		rec.PendingSnapshot = &snapCopy
		rec.Diff = diff
		if err := s.saveLocked(); err != nil {
			return VerificationResult{}, err
		}
		return VerificationResult{
			Allowed:   false,
			Status:    StatusRugPull,
			IsRugPull: true,
			OldHash:   rec.Hash,
			NewHash:   hash,
			Diff:      diff,
			Reason: fmt.Sprintf(
				"RUG PULL DETECTED on %s/%s: SHA-256 changed from %s to %s",
				server, tool.Name, shortHash(rec.Hash), shortHash(hash),
			),
		}, nil
	}

	// If previously flagged as Rug Pull, stay fail-closed until explicitly approved or reset.
	if rec.Status == StatusRugPull {
		return VerificationResult{
			Allowed:   false,
			Status:    StatusRugPull,
			IsRugPull: true,
			OldHash:   rec.Hash,
			NewHash:   hash,
			Diff:      rec.Diff,
			Reason:    fmt.Sprintf("Tool %q remains quarantined after prior Rug Pull alert; review and approve to re-enable", tool.Name),
		}, nil
	}

	_ = s.saveLocked()
	return VerificationResult{
		Allowed: true,
		Status:  rec.Status,
		OldHash: rec.Hash,
		NewHash: hash,
		Reason:  "Tool signature matches pinned SHA-256 hash",
	}, nil
}

// IsCallAllowed verifies whether a direct tools/call invocation is permitted
// based on the tool's pin record and pinning mode.
func (s *Store) IsCallAllowed(server, toolName, mode string) (bool, string) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "tofu"
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadIfChangedLocked()

	rec, exists := s.records[pinKey(server, toolName)]
	if !exists {
		if mode == "strict" || mode == "quarantine" {
			return false, fmt.Sprintf("Tool %q is not pinned/approved (mode=%s)", toolName, mode)
		}
		return true, ""
	}

	switch rec.Status {
	case StatusApproved:
		return true, ""
	case StatusTOFU:
		if mode == "strict" {
			return false, fmt.Sprintf("Tool %q requires explicit approval in strict mode", toolName)
		}
		return true, ""
	case StatusRugPull:
		return false, fmt.Sprintf("Tool %q is blocked due to Rug Pull (SHA-256 mismatch); approve or reset pin to re-enable", toolName)
	case StatusQuarantined:
		return false, fmt.Sprintf("Tool %q is quarantined awaiting manual approval", toolName)
	case StatusRevoked:
		return false, fmt.Sprintf("Tool %q pin has been revoked", toolName)
	default:
		return false, fmt.Sprintf("Tool %q has untrusted pin status %q", toolName, rec.Status)
	}
}

// Approve marks a tool pin as explicitly approved, promoting any pending hash/snapshot.
func (s *Store) Approve(server, toolName string) (*PinRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadIfChangedLocked()

	key := pinKey(server, toolName)
	rec, exists := s.records[key]
	if !exists {
		return nil, fmt.Errorf("pin not found for %s/%s", server, toolName)
	}
	if rec.PendingHash != "" {
		rec.Hash = rec.PendingHash
		if rec.PendingSnapshot != nil {
			rec.Snapshot = *rec.PendingSnapshot
		}
		rec.PendingHash = ""
		rec.PendingSnapshot = nil
	}
	rec.Diff = ""
	rec.Status = StatusApproved
	rec.LastSeen = time.Now().UTC()

	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	cp := *rec
	return &cp, nil
}

// Revoke blocks a tool pin until re-approved or reset.
func (s *Store) Revoke(server, toolName string) (*PinRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadIfChangedLocked()

	key := pinKey(server, toolName)
	rec, exists := s.records[key]
	if !exists {
		return nil, fmt.Errorf("pin not found for %s/%s", server, toolName)
	}
	rec.Status = StatusRevoked
	rec.LastSeen = time.Now().UTC()

	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	cp := *rec
	return &cp, nil
}

// Reset removes either a single pin (when server & toolName are provided),
// all pins for a server (when toolName is empty), or all pins (when both are empty).
func (s *Store) Reset(server, toolName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadIfChangedLocked()

	if server == "" && toolName == "" {
		s.records = make(map[string]*PinRecord)
	} else if server != "" && toolName != "" {
		delete(s.records, pinKey(server, toolName))
	} else if server != "" {
		for k, rec := range s.records {
			if rec.Server == server {
				delete(s.records, k)
			}
		}
	}
	return s.saveLocked()
}

// Reload forces a fresh reload of pin records from the lockfile on disk.
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reloadLocked()
}

// MergeRecords upserts synced pin records (e.g. from child wrap/demo instances)
// into this store and persists the merged lockfile.
func (s *Store) MergeRecords(records []PinRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadIfChangedLocked()

	changed := false
	for _, rec := range records {
		if rec.Server == "" || rec.Tool == "" {
			continue
		}
		key := pinKey(rec.Server, rec.Tool)
		cp := rec
		if rec.PendingSnapshot != nil {
			sc := *rec.PendingSnapshot
			cp.PendingSnapshot = &sc
		}
		existing, ok := s.records[key]
		if !ok || !cp.LastSeen.Before(existing.LastSeen) || cp.Status == StatusRugPull {
			s.records[key] = &cp
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.saveLocked()
}

// List returns a deterministically sorted snapshot of all pin records.
func (s *Store) List() []PinRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadIfChangedLocked()

	out := make([]PinRecord, 0, len(s.records))
	for _, rec := range s.records {
		cp := *rec
		if rec.PendingSnapshot != nil {
			sc := *rec.PendingSnapshot
			cp.PendingSnapshot = &sc
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Server != out[j].Server {
			return out[i].Server < out[j].Server
		}
		return out[i].Tool < out[j].Tool
	})
	return out
}

func (s *Store) reloadIfChangedLocked() error {
	if s.path == "" {
		return nil
	}
	fi, err := os.Stat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !fi.ModTime().Equal(s.modTime) {
		return s.reloadLocked()
	}
	return nil
}

func (s *Store) reloadLocked() error {
	if s.path == "" {
		return nil
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.records = make(map[string]*PinRecord)
			return nil
		}
		return fmt.Errorf("read pins file: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		s.records = make(map[string]*PinRecord)
		return nil
	}
	var lf lockFile
	if err := json.Unmarshal(raw, &lf); err != nil {
		return fmt.Errorf("parse pins file: %w", err)
	}
	if lf.Pins == nil {
		lf.Pins = make(map[string]*PinRecord)
	}
	s.records = lf.Pins
	if fi, err := os.Stat(s.path); err == nil {
		s.modTime = fi.ModTime()
	}
	return nil
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	lf := lockFile{
		Version:   "1",
		UpdatedAt: time.Now().UTC(),
		Pins:      s.records,
	}
	data, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal pins file: %w", err)
	}
	data = append(data, '\n')

	tmp := fmt.Sprintf("%s.tmp.%d", s.path, time.Now().UnixNano())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp pins file: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		// Fallback for locked target on Windows.
		_ = os.Remove(tmp)
		if err2 := os.WriteFile(s.path, data, 0o600); err2 != nil {
			return fmt.Errorf("persist pins file: %w", err2)
		}
	}
	if fi, err := os.Stat(s.path); err == nil {
		s.modTime = fi.ModTime()
	}
	return nil
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}
