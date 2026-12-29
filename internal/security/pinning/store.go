package pinning

import (
	"bytes"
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

	"github.com/saintose1/mcp-guard/internal/filetxn"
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

// ErrPinConflict is returned when an operator mutation targets a stale pin revision or pending hash.
var ErrPinConflict = errors.New("pin revision or pending hash conflict")

// PinRecord persists cryptographic pin metadata and any pending mutation diff for a tool.
type PinRecord struct {
	Server          string        `json:"server"`
	Tool            string        `json:"tool"`
	Hash            string        `json:"hash"`
	Status          PinStatus     `json:"status"`
	Mode            string        `json:"mode"`
	Revision        uint64        `json:"revision,omitempty"`
	ResetGeneration uint64        `json:"reset_generation,omitempty"`
	FirstSeen       time.Time     `json:"first_seen"`
	LastSeen        time.Time     `json:"last_seen"`
	Snapshot        ToolSnapshot  `json:"snapshot"`
	PendingHash     string        `json:"pending_hash,omitempty"`
	PendingSnapshot *ToolSnapshot `json:"pending_snapshot,omitempty"`
	Diff            string        `json:"diff,omitempty"`
	PoisonedReason  string        `json:"poisoned_reason,omitempty"`
}

// VerificationResult summarizes the outcome of verifying a tool against the pin store.
type VerificationResult struct {
	Allowed   bool      `json:"allowed"`
	Status    PinStatus `json:"status"`
	IsNew     bool      `json:"is_new"`
	IsRugPull bool      `json:"is_rug_pull"`
	Revision  uint64    `json:"revision,omitempty"`
	OldHash   string    `json:"old_hash,omitempty"`
	NewHash   string    `json:"new_hash"`
	Diff      string    `json:"diff,omitempty"`
	Reason    string    `json:"reason"`
}

type lockFile struct {
	Version         string                `json:"version"`
	Revision        uint64                `json:"revision,omitempty"`
	ResetGeneration uint64                `json:"reset_generation,omitempty"`
	UpdatedAt       time.Time             `json:"updated_at"`
	Pins            map[string]*PinRecord `json:"pins"`
	Deleted         map[string]uint64     `json:"deleted,omitempty"`
}

type storeState struct {
	revision uint64
	resetGen uint64
	records  map[string]*PinRecord
	deleted  map[string]uint64
}

// Store is a thread-safe cryptographic tool pin store persisted as a JSON lockfile.
type Store struct {
	mu       sync.Mutex
	path     string
	revision uint64
	resetGen uint64
	records  map[string]*PinRecord
	deleted  map[string]uint64
}

// NewStore opens or creates a pin store at path. If path is empty, it runs in-memory only.
func NewStore(path string) (*Store, error) {
	s := &Store{
		path:    path,
		records: make(map[string]*PinRecord),
		deleted: make(map[string]uint64),
	}
	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("create pins directory: %w", err)
		}
		if err := s.Reload(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// pinKey encodes (server, tool) injectively (MG-072). Standard names without "::" keep
// the readable "server::tool" format for lockfile compatibility; names containing "::"
// or starting with "v2:" use length-prefixed encoding so ("a::b","c") != ("a","b::c").
func pinKey(server, tool string) string {
	if !strings.Contains(server, "::") && !strings.Contains(tool, "::") && !strings.HasPrefix(server, "v2:") {
		return server + "::" + tool
	}
	return fmt.Sprintf("v2:%d:%s:%s", len(server), server, tool)
}

func validPinStatus(st PinStatus) bool {
	switch st {
	case StatusApproved, StatusTOFU, StatusQuarantined, StatusRugPull, StatusRevoked:
		return true
	default:
		return false
	}
}

func validPinMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "tofu", "quarantine", "strict":
		return true
	default:
		return false
	}
}

func clonePinRecord(rec *PinRecord) *PinRecord {
	if rec == nil {
		return nil
	}
	cp := *rec
	if rec.PendingSnapshot != nil {
		sc := *rec.PendingSnapshot
		cp.PendingSnapshot = &sc
	}
	return &cp
}

func (s *Store) cloneStateLocked() *storeState {
	st := &storeState{
		revision: s.revision,
		resetGen: s.resetGen,
		records:  make(map[string]*PinRecord, len(s.records)),
		deleted:  make(map[string]uint64, len(s.deleted)),
	}
	for k, rec := range s.records {
		st.records[k] = clonePinRecord(rec)
	}
	for k, rev := range s.deleted {
		st.deleted[k] = rev
	}
	return st
}

// Verify checks a tool definition from tools/list against the pin store according to mode
// ("tofu", "quarantine", or "strict"). Diff computation on mutations runs outside the lock.
func (s *Store) Verify(server string, tool protocol.Tool, mode string) (VerificationResult, error) {
	if server == "" || tool.Name == "" {
		return VerificationResult{}, errors.New("missing server or tool name")
	}
	hash, snap, err := ComputeHash(tool)
	if err != nil {
		return VerificationResult{}, err
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "tofu"
	}
	switch mode {
	case "tofu", "quarantine", "strict":
	default:
		return VerificationResult{}, fmt.Errorf("unknown pinning mode %q", mode)
	}

	var cachedDiffOldHash string
	var cachedDiff string

	for attempt := 0; attempt < 3; attempt++ {
		tx, release, err := s.begin()
		if err != nil {
			return VerificationResult{}, err
		}

		now := time.Now().UTC()
		key := pinKey(server, tool.Name)
		rec, exists := tx.records[key]

		if !exists {
			tx.revision++
			delete(tx.deleted, key)
			switch mode {
			case "tofu":
				tx.records[key] = &PinRecord{
					Server:          server,
					Tool:            tool.Name,
					Hash:            hash,
					Status:          StatusTOFU,
					Mode:            mode,
					Revision:        tx.revision,
					ResetGeneration: tx.resetGen,
					FirstSeen:       now,
					LastSeen:        now,
					Snapshot:        snap,
				}
				if err := s.commit(tx); err != nil {
					release()
					return VerificationResult{}, err
				}
				rev := tx.revision
				release()
				return VerificationResult{
					Allowed:  true,
					Status:   StatusTOFU,
					IsNew:    true,
					Revision: rev,
					NewHash:  hash,
					Reason:   fmt.Sprintf("New tool %q pinned on first use (TOFU): sha256:%s", tool.Name, shortHash(hash)),
				}, nil

			case "quarantine", "strict":
				snapCopy := snap
				tx.records[key] = &PinRecord{
					Server:          server,
					Tool:            tool.Name,
					Hash:            "",
					Status:          StatusQuarantined,
					Mode:            mode,
					Revision:        tx.revision,
					ResetGeneration: tx.resetGen,
					FirstSeen:       now,
					LastSeen:        now,
					PendingHash:     hash,
					PendingSnapshot: &snapCopy,
				}
				if err := s.commit(tx); err != nil {
					release()
					return VerificationResult{}, err
				}
				rev := tx.revision
				release()
				reason := fmt.Sprintf("New tool %q quarantined pending approval (sha256:%s)", tool.Name, shortHash(hash))
				if mode == "strict" {
					reason = fmt.Sprintf("Unapproved tool %q blocked in strict pinning mode (sha256:%s)", tool.Name, shortHash(hash))
				}
				return VerificationResult{
					Allowed:  false,
					Status:   StatusQuarantined,
					IsNew:    true,
					Revision: rev,
					NewHash:  hash,
					Reason:   reason,
				}, nil
			}
		}

		rec.LastSeen = now

		if rec.Status == StatusRevoked {
			if err := s.commit(tx); err != nil {
				release()
				return VerificationResult{}, err
			}
			rev := rec.Revision
			oldH := rec.Hash
			release()
			return VerificationResult{
				Allowed:  false,
				Status:   StatusRevoked,
				Revision: rev,
				OldHash:  oldH,
				NewHash:  hash,
				Reason:   fmt.Sprintf("Tool %q pin has been explicitly revoked", tool.Name),
			}, nil
		}

		if rec.Status == StatusQuarantined {
			snapCopy := snap
			if rec.PendingHash != hash {
				tx.revision++
				rec.Revision = tx.revision
			}
			rec.PendingHash = hash
			rec.PendingSnapshot = &snapCopy
			rec.ResetGeneration = tx.resetGen
			if err := s.commit(tx); err != nil {
				release()
				return VerificationResult{}, err
			}
			rev := rec.Revision
			oldH := rec.Hash
			release()
			return VerificationResult{
				Allowed:  false,
				Status:   StatusQuarantined,
				Revision: rev,
				OldHash:  oldH,
				NewHash:  hash,
				Reason:   fmt.Sprintf("Tool %q is quarantined awaiting manual approval (sha256:%s)", tool.Name, shortHash(hash)),
			}, nil
		}

		// In strict or quarantine mode, unapproved TOFU-only records require explicit approval.
		if (mode == "strict" || mode == "quarantine") && rec.Status != StatusApproved && rec.Status != StatusRugPull {
			rev := rec.Revision
			st := rec.Status
			oldH := rec.Hash
			release()
			return VerificationResult{
				Allowed:  false,
				Status:   st,
				Revision: rev,
				OldHash:  oldH,
				NewHash:  hash,
				Reason:   fmt.Sprintf("Tool %q is not explicitly approved for %s mode (status=%s)", tool.Name, mode, st),
			}, nil
		}

		// Compare cryptographic hashes.
		if rec.Hash != hash {
			// Compute potentially expensive diff OUTSIDE mutex and file lock (MG-030).
			if cachedDiffOldHash != rec.Hash {
				oldSnap := rec.Snapshot
				oldHash := rec.Hash
				release()
				cachedDiff = ComputeDiff(oldSnap, snap)
				cachedDiffOldHash = oldHash
				continue
			}

			snapCopy := snap
			tx.revision++
			rec.Revision = tx.revision
			rec.ResetGeneration = tx.resetGen
			rec.Status = StatusRugPull
			rec.PendingHash = hash
			rec.PendingSnapshot = &snapCopy
			rec.Diff = cachedDiff
			if err := s.commit(tx); err != nil {
				release()
				return VerificationResult{}, err
			}
			rev := rec.Revision
			oldH := rec.Hash
			diff := rec.Diff
			release()
			return VerificationResult{
				Allowed:   false,
				Status:    StatusRugPull,
				IsRugPull: true,
				Revision:  rev,
				OldHash:   oldH,
				NewHash:   hash,
				Diff:      diff,
				Reason: fmt.Sprintf(
					"RUG PULL DETECTED on %s/%s: SHA-256 changed from %s to %s",
					server, tool.Name, shortHash(oldH), shortHash(hash),
				),
			}, nil
		}

		// If previously flagged as Rug Pull, stay fail-closed until explicitly approved or reset.
		if rec.Status == StatusRugPull {
			rev := rec.Revision
			oldH := rec.Hash
			diff := rec.Diff
			release()
			return VerificationResult{
				Allowed:   false,
				Status:    StatusRugPull,
				IsRugPull: true,
				Revision:  rev,
				OldHash:   oldH,
				NewHash:   hash,
				Diff:      diff,
				Reason:    fmt.Sprintf("Tool %q remains quarantined after prior Rug Pull alert; review and approve to re-enable", tool.Name),
			}, nil
		}

		if err := s.commit(tx); err != nil {
			release()
			return VerificationResult{}, err
		}
		rev := rec.Revision
		st := rec.Status
		oldH := rec.Hash
		release()
		return VerificationResult{
			Allowed:  true,
			Status:   st,
			Revision: rev,
			OldHash:  oldH,
			NewHash:  hash,
			Reason:   "Tool signature matches pinned SHA-256 hash",
		}, nil
	}

	return VerificationResult{}, errors.New("pin verification conflicted repeatedly under concurrent updates")
}

// VerifyBatch verifies an entire tools/list page in a single locked transaction (at most one
// file rewrite instead of N rewrites for N tools) and skips disk writes when all tools already
// match with fresh LastSeen timestamps (MG-073).
func (s *Store) VerifyBatch(server string, tools []protocol.Tool, mode string) ([]VerificationResult, bool, error) {
	if len(tools) == 0 {
		return nil, false, nil
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "tofu"
	}

	type precomputed struct {
		tool protocol.Tool
		hash string
		snap ToolSnapshot
	}
	items := make([]precomputed, len(tools))
	for i, t := range tools {
		h, snap, err := ComputeHash(t)
		if err != nil {
			return nil, false, err
		}
		items[i] = precomputed{tool: t, hash: h, snap: snap}
	}

	// Cache any diffs computed outside the lock by (key -> oldHash -> diff).
	diffCache := make(map[string]struct {
		oldHash string
		diff    string
	})

	for attempt := 0; attempt < 4; attempt++ {
		tx, release, err := s.begin()
		if err != nil {
			return nil, false, err
		}

		// First pass: check whether any Rug Pull needs a diff computed outside the lock.
		type diffJob struct {
			key     string
			oldHash string
			oldSnap ToolSnapshot
			newSnap ToolSnapshot
		}
		var pendingDiffs []diffJob
		for _, it := range items {
			key := pinKey(server, it.tool.Name)
			if rec, exists := tx.records[key]; exists && rec.Hash != "" && rec.Hash != it.hash {
				if cached, ok := diffCache[key]; !ok || cached.oldHash != rec.Hash {
					pendingDiffs = append(pendingDiffs, diffJob{
						key:     key,
						oldHash: rec.Hash,
						oldSnap: rec.Snapshot,
						newSnap: it.snap,
					})
				}
			}
		}
		if len(pendingDiffs) > 0 {
			release()
			for _, j := range pendingDiffs {
				diffCache[j.key] = struct {
					oldHash string
					diff    string
				}{oldHash: j.oldHash, diff: ComputeDiff(j.oldSnap, j.newSnap)}
			}
			continue
		}

		now := time.Now().UTC()
		results := make([]VerificationResult, len(items))
		dirty := false
		changedState := false

		for i, it := range items {
			key := pinKey(server, it.tool.Name)
			rec, exists := tx.records[key]

			if !exists {
				status := StatusTOFU
				allowed := true
				reason := fmt.Sprintf("First-time TOFU pin recorded for %s/%s (%s)", server, it.tool.Name, shortHash(it.hash))
				if mode == "strict" || mode == "quarantine" {
					status = StatusQuarantined
					allowed = false
					reason = fmt.Sprintf("New tool %q quarantined pending explicit approval (mode=%s)", it.tool.Name, mode)
				}
				tx.revision++
				newRec := &PinRecord{
					Server:          server,
					Tool:            it.tool.Name,
					Hash:            it.hash,
					Status:          status,
					Mode:            mode,
					Revision:        tx.revision,
					ResetGeneration: tx.resetGen,
					FirstSeen:       now,
					LastSeen:        now,
					Snapshot:        it.snap,
				}
				if !allowed {
					snapCopy := it.snap
					newRec.PendingHash = it.hash
					newRec.PendingSnapshot = &snapCopy
				}
				tx.records[key] = newRec
				delete(tx.deleted, key)
				dirty = true
				changedState = true
				results[i] = VerificationResult{
					Allowed:  allowed,
					Status:   status,
					IsNew:    true,
					Revision: newRec.Revision,
					NewHash:  it.hash,
					Reason:   reason,
				}
				continue
			}

			if rec.PoisonedReason != "" && rec.Status != StatusApproved {
				results[i] = VerificationResult{
					Allowed:  false,
					Status:   rec.Status,
					Revision: rec.Revision,
					OldHash:  rec.Hash,
					NewHash:  it.hash,
					Reason:   fmt.Sprintf("Tool %q remains quarantined due to prior poisoning detection: %s", it.tool.Name, rec.PoisonedReason),
				}
				continue
			}

			if rec.Status == StatusRevoked {
				results[i] = VerificationResult{
					Allowed:  false,
					Status:   StatusRevoked,
					Revision: rec.Revision,
					OldHash:  rec.Hash,
					NewHash:  it.hash,
					Reason:   fmt.Sprintf("Tool %q pin has been explicitly revoked", it.tool.Name),
				}
				continue
			}

			if rec.Status == StatusQuarantined || (rec.Status == StatusTOFU && (mode == "strict" || mode == "quarantine")) {
				if rec.PendingHash != it.hash {
					snapCopy := it.snap
					tx.revision++
					rec.Revision = tx.revision
					rec.ResetGeneration = tx.resetGen
					rec.PendingHash = it.hash
					rec.PendingSnapshot = &snapCopy
					rec.LastSeen = now
					dirty = true
					changedState = true
				}
				results[i] = VerificationResult{
					Allowed:  false,
					Status:   rec.Status,
					Revision: rec.Revision,
					OldHash:  rec.Hash,
					NewHash:  it.hash,
					Reason:   fmt.Sprintf("Tool %q is not explicitly approved for %s mode (status=%s)", it.tool.Name, mode, rec.Status),
				}
				continue
			}

			if rec.Hash != it.hash {
				snapCopy := it.snap
				tx.revision++
				rec.Revision = tx.revision
				rec.ResetGeneration = tx.resetGen
				rec.Status = StatusRugPull
				rec.PendingHash = it.hash
				rec.PendingSnapshot = &snapCopy
				rec.Diff = diffCache[key].diff
				rec.LastSeen = now
				dirty = true
				changedState = true
				results[i] = VerificationResult{
					Allowed:   false,
					Status:    StatusRugPull,
					IsRugPull: true,
					Revision:  rec.Revision,
					OldHash:   rec.Hash,
					NewHash:   it.hash,
					Diff:      rec.Diff,
					Reason: fmt.Sprintf(
						"RUG PULL DETECTED on %s/%s: SHA-256 changed from %s to %s",
						server, it.tool.Name, shortHash(rec.Hash), shortHash(it.hash),
					),
				}
				continue
			}

			if rec.Status == StatusRugPull {
				results[i] = VerificationResult{
					Allowed:   false,
					Status:    StatusRugPull,
					IsRugPull: true,
					Revision:  rec.Revision,
					OldHash:   rec.Hash,
					NewHash:   it.hash,
					Diff:      rec.Diff,
					Reason:    fmt.Sprintf("Tool %q remains quarantined after prior Rug Pull alert; review and approve to re-enable", it.tool.Name),
				}
				continue
			}

			// Avoid rewriting the entire lockfile on every benign match when LastSeen is fresh (<60s).
			if now.Sub(rec.LastSeen) > time.Minute {
				rec.LastSeen = now
				dirty = true
			}
			results[i] = VerificationResult{
				Allowed:  true,
				Status:   rec.Status,
				Revision: rec.Revision,
				OldHash:  rec.Hash,
				NewHash:  it.hash,
				Reason:   "Tool signature matches pinned SHA-256 hash",
			}
		}

		if dirty {
			if err := s.commit(tx); err != nil {
				release()
				return nil, false, err
			}
		}
		release()
		return results, changedState, nil
	}

	return nil, false, errors.New("pin batch verification conflicted repeatedly under concurrent updates")
}

// MarkPoisoned records a tool as quarantined in the pin store because tool poisoning
// was detected, ensuring the block survives proxy process restarts (MG-028).
func (s *Store) MarkPoisoned(server string, tool protocol.Tool, mode, reason string) error {
	if server == "" || tool.Name == "" {
		return errors.New("missing server or tool name")
	}
	hash, snap, err := ComputeHash(tool)
	if err != nil {
		return err
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "tofu"
	}

	tx, release, err := s.begin()
	if err != nil {
		return err
	}
	defer release()

	now := time.Now().UTC()
	key := pinKey(server, tool.Name)
	tx.revision++
	delete(tx.deleted, key)
	snapCopy := snap

	if rec, exists := tx.records[key]; exists {
		rec.LastSeen = now
		rec.Revision = tx.revision
		rec.ResetGeneration = tx.resetGen
		rec.Status = StatusQuarantined
		rec.PendingHash = hash
		rec.PendingSnapshot = &snapCopy
		rec.PoisonedReason = reason
	} else {
		tx.records[key] = &PinRecord{
			Server:          server,
			Tool:            tool.Name,
			Hash:            "",
			Status:          StatusQuarantined,
			Mode:            mode,
			Revision:        tx.revision,
			ResetGeneration: tx.resetGen,
			FirstSeen:       now,
			LastSeen:        now,
			PendingHash:     hash,
			PendingSnapshot: &snapCopy,
			PoisonedReason:  reason,
		}
	}
	return s.commit(tx)
}

// IsCallAllowed verifies whether a direct tools/call invocation is permitted
// based on the tool's pin record and pinning mode.
func (s *Store) IsCallAllowed(server, toolName, mode string) (bool, string) {
	return s.IsCallAllowedForHash(server, toolName, mode, "")
}

// IsCallAllowedForHash verifies whether a tools/call invocation is permitted and,
// when expectedHash is non-empty, confirms the persisted pin still matches that exact hash.
func (s *Store) IsCallAllowedForHash(server, toolName, mode, expectedHash string) (bool, string) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "tofu"
	}

	tx, release, err := s.begin()
	if err != nil {
		return false, "pin store unavailable: " + err.Error()
	}
	defer release()
	s.publishLocked(tx)

	rec, exists := tx.records[pinKey(server, toolName)]
	if !exists {
		if mode == "strict" || mode == "quarantine" {
			return false, fmt.Sprintf("Tool %q is not pinned/approved (mode=%s)", toolName, mode)
		}
		if expectedHash != "" {
			return false, fmt.Sprintf("Tool %q pin was removed after catalog inspection", toolName)
		}
		return true, ""
	}

	if rec.PoisonedReason != "" && rec.Status != StatusApproved {
		return false, fmt.Sprintf("Tool %q is quarantined due to tool poisoning: %s", toolName, rec.PoisonedReason)
	}

	switch rec.Status {
	case StatusApproved:
		if expectedHash != "" && rec.Hash != expectedHash {
			return false, fmt.Sprintf("Tool %q pinned hash changed since catalog inspection", toolName)
		}
		return true, ""
	case StatusTOFU:
		if mode == "strict" || mode == "quarantine" {
			return false, fmt.Sprintf("Tool %q requires explicit approval in %s mode", toolName, mode)
		}
		if expectedHash != "" && rec.Hash != expectedHash {
			return false, fmt.Sprintf("Tool %q pinned hash changed since catalog inspection", toolName)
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
	return s.ApproveExpected(server, toolName, "", 0)
}

// ApproveExpected marks a tool pin as explicitly approved after verifying optional
// optimistic-concurrency guards (expectedPendingHash and expectedRevision).
func (s *Store) ApproveExpected(server, toolName, expectedPendingHash string, expectedRevision uint64) (*PinRecord, error) {
	tx, release, err := s.begin()
	if err != nil {
		return nil, err
	}
	defer release()

	key := pinKey(server, toolName)
	rec, exists := tx.records[key]
	if !exists {
		return nil, fmt.Errorf("pin not found for %s/%s", server, toolName)
	}
	if expectedRevision > 0 && rec.Revision != expectedRevision {
		return nil, fmt.Errorf("%w: expected revision %d, current revision %d", ErrPinConflict, expectedRevision, rec.Revision)
	}
	if expectedPendingHash != "" {
		observed := rec.PendingHash
		if observed == "" {
			observed = rec.Hash
		}
		if observed != expectedPendingHash {
			return nil, fmt.Errorf("%w: expected pending hash %s, current %s", ErrPinConflict, shortHash(expectedPendingHash), shortHash(observed))
		}
	}

	candidateHash := rec.PendingHash
	if candidateHash == "" {
		candidateHash = rec.Hash
	}
	if !IsValidSHA256Hex(candidateHash) {
		return nil, fmt.Errorf("cannot approve %s/%s: invalid or incomplete SHA-256 hash %q", server, toolName, ShortHash(candidateHash))
	}

	if rec.PendingHash != "" {
		rec.Hash = rec.PendingHash
		if rec.PendingSnapshot != nil {
			rec.Snapshot = *rec.PendingSnapshot
		}
		rec.PendingHash = ""
		rec.PendingSnapshot = nil
	}
	tx.revision++
	rec.Revision = tx.revision
	rec.ResetGeneration = tx.resetGen
	rec.Diff = ""
	rec.PoisonedReason = ""
	rec.Status = StatusApproved
	rec.LastSeen = time.Now().UTC()

	if err := s.commit(tx); err != nil {
		return nil, err
	}
	return clonePinRecord(rec), nil
}

// Revoke blocks a tool pin until re-approved or reset.
func (s *Store) Revoke(server, toolName string) (*PinRecord, error) {
	return s.RevokeExpected(server, toolName, 0)
}

// RevokeExpected revokes a tool pin after checking an optional expectedRevision.
func (s *Store) RevokeExpected(server, toolName string, expectedRevision uint64) (*PinRecord, error) {
	tx, release, err := s.begin()
	if err != nil {
		return nil, err
	}
	defer release()

	key := pinKey(server, toolName)
	rec, exists := tx.records[key]
	if !exists {
		return nil, fmt.Errorf("pin not found for %s/%s", server, toolName)
	}
	if expectedRevision > 0 && rec.Revision != expectedRevision {
		return nil, fmt.Errorf("%w: expected revision %d, current revision %d", ErrPinConflict, expectedRevision, rec.Revision)
	}
	tx.revision++
	rec.Revision = tx.revision
	rec.ResetGeneration = tx.resetGen
	rec.Status = StatusRevoked
	rec.LastSeen = time.Now().UTC()

	if err := s.commit(tx); err != nil {
		return nil, err
	}
	return clonePinRecord(rec), nil
}

// Reset requires a server scope or an explicit all request.
func (s *Store) Reset(server, toolName string, all bool) error {
	if !ValidReset(server, toolName, all) {
		return errors.New("invalid pin reset scope")
	}
	tx, release, err := s.begin()
	if err != nil {
		return err
	}
	defer release()

	tx.revision++
	if all {
		tx.resetGen++
		tx.records = make(map[string]*PinRecord)
		tx.deleted = make(map[string]uint64)
	} else if server != "" && toolName != "" {
		k := pinKey(server, toolName)
		delete(tx.records, k)
		tx.deleted[k] = tx.revision
	} else if server != "" {
		for k, rec := range tx.records {
			if rec.Server == server {
				delete(tx.records, k)
				tx.deleted[k] = tx.revision
			}
		}
	}
	return s.commit(tx)
}

// Reload forces a fresh reload of pin records from the lockfile on disk.
func (s *Store) Reload() error {
	tx, release, err := s.begin()
	if err != nil {
		return err
	}
	defer release()
	s.publishLocked(tx)
	return nil
}

// MergeRecords upserts synced pin records (e.g. from child wrap/demo instances)
// into this store while rejecting stale snapshots from earlier reset generations,
// deleted tombstones, or older revisions that would revert operator decisions.
func (s *Store) MergeRecords(records []PinRecord) error {
	tx, release, err := s.begin()
	if err != nil {
		return err
	}
	defer release()

	changed := false
	for _, rec := range records {
		if rec.Server == "" || rec.Tool == "" {
			continue
		}
		if rec.Status != "" && !validPinStatus(rec.Status) {
			continue
		}
		if !validPinMode(rec.Mode) {
			continue
		}
		if rec.Hash != "" && !IsValidSHA256Hex(rec.Hash) {
			continue
		}
		if rec.PendingHash != "" && !IsValidSHA256Hex(rec.PendingHash) {
			continue
		}
		// Reject stale snapshots from an older reset generation.
		if rec.ResetGeneration < tx.resetGen {
			continue
		}

		key := pinKey(rec.Server, rec.Tool)
		// Reject stale snapshots for keys deleted at or after this record's revision.
		if delRev, wasDeleted := tx.deleted[key]; wasDeleted {
			if rec.Revision == 0 || rec.Revision <= delRev {
				continue
			}
		}

		cp := clonePinRecord(&rec)
		existing, ok := tx.records[key]
		if !ok {
			tx.revision++
			if cp.Revision == 0 {
				cp.Revision = tx.revision
			} else if cp.Revision > tx.revision {
				tx.revision = cp.Revision
			}
			cp.ResetGeneration = tx.resetGen
			delete(tx.deleted, key)
			tx.records[key] = cp
			changed = true
			continue
		}

		if shouldReplaceOnMerge(existing, cp) {
			tx.revision++
			if cp.Revision < tx.revision {
				cp.Revision = tx.revision
			} else {
				tx.revision = cp.Revision
			}
			cp.ResetGeneration = tx.resetGen
			tx.records[key] = cp
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.commit(tx)
}

func shouldReplaceOnMerge(existing, incoming *PinRecord) bool {
	if incoming.ResetGeneration < existing.ResetGeneration {
		return false
	}
	if incoming.ResetGeneration > existing.ResetGeneration {
		return true
	}
	// Revision strictly orders mutations regardless of identical timestamps.
	if incoming.Revision > 0 || existing.Revision > 0 {
		if incoming.Revision < existing.Revision {
			return false
		}
		if incoming.Revision > existing.Revision {
			return true
		}
		// Equal revision: never revert an operator decision (approved/revoked) via stale sync.
		if existing.Status == StatusApproved || existing.Status == StatusRevoked {
			return false
		}
		// Allow newly detected rug pull on the same base revision if hash/pending changed.
		if incoming.Status == StatusRugPull && existing.Status != StatusRugPull && incoming.Hash == existing.Hash {
			return true
		}
		return false
	}
	// Both legacy revision==0: preserve operator decisions unless strictly newer.
	if existing.Status == StatusApproved || existing.Status == StatusRevoked {
		return incoming.LastSeen.After(existing.LastSeen)
	}
	return incoming.LastSeen.After(existing.LastSeen) || incoming.Status == StatusRugPull
}

// List returns a deterministically sorted snapshot of all pin records.
func (s *Store) List() []PinRecord {
	records, err := s.Snapshot()
	if err != nil {
		return nil
	}
	return records
}

// Snapshot returns a fresh snapshot or the read error. List returns nil on failure.
func (s *Store) Snapshot() ([]PinRecord, error) {
	tx, release, err := s.begin()
	if err != nil {
		return nil, err
	}
	defer release()
	s.publishLocked(tx)

	out := make([]PinRecord, 0, len(tx.records))
	for _, rec := range tx.records {
		out = append(out, *clonePinRecord(rec))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Server != out[j].Server {
			return out[i].Server < out[j].Server
		}
		return out[i].Tool < out[j].Tool
	})
	return out, nil
}

// begin serializes the whole read/modify/replace sequence. A fresh decode (or clone
// for in-memory stores) serves as the private working copy; only a successful commit
// publishes mutations to s.
func (s *Store) begin() (*storeState, func(), error) {
	s.mu.Lock()
	if s.path == "" {
		return s.cloneStateLocked(), s.mu.Unlock, nil
	}
	lock, err := filetxn.Lock(s.path)
	if err != nil {
		s.mu.Unlock()
		return nil, nil, err
	}
	release := func() { lock.Close(); s.mu.Unlock() }
	tx := &storeState{
		records: make(map[string]*PinRecord),
		deleted: make(map[string]uint64),
	}
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return tx, release, nil
	}
	if err != nil {
		release()
		return nil, nil, fmt.Errorf("read pins file: %w", err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		release()
		return nil, nil, errors.New("pins file is empty")
	}

	var lf lockFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&lf); err != nil {
		release()
		return nil, nil, fmt.Errorf("parse pins file: %w", err)
	}
	var trailing any
	if err = dec.Decode(&trailing); err != io.EOF {
		release()
		return nil, nil, errors.New("parse pins file: trailing tokens")
	}

	migratingV1 := false
	switch lf.Version {
	case CurrentLockFileVersion:
	case "1":
		// Legacy v1 hashes omitted outputSchema/extra and used float64 fallback.
		// Migrate fail-closed into quarantined records requiring explicit confirmation (MG-029).
		migratingV1 = true
	default:
		release()
		return nil, nil, fmt.Errorf("incompatible pins lockfile version %q (expected %q)", lf.Version, CurrentLockFileVersion)
	}

	if lf.Pins == nil {
		release()
		return nil, nil, errors.New("missing pins map")
	}

	maxRev := lf.Revision
	for key, rec := range lf.Pins {
		if err := validatePersistedRecord(key, rec, migratingV1); err != nil {
			release()
			return nil, nil, err
		}
		if rec.Revision > maxRev {
			maxRev = rec.Revision
		}
		if migratingV1 && (rec.Status == StatusApproved || rec.Status == StatusTOFU) {
			rec.Status = StatusQuarantined
			if rec.PendingHash == "" {
				rec.PendingHash = rec.Hash
			}
			if rec.PendingSnapshot == nil {
				snapCopy := rec.Snapshot
				rec.PendingSnapshot = &snapCopy
			}
			rec.Hash = ""
			rec.Diff = "Migrated from lockfile v1 (requires confirmation under v2 canonical snapshot)"
		}
	}
	for _, delRev := range lf.Deleted {
		if delRev > maxRev {
			maxRev = delRev
		}
	}
	tx.revision = maxRev
	tx.resetGen = lf.ResetGeneration
	tx.records = lf.Pins
	if lf.Deleted != nil {
		tx.deleted = lf.Deleted
	}
	return tx, release, nil
}

func validatePersistedRecord(key string, rec *PinRecord, migratingV1 bool) error {
	if rec == nil {
		return fmt.Errorf("invalid pin record %q: nil entry", key)
	}
	if strings.TrimSpace(rec.Server) == "" || strings.TrimSpace(rec.Tool) == "" {
		return fmt.Errorf("invalid pin record %q: missing server or tool", key)
	}
	if key != pinKey(rec.Server, rec.Tool) {
		return fmt.Errorf("invalid pin record %q: key mismatch for %s/%s", key, rec.Server, rec.Tool)
	}
	if !validPinStatus(rec.Status) {
		return fmt.Errorf("invalid pin record %q: unknown status %q", key, rec.Status)
	}
	if !validPinMode(rec.Mode) {
		return fmt.Errorf("invalid pin record %q: unknown mode %q", key, rec.Mode)
	}
	if (rec.Status == StatusApproved || rec.Status == StatusTOFU) && strings.TrimSpace(rec.Hash) == "" {
		return fmt.Errorf("invalid pin record %q: active pin missing hash", key)
	}
	if !migratingV1 {
		if rec.Hash != "" && !IsValidSHA256Hex(rec.Hash) {
			return fmt.Errorf("invalid pin record %q: malformed SHA-256 hash", key)
		}
		if rec.PendingHash != "" && !IsValidSHA256Hex(rec.PendingHash) {
			return fmt.Errorf("invalid pin record %q: malformed pending SHA-256 hash", key)
		}
	}
	if rec.Snapshot.Name != "" && rec.Snapshot.Name != rec.Tool {
		return fmt.Errorf("invalid pin record %q: snapshot name %q does not match tool %q", key, rec.Snapshot.Name, rec.Tool)
	}
	if rec.PendingSnapshot != nil && rec.PendingSnapshot.Name != "" && rec.PendingSnapshot.Name != rec.Tool {
		return fmt.Errorf("invalid pin record %q: pending snapshot name %q does not match tool %q", key, rec.PendingSnapshot.Name, rec.Tool)
	}
	return nil
}

func (s *Store) publishLocked(tx *storeState) {
	s.revision = tx.revision
	s.resetGen = tx.resetGen
	s.records = tx.records
	s.deleted = tx.deleted
}

func (s *Store) commit(tx *storeState) error {
	if s.path == "" {
		s.publishLocked(tx)
		return nil
	}
	lf := lockFile{
		Version:         CurrentLockFileVersion,
		Revision:        tx.revision,
		ResetGeneration: tx.resetGen,
		UpdatedAt:       time.Now().UTC(),
		Pins:            tx.records,
		Deleted:         tx.deleted,
	}
	err := filetxn.Write(s.path, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(lf)
	})
	if err == nil {
		s.publishLocked(tx)
	}
	return err
}

// IsValidSHA256Hex reports whether h is a 64-character hexadecimal SHA-256 digest.
func IsValidSHA256Hex(h string) bool {
	if len(h) != 64 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// ShortHash formats a hash prefix safely without panicking on empty or short strings (MG-051).
func ShortHash(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return "<none>"
	}
	if len(h) <= 16 {
		return h
	}
	return h[:16]
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}

func ValidReset(server, tool string, all bool) bool {
	if all {
		return server == "" && tool == ""
	}
	return strings.TrimSpace(server) != "" && (tool == "" || strings.TrimSpace(tool) != "")
}
