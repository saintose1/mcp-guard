package hub

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/saintose1/mcp-guard/internal/security/pinning"
)

const (
	HeaderAuthToken = "X-MCP-Guard-Token"
	ServiceName     = "mcp-guard-hub"
)

// HealthResponse is returned by GET /api/health.
type HealthResponse struct {
	Status  string `json:"status"`
	Service string `json:"service"`
	Version string `json:"version"`
}

// ResolveApprovalPayload is sent to POST /api/approvals/resolve.
type ResolveApprovalPayload struct {
	ID       string `json:"id"`
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

// PinMutationPayload is sent to POST /api/pins/approve, /revoke, or /reset.
type PinMutationPayload struct {
	Server string `json:"server"`
	Tool   string `json:"tool"`
}

// PinSyncPayload is sent to POST /api/pins/sync by child wrap/demo instances.
type PinSyncPayload struct {
	Pins []pinning.PinRecord `json:"pins,omitempty"`
}

// ScanRequest is sent to POST /api/scan.
// Only allowlisted modes ("harnesses", "server", "demo_evil") are permitted;
// arbitrary shell commands are strictly rejected.
type ScanRequest struct {
	Mode    string `json:"mode"`              // harnesses | server | demo_evil
	Harness string `json:"harness,omitempty"` // harness ID when mode == "server"
	Server  string `json:"server,omitempty"`  // server name when mode == "server"
}

// TelemetryBucket aggregates inspected traffic counts inside one time interval.
type TelemetryBucket struct {
	Timestamp time.Time `json:"timestamp"`
	Label     string    `json:"label"`
	Allowed   int       `json:"allowed"`
	Blocked   int       `json:"blocked"`
	Redacted  int       `json:"redacted"`
	RugPull   int       `json:"rug_pull"`
	Total     int       `json:"total"`
}

// TelemetryIncident marks a blocked, rug-pull, or DLP-redacted event on the telemetry chart.
type TelemetryIncident struct {
	BucketIndex int       `json:"bucket_index"`
	Timestamp   time.Time `json:"timestamp"`
	Action      string    `json:"action"`
	Server      string    `json:"server"`
	Tool        string    `json:"tool,omitempty"`
	Rule        string    `json:"rule,omitempty"`
	Reason      string    `json:"reason,omitempty"`
}

// TelemetrySummary provides top-level overview metrics for the selected time window.
type TelemetrySummary struct {
	TotalToday     int      `json:"total_today"`
	AllowedTotal   int      `json:"allowed_total"`
	DeltaPct       *float64 `json:"delta_pct"`
	BlockedTotal   int      `json:"blocked_total"`
	RugPullCount   int      `json:"rug_pull_count"`
	RedactedTotal  int      `json:"redacted_total"`
	PinnedVerified int      `json:"pinned_verified"`
	PinnedTotal    int      `json:"pinned_total"`
}

// TelemetryResponse is returned by GET /api/telemetry.
type TelemetryResponse struct {
	Window    string              `json:"window"`
	Buckets   []TelemetryBucket   `json:"buckets"`
	Incidents []TelemetryIncident `json:"incidents"`
	Summary   TelemetrySummary    `json:"summary"`
}

// LoadOrCreateToken reads an existing local Hub auth token or generates a new 256-bit
// random hex token stored with 0600 permissions.
func LoadOrCreateToken(tokenPath string) (string, error) {
	if tokenPath == "" {
		return generateToken()
	}
	if raw, err := os.ReadFile(tokenPath); err == nil {
		tok := strings.TrimSpace(string(raw))
		if len(tok) >= 32 {
			return tok, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read hub token: %w", err)
	}

	tok, err := generateToken()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(tokenPath), 0o700); err != nil {
		return "", fmt.Errorf("create hub token directory: %w", err)
	}
	// Use O_CREATE|O_EXCL first to avoid clobbering a token concurrently created by another instance.
	f, err := os.OpenFile(tokenPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			if raw, rerr := os.ReadFile(tokenPath); rerr == nil {
				if existing := strings.TrimSpace(string(raw)); len(existing) >= 32 {
					return existing, nil
				}
			}
		}
		if werr := os.WriteFile(tokenPath, []byte(tok+"\n"), 0o600); werr != nil {
			return "", fmt.Errorf("write hub token: %w", werr)
		}
		return tok, nil
	}
	_, _ = f.WriteString(tok + "\n")
	_ = f.Close()
	return tok, nil
}

func generateToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate random hub token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
