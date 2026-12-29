package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/security/pinning"
)

const (
	// DefaultMaxLimiterKeys bounds per-tool state map memory while never evicting
	// keys with an active circuit-breaker cooldown (MG-081).
	DefaultMaxLimiterKeys = 4096
)

type toolTrafficState struct {
	timestamps    []time.Time
	lastCallHash  string
	consecutive   int
	loopStartedAt time.Time
	trippedUntil  time.Time
	lastActivity  time.Time
}

// Limiter enforces per-tool sliding-window rate limits and detects identical-call loops.
type Limiter struct {
	mu      sync.Mutex
	states  map[string]*toolTrafficState
	maxKeys int
	nowFn   func() time.Time
}

// NewLimiter returns a thread-safe rate limiter and loop circuit-breaker.
func NewLimiter() *Limiter {
	return &Limiter{
		states:  make(map[string]*toolTrafficState),
		maxKeys: DefaultMaxLimiterKeys,
		nowFn:   time.Now,
	}
}

// Check evaluates rate limiting and identical-call loop circuit-breaking for a tool invocation.
func (l *Limiter) Check(cfg config.RateLimitConfig, server, tool string, rawArgs json.RawMessage) *Violation {
	if !cfg.Enabled {
		return nil
	}

	key := server + "\x00" + tool
	callHash := fingerprintCall(rawArgs)

	l.mu.Lock()
	defer l.mu.Unlock()

	// Capture timestamp under the lock so per-key slices stay strictly monotonic (MG-081).
	now := l.nowFn().UTC()

	window := time.Duration(cfg.LoopWindowSeconds) * time.Second
	if window <= 0 {
		window = 60 * time.Second
	}
	idleCutoff := time.Minute
	if window > idleCutoff {
		idleCutoff = window
	}

	st, ok := l.states[key]
	if !ok {
		if l.maxKeys > 0 && len(l.states) >= l.maxKeys {
			l.evictIdleLocked(now, idleCutoff)
		}
		st = &toolTrafficState{}
		l.states[key] = st
	}
	st.lastActivity = now

	// 1. Check active circuit-breaker cooldown.
	if !st.trippedUntil.IsZero() && now.Before(st.trippedUntil) {
		remaining := int(st.trippedUntil.Sub(now).Seconds()) + 1
		return &Violation{
			Category: "ratelimit",
			Rule:     "LOOP_CIRCUIT_BREAKER_OPEN",
			Severity: "high",
			Reason:   fmt.Sprintf("Loop circuit-breaker active for %s/%s (%ds remaining)", server, tool, remaining),
			Action:   config.ActionDeny,
		}
	}
	if !st.trippedUntil.IsZero() && !now.Before(st.trippedUntil) {
		// Cooldown expired; reset loop counter.
		st.trippedUntil = time.Time{}
		st.consecutive = 0
		st.lastCallHash = ""
	}

	// 2. Check identical-call loop detector.
	if cfg.LoopThreshold > 0 {
		if st.lastCallHash == callHash && !st.loopStartedAt.IsZero() && now.Sub(st.loopStartedAt) <= window {
			st.consecutive++
		} else {
			st.lastCallHash = callHash
			st.consecutive = 1
			st.loopStartedAt = now
		}
		if st.consecutive >= cfg.LoopThreshold {
			cooldown := time.Duration(cfg.CooldownSeconds) * time.Second
			if cooldown <= 0 {
				cooldown = 30 * time.Second
			}
			st.trippedUntil = now.Add(cooldown)
			return &Violation{
				Category: "ratelimit",
				Rule:     "LOOP_CIRCUIT_BREAKER",
				Severity: "high",
				Reason:   fmt.Sprintf("Loop detected: %d identical consecutive calls to %s/%s (circuit-breaker tripped for %ds)", st.consecutive, server, tool, int(cooldown.Seconds())),
				Action:   config.ActionDeny,
			}
		}
	}

	// 3. Sliding 60-second window rate limit using O(log n) expired-prefix trim (MG-081).
	if cfg.MaxCallsPerMinute > 0 {
		cutoff := now.Add(-1 * time.Minute)
		if len(st.timestamps) > 0 && !st.timestamps[0].After(cutoff) {
			drop := sort.Search(len(st.timestamps), func(i int) bool {
				return st.timestamps[i].After(cutoff)
			})
			if drop >= len(st.timestamps) {
				st.timestamps = st.timestamps[:0]
			} else if drop > 0 {
				// Copy into front periodically to prevent backing-array growth while avoiding O(n) every call.
				st.timestamps = st.timestamps[drop:]
				if cap(st.timestamps) > 64 && len(st.timestamps)*2 < cap(st.timestamps) {
					compacted := make([]time.Time, len(st.timestamps))
					copy(compacted, st.timestamps)
					st.timestamps = compacted
				}
			}
		}
		if len(st.timestamps) >= cfg.MaxCallsPerMinute {
			return &Violation{
				Category: "ratelimit",
				Rule:     "RATE_LIMIT_EXCEEDED",
				Severity: "medium",
				Reason:   fmt.Sprintf("Rate limit exceeded for %s/%s (%d calls/min limit)", server, tool, cfg.MaxCallsPerMinute),
				Action:   config.ActionDeny,
			}
		}
		st.timestamps = append(st.timestamps, now)
	}

	return nil
}

// evictIdleLocked removes expired inactive keys first, and if still at capacity evicts the
// oldest non-tripped key so active circuit-breaker cooldowns are never dropped (MG-081).
func (l *Limiter) evictIdleLocked(now time.Time, idleWindow time.Duration) {
	oldestKey := ""
	var oldestTime time.Time

	for k, st := range l.states {
		// Never evict an active cooldown entry.
		if !st.trippedUntil.IsZero() && now.Before(st.trippedUntil) {
			continue
		}
		if now.Sub(st.lastActivity) > idleWindow {
			delete(l.states, k)
			continue
		}
		if oldestKey == "" || st.lastActivity.Before(oldestTime) {
			oldestKey = k
			oldestTime = st.lastActivity
		}
	}
	if len(l.states) >= l.maxKeys && oldestKey != "" {
		delete(l.states, oldestKey)
	}
}

func fingerprintCall(rawArgs json.RawMessage) string {
	canon, err := pinning.CanonicalJSON(rawArgs)
	if err != nil {
		canon = rawArgs
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:])
}
