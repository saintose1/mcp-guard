package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/security/pinning"
)

type toolTrafficState struct {
	timestamps     []time.Time
	lastCallHash   string
	consecutive    int
	loopStartedAt  time.Time
	trippedUntil   time.Time
}

// Limiter enforces per-tool sliding-window rate limits and detects identical-call loops.
type Limiter struct {
	mu     sync.Mutex
	states map[string]*toolTrafficState
	nowFn  func() time.Time
}

// NewLimiter returns a thread-safe rate limiter and loop circuit-breaker.
func NewLimiter() *Limiter {
	return &Limiter{
		states: make(map[string]*toolTrafficState),
		nowFn:  time.Now,
	}
}

// Check evaluates rate limiting and identical-call loop circuit-breaking for a tool invocation.
func (l *Limiter) Check(cfg config.RateLimitConfig, server, tool string, rawArgs json.RawMessage) *Violation {
	if !cfg.Enabled {
		return nil
	}

	now := l.nowFn().UTC()
	key := server + "::" + tool
	callHash := fingerprintCall(rawArgs)

	l.mu.Lock()
	defer l.mu.Unlock()

	st, ok := l.states[key]
	if !ok {
		st = &toolTrafficState{}
		l.states[key] = st
	}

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
		window := time.Duration(cfg.LoopWindowSeconds) * time.Second
		if window <= 0 {
			window = 60 * time.Second
		}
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

	// 3. Sliding 60-second window rate limit.
	if cfg.MaxCallsPerMinute > 0 {
		cutoff := now.Add(-1 * time.Minute)
		kept := st.timestamps[:0]
		for _, ts := range st.timestamps {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		st.timestamps = kept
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

func fingerprintCall(rawArgs json.RawMessage) string {
	canon, err := pinning.CanonicalJSON(rawArgs)
	if err != nil {
		canon = rawArgs
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:])
}
