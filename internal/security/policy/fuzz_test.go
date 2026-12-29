package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/saintose1/mcp-guard/internal/config"
)

func matchGlobDP(pattern, text string) bool {
	p := []rune(pattern)
	s := []rune(text)
	dp := make([][]bool, len(p)+1)
	for i := range dp {
		dp[i] = make([]bool, len(s)+1)
	}
	dp[0][0] = true
	for i := 1; i <= len(p); i++ {
		if p[i-1] == '*' {
			dp[i][0] = dp[i-1][0]
		}
	}
	for i := 1; i <= len(p); i++ {
		for j := 1; j <= len(s); j++ {
			if p[i-1] == '*' {
				dp[i][j] = dp[i-1][j] || dp[i][j-1]
			} else if p[i-1] == '?' || p[i-1] == s[j-1] {
				dp[i][j] = dp[i-1][j-1]
			}
		}
	}
	return dp[len(p)][len(s)]
}

func TestGlobStarInputIANANetworkAndLimiterEviction(t *testing.T) {
	// MG-080: literal '*' in input string must not break wildcard '*' backtracking.
	if !MatchGlob("*", "*a", false) {
		t.Fatalf("MatchGlob('*', '*a') returned false")
	}
	if !MatchGlob("*b", "**ab", false) {
		t.Fatalf("MatchGlob('*b', '**ab') returned false")
	}
	if !MatchGlob("a*c", "a*bc", false) {
		t.Fatalf("MatchGlob('a*c', 'a*bc') returned false")
	}

	// MG-078: prose with ellipsis ("Loading...") must not be misclassified as traversal.
	fsCfg := config.FilesystemConfig{Enabled: true, BlockTraversal: true, Action: config.ActionDeny}
	if v := CheckFilesystem(fsCfg, map[string]any{"message": "Loading... please wait"}, ""); v != nil {
		t.Fatalf("false positive on ellipsis in prose field: %+v", v)
	}
	if v := CheckFilesystem(fsCfg, map[string]any{"note": "compare v1..v2"}, ""); v != nil {
		t.Fatalf("false positive on range dots in prose field: %+v", v)
	}

	// MG-079: IPv6 zone IDs, NAT64 embedded private IPv4, TEST-NET, and benchmarking ranges blocked.
	netCfg := config.NetworkConfig{Enabled: true, BlockPrivateIPs: true, BlockMetadata: true, Action: config.ActionDeny}
	for _, host := range []string{
		"http://[fe80::1%25eth0]/",
		"http://[64:ff9b::127.0.0.1]/",
		"http://[64:ff9b::169.254.169.254]/",
		"http://198.18.0.1/bench",
		"http://192.0.2.1/doc",
		"http://[2001:db8::1]/doc",
	} {
		if v := CheckNetwork(netCfg, map[string]any{"url": host}, ""); v == nil {
			t.Errorf("expected SSRF block for special-use address %q", host)
		}
	}

	// MG-081: Limiter evicts idle keys under cap without dropping active circuit-breaker cooldowns.
	lim := NewLimiter()
	lim.maxKeys = 4
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	lim.nowFn = func() time.Time { return now }

	rlCfg := config.RateLimitConfig{
		Enabled:           true,
		MaxCallsPerMinute: 100,
		LoopThreshold:     2,
		LoopWindowSeconds: 60,
		CooldownSeconds:   120,
	}
	// Trip circuit breaker on hot key.
	_ = lim.Check(rlCfg, "srv", "tripped", json.RawMessage(`{"a":1}`))
	if v := lim.Check(rlCfg, "srv", "tripped", json.RawMessage(`{"a":1}`)); v == nil || v.Rule != "LOOP_CIRCUIT_BREAKER" {
		t.Fatalf("expected LOOP_CIRCUIT_BREAKER, got %+v", v)
	}
	// Flood with distinct idle keys.
	for i := 0; i < 10; i++ {
		now = now.Add(time.Second)
		_ = lim.Check(rlCfg, "srv", "tool_"+string(rune('a'+i)), json.RawMessage(`{"i":1}`))
	}
	// Tripped key cooldown MUST still be active and map size bounded!
	if v := lim.Check(rlCfg, "srv", "tripped", json.RawMessage(`{"a":1}`)); v == nil || v.Rule != "LOOP_CIRCUIT_BREAKER_OPEN" {
		t.Fatalf("active cooldown was lost during eviction: %+v", v)
	}
	if len(lim.states) > lim.maxKeys+1 {
		t.Fatalf("limiter map exceeded cap: %d", len(lim.states))
	}
}

func FuzzGlobAgainstDP(f *testing.F) {
	for _, tc := range [][2]string{
		{"*", "*a"},
		{"**", "***"},
		{"a*b?c", "a*xxb1c"},
		{"*.env", "prod.env"},
		{"тест*?", "тест123"},
	} {
		f.Add(tc[0], tc[1])
	}
	f.Fuzz(func(t *testing.T, pat, str string) {
		if len(pat) > 64 || len(str) > 64 {
			return
		}
		got := MatchGlob(pat, str, false)
		want := matchGlobDP(pat, str)
		if got != want {
			t.Fatalf("MatchGlob(%q, %q) = %v, DP want %v", pat, str, got, want)
		}
	})
}

func FuzzPathNormalization(f *testing.F) {
	for _, s := range []string{
		"../../.env",
		"%252e%252e%252fetc/passwd",
		`\\server\share\file.txt`,
		`C:relative.txt`,
		"file:///C:/Users/demo/a.txt",
		"src/main.go",
		"a/b\x00c",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 512 {
			return
		}
		decoded, _ := DecodePathIteratively(raw)
		_ = HasTraversalSequence(raw)
		norm := NormalizeSlashPath(decoded)
		if strings.ContainsRune(norm, '\\') {
			t.Fatalf("NormalizeSlashPath left backslash in %q", norm)
		}
		_ = IsSubPath(norm, "/workspace")
	})
}

func FuzzPolicyMerge(f *testing.F) {
	f.Add([]byte("version: \"1\"\npreset: developer\n"))
	f.Add([]byte("version: \"1\"\npreset: strict\nglobal:\n  filesystem:\n    enabled: false\nservers:\n  empty_srv: {}\n  custom:\n    default_action: ask\n    deny_tools: []\n"))
	f.Add([]byte("version: \"1\"\nunknown_key: true\n"))
	f.Add([]byte("version: \"1\"\nglobal:\n  shell:\n    action: redact\n"))
	f.Add([]byte("version: \"1\"\n---\nversion: \"1\"\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 4096 {
			return
		}
		p := filepath.Join(t.TempDir(), "policy.yaml")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(p, "")
		if err != nil {
			return
		}
		if !cfg.HITL.FailClosed {
			t.Fatalf("loaded config allowed HITL.FailClosed=false")
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("loaded config failed re-validation: %v", err)
		}
		eng := NewEngine(cfg)
		if eng == nil {
			t.Fatalf("NewEngine returned nil")
		}
		// An unknown/unconfigured server must inherit the exact global ruleset.
		gotUnconfigured := eng.effectiveRuleSet("__unconfigured_fuzz_server__")
		if !reflect.DeepEqual(gotUnconfigured, cfg.Global) {
			t.Fatalf("unconfigured server ruleset diverged from global")
		}
		// If empty_srv has an empty override, it must also match global exactly.
		if sp, ok := cfg.Servers["empty_srv"]; ok && sp.Override != nil &&
			!sp.Override.AllowTools.Set && !sp.Override.DenyTools.Set && !sp.Override.AskTools.Set &&
			!sp.Override.ToolRules.Set && sp.Override.Filesystem == nil && sp.Override.Shell == nil &&
			sp.Override.SQL == nil && sp.Override.Network == nil && sp.Override.RateLimit == nil {
			gotEmpty := eng.effectiveRuleSet("empty_srv")
			if !reflect.DeepEqual(gotEmpty, cfg.Global) {
				t.Fatalf("empty server override mutated global ruleset")
			}
		}
	})
}
