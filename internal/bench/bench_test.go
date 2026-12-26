package bench

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestBenchmarkSuiteAccuracyAndLatency(t *testing.T) {
	rep, err := Run(context.Background(), Options{
		Iterations: 200,
		Version:    "0.4.0",
	})
	if err != nil {
		t.Fatalf("bench.Run failed: %v", err)
	}

	if rep.AttackTotal != 30 {
		t.Fatalf("expected 30 attack cases, got %d", rep.AttackTotal)
	}
	if rep.BenignTotal != 20 {
		t.Fatalf("expected 20 benign cases, got %d", rep.BenignTotal)
	}

	for _, c := range rep.Cases {
		if !c.Passed {
			t.Errorf("benchmark case %s (%s / %s) failed: %s", c.ID, c.Kind, c.Name, c.Detail)
		}
	}

	if rep.AttackDetected != 30 || rep.AttackMissed != 0 {
		t.Errorf("expected 30/30 attacks detected, got %d/%d (missed=%d)", rep.AttackDetected, rep.AttackTotal, rep.AttackMissed)
	}
	if rep.BenignAllowed != 20 || rep.FalsePositives != 0 {
		t.Errorf("expected 20/20 benign allowed (0 FP), got %d/%d (FP=%d)", rep.BenignAllowed, rep.BenignTotal, rep.FalsePositives)
	}
	if !rep.Passed() {
		t.Errorf("expected rep.Passed() == true")
	}

	if rep.Latency.Iterations != 200 {
		t.Errorf("expected 200 latency iterations, got %d", rep.Latency.Iterations)
	}
	if rep.Latency.P50Micros < 0 || rep.Latency.P95Micros < rep.Latency.P50Micros || rep.Latency.P99Micros < rep.Latency.P95Micros {
		t.Errorf("invalid latency percentiles: p50=%.2f p95=%.2f p99=%.2f",
			rep.Latency.P50Micros, rep.Latency.P95Micros, rep.Latency.P99Micros)
	}
	if rep.Latency.ThroughputCalls <= 0 {
		t.Errorf("expected positive throughput, got %.2f", rep.Latency.ThroughputCalls)
	}

	var textBuf bytes.Buffer
	PrintText(&textBuf, rep, false)
	if !strings.Contains(textBuf.String(), "30/30 (100.0%)") {
		t.Errorf("expected Detection Rate 30/30 in text report, got:\n%s", textBuf.String())
	}
	if !strings.Contains(textBuf.String(), "0/20 (0.0%)") {
		t.Errorf("expected False Positive Rate 0/20 in text report, got:\n%s", textBuf.String())
	}

	var mdBuf bytes.Buffer
	PrintMarkdown(&mdBuf, rep)
	md := mdBuf.String()
	if !strings.Contains(md, "| **Total Attacks** | **attack** | **30** | **30** | **100.0% detected** |") {
		t.Errorf("unexpected markdown summary:\n%s", md)
	}
	if !strings.Contains(md, "| **Total Benign (FP Test)** | **benign** | **20** | **20** | **0.0% FP** |") {
		t.Errorf("unexpected markdown benign summary:\n%s", md)
	}
}
