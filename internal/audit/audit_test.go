package audit

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreAppendQueryTailAndExport(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	store, err := NewStore(logPath)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}

	events := []Event{
		{Server: "fs", Direction: "client->server", Method: "tools/call", Tool: "read_file", Action: "ALLOWED", Category: "policy", Reason: "ok"},
		{Server: "fs", Direction: "client->server", Method: "tools/call", Tool: "read_file", Action: "BLOCKED", Category: "filesystem", Rule: "FS_PATH_TRAVERSAL", Reason: "blocked ../../.env"},
		{Server: "db", Direction: "server->client", Method: "tools/call", Tool: "query", Action: "REDACTED", Category: "dlp", Rule: "DLP_INBOUND_REDACT", Reason: "redacted openai key"},
	}
	for _, ev := range events {
		if err := store.Append(ev); err != nil {
			t.Fatalf("Append failed: %v", err)
		}
	}

	stats := store.Stats()
	if stats.TotalCalls != 2 || stats.AllowedCount != 1 || stats.BlockedCount != 1 || stats.RedactedCount != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if len(stats.ActiveServers) != 2 {
		t.Fatalf("expected 2 active servers, got %v", stats.ActiveServers)
	}

	// Tail from disk JSONL
	tailed, err := ReadJSONL(logPath, 2)
	if err != nil {
		t.Fatalf("ReadJSONL failed: %v", err)
	}
	if len(tailed) != 2 || tailed[1].Action != "REDACTED" {
		t.Fatalf("unexpected tail result: %+v", tailed)
	}

	// Query filter
	filtered := store.Query(Filter{Server: "fs", Action: "BLOCKED", Search: "traversal"})
	if len(filtered) != 1 || filtered[0].Rule != "FS_PATH_TRAVERSAL" {
		t.Fatalf("unexpected query result: %+v", filtered)
	}

	// Export JSON
	var jBuf bytes.Buffer
	if err := ExportJSON(&jBuf, tailed); err != nil {
		t.Fatalf("ExportJSON failed: %v", err)
	}
	var parsed []Event
	if err := json.Unmarshal(jBuf.Bytes(), &parsed); err != nil || len(parsed) != 2 {
		t.Fatalf("invalid exported JSON: %v", err)
	}

	// Export CSV
	var cBuf bytes.Buffer
	if err := ExportCSV(&cBuf, tailed); err != nil {
		t.Fatalf("ExportCSV failed: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(cBuf.String())).ReadAll()
	if err != nil || len(rows) != 3 { // header + 2 events
		t.Fatalf("invalid exported CSV: rows=%d err=%v", len(rows), err)
	}
}
