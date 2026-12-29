package audit

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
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

// MG-043, MG-046, MG-047, MG-083: Circular ring, bounded ReadJSONL with corrupt/oversized lines,
// rotation, streaming export, CSV formula neutralization, and disk error visibility.
func TestAuditRingRotationStreamingAndDiskErrors(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	store, err := NewStore(logPath)
	if err != nil {
		t.Fatal(err)
	}
	store.SetMaxFileBytes(16 * 1024) // small threshold to exercise rotation

	// Append > DefaultMaxMemoryEvents (2000) to verify circular ring eviction, monotonic sequence, and rotation.
	var last Event
	for i := 0; i < 2050; i++ {
		ev, err := store.AppendEvent(Event{
			Server: "srv",
			Method: "tools/call",
			Action: "ALLOWED",
			Reason: "=CMD|'/C calc'!A0", // also tests CSV formula neutralization
		})
		if err != nil {
			t.Fatalf("AppendEvent %d failed: %v", i, err)
		}
		if ev.ID == "" || ev.Sequence != uint64(i+1) {
			t.Fatalf("unexpected ID/Sequence on %d: %+v", i, ev)
		}
		last = ev
	}
	recent := store.Recent(0)
	if len(recent) != DefaultMaxMemoryEvents || recent[len(recent)-1].ID != last.ID {
		t.Fatalf("ring buffer mismatch: len=%d last=%s", len(recent), last.ID)
	}
	// Verify rotation created .1 archive file.
	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Fatalf("expected rotated audit.jsonl.1 file: %v", err)
	}

	// Append corrupt + oversized line (>8MiB) directly to disk and verify bounded ReadJSONL still succeeds.
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("{corrupt json line\n")
	_, _ = f.WriteString(strings.Repeat("x", maxJSONLLineBytes+1024) + "\n")
	_, _ = f.WriteString(`{"id":"evt_tail_ok","seq":9999,"server":"srv","action":"BLOCKED"}` + "\n")
	_ = f.Close()

	tailed, err := ReadJSONL(logPath, 5)
	if err != nil {
		t.Fatalf("ReadJSONL failed with oversized/corrupt lines: %v", err)
	}
	if len(tailed) != 5 || tailed[len(tailed)-1].ID != "evt_tail_ok" {
		t.Fatalf("unexpected tail after oversized line: %+v", tailed)
	}

	// Streaming CSV export neutralizes formula prefix (=CMD...).
	var csvBuf bytes.Buffer
	if err := StreamExportCSV(&csvBuf, logPath, nil); err != nil {
		t.Fatalf("StreamExportCSV failed: %v", err)
	}
	if !strings.Contains(csvBuf.String(), "'=CMD") {
		t.Fatalf("expected spreadsheet formula prefix neutralized with leading apostrophe in CSV")
	}

	// Streaming JSON export produces valid JSON array.
	var jsonBuf bytes.Buffer
	if err := StreamExportJSON(&jsonBuf, logPath, nil); err != nil {
		t.Fatalf("StreamExportJSON failed: %v", err)
	}
	var exported []Event
	if err := json.Unmarshal(jsonBuf.Bytes(), &exported); err != nil || len(exported) == 0 {
		t.Fatalf("invalid StreamExportJSON output: len=%d err=%v", len(exported), err)
	}

	// Disk write failure surfaces via PersistStatus and Stats (MG-047).
	badDir := filepath.Join(dir, "as_directory")
	if err := os.MkdirAll(badDir, 0o700); err != nil {
		t.Fatal(err)
	}
	badStore, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	badStore.path = badDir // directory cannot be opened for append
	if _, err := badStore.AppendEvent(Event{Server: "s", Action: "ALLOWED"}); err == nil {
		t.Fatalf("expected AppendEvent error when path is a directory")
	}
	pErr, failCount := badStore.PersistStatus()
	st := badStore.Stats()
	if pErr == nil || failCount != 1 || st.FailedWrites != 1 || st.PersistError == "" {
		t.Fatalf("disk persistence failure not surfaced: err=%v count=%d stats=%+v", pErr, failCount, st)
	}
}
