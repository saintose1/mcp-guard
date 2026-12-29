package protocol

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestEmptyBatchInvalidRequestAndReuseUnmarshal(t *testing.T) {
	// MG-068: syntactically valid JSON with invalid JSON-RPC envelope -> CodeInvalidRequest (-32600),
	// whereas malformed JSON syntax -> CodeParseError (-32700).
	if _, err := ParsePacket([]byte(`[]`)); ErrorCode(err) != CodeInvalidRequest {
		t.Fatalf("empty batch [] expected -32600, got %d (err=%v)", ErrorCode(err), err)
	}
	if _, err := ParsePacket([]byte(`123`)); ErrorCode(err) != CodeInvalidRequest {
		t.Fatalf("scalar JSON expected -32600, got %d (err=%v)", ErrorCode(err), err)
	}
	if _, err := ParsePacket([]byte(`{"jsonrpc":"1.0","id":1,"method":"ping"}`)); ErrorCode(err) != CodeInvalidRequest {
		t.Fatalf("wrong jsonrpc version expected -32600, got %d (err=%v)", ErrorCode(err), err)
	}
	if _, err := ParsePacket([]byte(`{"jsonrpc":`)); ErrorCode(err) != CodeParseError {
		t.Fatalf("broken JSON expected -32700, got %d (err=%v)", ErrorCode(err), err)
	}

	// MG-117: reusing ToolsListResult and Tool clears prior fields and preserves state on error.
	var list ToolsListResult
	if err := json.Unmarshal([]byte(`{"tools":[{"name":"a","title":"T1"}],"nextCursor":"cur1"}`), &list); err != nil {
		t.Fatal(err)
	}
	if list.NextCursor != "cur1" || len(list.Tools) != 1 {
		t.Fatalf("unexpected first unmarshal: %+v", list)
	}
	if err := json.Unmarshal([]byte(`{"tools":[{"name":"b"}]}`), &list); err != nil {
		t.Fatal(err)
	}
	if list.NextCursor != "" || len(list.Tools) != 1 || list.Tools[0].Name != "b" {
		t.Fatalf("stale NextCursor leaked across reuse: %+v", list)
	}
	// Failed second unmarshal must leave previous value intact.
	if err := json.Unmarshal([]byte(`{"tools":"not-an-array"}`), &list); err == nil {
		t.Fatalf("expected error on invalid tools field")
	}
	if len(list.Tools) != 1 || list.Tools[0].Name != "b" {
		t.Fatalf("failed unmarshal corrupted previous struct: %+v", list)
	}

	var tool Tool
	if err := json.Unmarshal([]byte(`{"name":"a","title":"T","description":"D","extra_k":1}`), &tool); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"name":"b"}`), &tool); err != nil {
		t.Fatal(err)
	}
	if tool.Title != "" || tool.Description != "" || len(tool.Extra) != 0 {
		t.Fatalf("stale Tool fields survived reuse: %+v", tool)
	}
}

func FuzzParsePacketRoundTrip(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`),
		[]byte(`{"jsonrpc":"2.0","id":"1","result":{"tools":[]}}`),
		[]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`),
		[]byte(`[]`),
		[]byte(`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`),
		[]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"err"}}`),
		[]byte(`{"jsonrpc":"2.0","id":1e2,"method":"ping"}`),
		[]byte(`{{{`),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		pkt, err := ParsePacketDepth(data, 64)
		if err != nil {
			code := ErrorCode(err)
			if code != CodeParseError && code != CodeInvalidRequest {
				t.Fatalf("unexpected error code %d", code)
			}
			return
		}
		line, err := EncodeLine(pkt)
		if err != nil {
			t.Fatalf("EncodeLine failed on valid parsed packet: %v", err)
		}
		if bytes.IndexByte(line, '\n') >= 0 || bytes.IndexByte(line, '\r') >= 0 {
			t.Fatalf("EncodeLine emitted raw newline: %q", line)
		}
		pkt2, err := ParsePacketDepth(line, 64)
		if err != nil {
			t.Fatalf("re-parse failed: %v (line=%q)", err, line)
		}
		if pkt.IsBatch != pkt2.IsBatch || len(pkt.Messages) != len(pkt2.Messages) {
			t.Fatalf("round-trip structural mismatch")
		}
	})
}

func FuzzCanonicalID(f *testing.F) {
	for _, s := range []string{`1`, `"1"`, `1.0`, `1e2`, `100`, `0`, `-0`, `1e99999`, `"abc"`, `null`, `true`, `1.5`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		key, ok := CanonicalIDKey(raw)
		if !ok {
			return
		}
		if len(key) < 2 || (key[0] != 's' && key[0] != 'n') || key[1] != ':' {
			t.Fatalf("invalid canonical ID prefix: %q", key)
		}
		// Numeric and string IDs must never collide.
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && trimmed[0] == '"' && key[0] != 's' {
			t.Fatalf("string ID mapped to non-string key %q", key)
		}
	})
}
