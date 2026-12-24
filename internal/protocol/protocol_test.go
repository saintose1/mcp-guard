package protocol

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestParsePacketSingleAndBatch(t *testing.T) {
	// Single valid request
	pkt, err := ParsePacket([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pkt.IsBatch || len(pkt.Messages) != 1 || !pkt.Messages[0].IsRequest() {
		t.Fatalf("expected single request, got %+v", pkt)
	}

	// Notification (no ID)
	pkt, err = ParsePacket([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !pkt.Messages[0].IsNotification() || pkt.Messages[0].IsRequest() {
		t.Fatalf("expected notification")
	}

	// Valid batch
	batchRaw := `[{"jsonrpc":"2.0","id":"a","method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}}]`
	pkt, err = ParsePacket([]byte(batchRaw))
	if err != nil {
		t.Fatalf("unexpected batch error: %v", err)
	}
	if !pkt.IsBatch || len(pkt.Messages) != 2 {
		t.Fatalf("expected batch of 2, got %+v", pkt)
	}

	// Empty batch must be rejected per JSON-RPC 2.0
	if _, err := ParsePacket([]byte(`[]`)); err == nil {
		t.Fatalf("expected error for empty batch")
	}

	// Wrong jsonrpc version must be rejected
	if _, err := ParsePacket([]byte(`{"jsonrpc":"1.0","id":1,"method":"ping"}`)); err == nil {
		t.Fatalf("expected error for jsonrpc 1.0")
	}
}

func TestEncodeLineStrictStdioPurity(t *testing.T) {
	// Embedded newlines inside JSON strings must be escaped, never emitted as raw LF/CR.
	resPayload, _ := json.Marshal(map[string]any{
		"text": "line1\nline2\r\nline3",
	})
	msg := &Message{
		JSONRPC: JSONRPCVersion,
		ID:      json.RawMessage(`"req-1"`),
		Result:  resPayload,
	}
	line, err := EncodeMessageLine(msg)
	if err != nil {
		t.Fatalf("EncodeMessageLine failed: %v", err)
	}
	if bytes.IndexByte(line, '\n') >= 0 || bytes.IndexByte(line, '\r') >= 0 {
		t.Fatalf("encoded stdio line contains raw newline: %q", string(line))
	}
	if _, err := ParsePacket(line); err != nil {
		t.Fatalf("encoded line is not valid JSON-RPC: %v", err)
	}
}

func TestCorrelatorNumericVsStringIDs(t *testing.T) {
	c := NewCorrelator()

	numReq := &Message{
		JSONRPC: JSONRPCVersion,
		ID:      json.RawMessage(`1`),
		Method:  MethodToolsCall,
		Params:  json.RawMessage(`{"name":"tool_num","arguments":{"x":1}}`),
	}
	strReq := &Message{
		JSONRPC: JSONRPCVersion,
		ID:      json.RawMessage(`"1"`),
		Method:  MethodToolsCall,
		Params:  json.RawMessage(`{"name":"tool_str","arguments":{"x":2}}`),
	}

	c.Track(numReq, "srv-a")
	c.Track(strReq, "srv-a")

	if c.Len() != 2 {
		t.Fatalf("expected 2 distinct tracked requests, got %d", c.Len())
	}

	gotStr, ok := c.Resolve(json.RawMessage(`"1"`))
	if !ok || gotStr.ToolName != "tool_str" {
		t.Fatalf("expected tool_str for string ID, got %+v", gotStr)
	}
	gotNum, ok := c.Resolve(json.RawMessage(`1`))
	if !ok || gotNum.ToolName != "tool_num" {
		t.Fatalf("expected tool_num for numeric ID, got %+v", gotNum)
	}
	if c.Len() != 0 {
		t.Fatalf("expected empty correlator after resolves")
	}

	// Test pruning
	c.Track(numReq, "srv-a")
	time.Sleep(5 * time.Millisecond)
	if pruned := c.PruneOlderThan(1 * time.Millisecond); pruned != 1 {
		t.Fatalf("expected 1 pruned entry, got %d", pruned)
	}
}
