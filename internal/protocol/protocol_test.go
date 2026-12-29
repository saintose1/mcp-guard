package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"runtime"
	"strconv"
	"strings"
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
	c.Track(numReq, "srv-a").CreatedAt = time.Now().Add(-time.Second)
	if pruned := c.PruneOlderThan(1 * time.Millisecond); pruned != 1 {
		t.Fatalf("expected 1 pruned entry, got %d", pruned)
	}
}

func TestActiveIDConflict(t *testing.T) {
	c := NewCorrelator()
	req := &Message{ID: json.RawMessage("1"), Method: MethodToolsList}
	if c.Track(req, "s") == nil {
		t.Fatal("first request rejected")
	}
	req.Method = MethodToolsCall
	if c.Track(req, "s") != nil {
		t.Fatal("duplicate accepted")
	}
	if p, ok := c.Resolve(req.ID); !ok || p.Method != MethodToolsList {
		t.Fatal("overwritten request")
	}
}

func TestEnvelopeProfile(t *testing.T) {
	for _, fields := range []string{`"result":null`, `"id":1,"result":null,"error":null`, `"id":1,"method":"ping","result":{}`, `"method":"ping","id":null`, `"method":"ping","params":false`, `"Method":"ping"`, `"method":"ping","id":1,"id":2`, `"id":1,"error":{}`, `"id":1,"error":{"code":null,"message":"m"}`, `"id":1,"error":{"code":1,"message":null}`, `"id":1,"result":2,"params":{}`} {
		if _, err := ParsePacket([]byte(`{"jsonrpc":"2.0",` + fields + "}")); err == nil {
			t.Errorf("accepted %s", fields)
		}
	}
	for _, raw := range []string{`{"jsonrpc":"2.0","id":0,"result":null}`, `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse"}}`, `{"jsonrpc":"2.0","method":"notifications/initialized"}`} {
		if _, err := ParsePacket([]byte(raw)); err != nil {
			t.Error(err)
		}
	}
	for _, raw := range []string{`{"name":"x","arguments":1}`, `{"name":"x","arguments":[]}`, `{"name":"x","arguments":{},"arguments":{}}`} {
		if _, err := ParseToolCallParams([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}
func TestExactID(t *testing.T) {
	key := func(id string) string {
		k, ok := CanonicalIDKey([]byte(id))
		if !ok {
			t.Fatal(id)
		}
		return k
	}
	if key("9223372036854775808") == key("9223372036854775809") || key("1") != key("1.0") || key("1") != key("1e0") || key("1") == key(`"1"`) || key("-0") != key("0") {
		t.Fatal("numeric key mismatch")
	}
	for _, bad := range []string{"1e999999999", "1.5", "false", "01", "1 2"} {
		if _, ok := CanonicalIDKey([]byte(bad)); ok {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestInFlightLimitAndCancellation(t *testing.T) {
	c := NewCorrelator()
	defer c.Clear()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	msg := &Message{Method: "ping", ID: json.RawMessage("1")}
	if c.TrackContext(ctx, msg) == nil {
		t.Fatal("not tracked")
	}
	cancel()
	deadline := time.After(time.Second)
	for c.Len() != 0 {
		select {
		case <-deadline:
			t.Fatal("cancelled entry retained")
		default:
			runtime.Gosched()
		}
	}
	for i := 0; i < MaxInFlight; i++ {
		msg.ID = json.RawMessage(strconv.Itoa(i))
		if c.Track(msg, "s") == nil {
			t.Fatal(i)
		}
	}
	msg.ID = json.RawMessage("-1")
	if c.Track(msg, "s") != nil {
		t.Fatal("no limit")
	}
	c.pending["n:0"].CreatedAt = time.Now().Add(-2 * PendingTTL)
	if c.Track(msg, "s") == nil || c.Len() != MaxInFlight {
		t.Fatal("expired entry not pruned")
	}
}

func TestJSONDepth(t *testing.T) {
	for _, n := range []int{1, 2, 3} {
		raw := `{"jsonrpc":"2.0","id":1,"result":` + strings.Repeat("[", n) + `"[[["` + strings.Repeat("]", n) + "}"
		_, err := ParsePacketDepth([]byte(raw), 3)
		if (err != nil) != (n > 2) {
			t.Fatalf("depth %d: %v", n+1, err)
		}
	}
}
