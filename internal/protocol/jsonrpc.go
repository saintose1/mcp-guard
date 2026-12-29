package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	JSONRPCVersion = "2.0"

	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603

	// CodeBlockedByGuard is returned whenever MCP-Guard denies a request
	// via policy, tool pinning, poisoning detection, DLP, rate limiting, or HITL.
	CodeBlockedByGuard = -32001
)

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// Message represents a single JSON-RPC 2.0 request, notification, or response.
type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// Packet holds either a single JSON-RPC message or a JSON-RPC batch array.
type Packet struct {
	IsBatch  bool
	Messages []*Message
}

// HasID distinguishes a present id (including null in a parse error) from omission.
func (m *Message) HasID() bool { return m != nil && len(m.ID) != 0 }
func (m *Message) IsRequest() bool {
	return m != nil && m.Method != "" && m.HasID() && !bytes.Equal(m.ID, []byte("null"))
}
func (m *Message) IsNotification() bool { return m != nil && m.Method != "" && !m.HasID() }
func (m *Message) IsResponse() bool {
	return m.HasID() && m.Method == "" && ((m.Result != nil) != (m.Error != nil))
}

// CanonicalIDKey accepts strings and bounded exact integers, including decimal
// and exponential spellings. Never expand an exponent before checking its size.
func CanonicalIDKey(id json.RawMessage) (string, bool) {
	b := bytes.TrimSpace(id)
	const maxID = 1024
	if len(b) == 0 || len(b) > maxID || !json.Valid(b) || !utf8.Valid(b) {
		return "", false
	}
	if b[0] == '"' {
		var s string
		if json.Unmarshal(b, &s) != nil {
			return "", false
		}
		return "s:" + s, true
	}
	if b[0] != '-' && (b[0] < '0' || b[0] > '9') {
		return "", false
	}
	s := string(b)
	sign := ""
	if s[0] == '-' {
		sign = "-"
		s = s[1:]
	}
	scale := 0
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		e, err := strconv.ParseInt(s[i+1:], 10, 16)
		if err != nil {
			return "", false
		}
		scale = int(e)
		s = s[:i]
	}
	if i := strings.IndexByte(s, '.'); i >= 0 {
		scale -= len(s) - i - 1
		s = s[:i] + s[i+1:]
	}
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "n:0", true
	}
	digits := strings.TrimRight(s, "0")
	scale += len(s) - len(digits)
	if scale < 0 || len(digits)+scale > maxID {
		return "", false
	}
	return "n:" + sign + digits + strings.Repeat("0", scale), true
}

// IDString returns a human-readable string representation of the message ID.
func (m *Message) IDString() string {
	if m == nil {
		return ""
	}
	trimmed := bytes.TrimSpace(m.ID)
	if len(trimmed) == 0 {
		return ""
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			return s
		}
	}
	return string(trimmed)
}

// NewErrorResponse constructs a compliant JSON-RPC 2.0 error response message.
func NewErrorResponse(id json.RawMessage, code int, message string, data any) *Message {
	respID := id
	if len(bytes.TrimSpace(respID)) == 0 {
		respID = json.RawMessage("null")
	}
	var rawData json.RawMessage
	if data != nil {
		if encoded, err := json.Marshal(data); err == nil {
			rawData = encoded
		}
	}
	return &Message{
		JSONRPC: JSONRPCVersion,
		ID:      respID,
		Error: &RPCError{
			Code:    code,
			Message: message,
			Data:    rawData,
		},
	}
}

// Clone produces a deep copy of a Message.
func (m *Message) Clone() *Message {
	if m == nil {
		return nil
	}
	cp := &Message{
		JSONRPC: m.JSONRPC,
		Method:  m.Method,
	}
	if len(m.ID) > 0 {
		cp.ID = append(json.RawMessage(nil), m.ID...)
	}
	if len(m.Params) > 0 {
		cp.Params = append(json.RawMessage(nil), m.Params...)
	}
	if len(m.Result) > 0 {
		cp.Result = append(json.RawMessage(nil), m.Result...)
	}
	if m.Error != nil {
		cp.Error = &RPCError{
			Code:    m.Error.Code,
			Message: m.Error.Message,
		}
		if len(m.Error.Data) > 0 {
			cp.Error.Data = append(json.RawMessage(nil), m.Error.Data...)
		}
	}
	return cp
}

var (
	// ErrInvalidRequest indicates syntactically valid JSON that violates the JSON-RPC 2.0
	// request/batch envelope (such as an empty batch [] or invalid fields) -> -32600 (MG-068).
	ErrInvalidRequest = errors.New("invalid JSON-RPC request")
)

// ErrorCode maps a ParsePacketDepth error to the appropriate JSON-RPC 2.0 error code
// (-32600 Invalid Request vs -32700 Parse Error).
func ErrorCode(err error) int {
	if errors.Is(err, ErrInvalidRequest) {
		return CodeInvalidRequest
	}
	return CodeParseError
}

// ParsePacket parses a raw JSON payload as either a single JSON-RPC 2.0 message
// or a non-empty JSON-RPC 2.0 batch array.
func ParsePacket(raw []byte) (*Packet, error) { return ParsePacketDepth(raw, 0) }

const DefaultJSONDepth = 128

// ParsePacketDepth checks nesting without allocating a tree. Zero uses the default.
func ParsePacketDepth(raw []byte, limit int) (*Packet, error) {
	if limit <= 0 {
		limit = DefaultJSONDepth
	}
	depth := 0
	quoted, escaped := false, false
	for _, b := range raw {
		if quoted {
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == '"' {
				quoted = false
			}
			continue
		}
		switch b {
		case '"':
			quoted = true
		case '[', '{':
			depth++
			if depth > limit {
				return nil, errors.New("JSON nesting limit exceeded")
			}
		case ']', '}':
			depth--
			if depth < 0 {
				return nil, errors.New("unbalanced JSON")
			}
		}
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || !utf8.Valid(raw) {
		return nil, errors.New("empty or invalid UTF-8 packet")
	}
	if !json.Valid(raw) {
		return nil, errors.New("invalid JSON syntax")
	}
	p := &Packet{IsBatch: raw[0] == '['}
	items := []json.RawMessage{raw}
	if p.IsBatch {
		if err := json.Unmarshal(raw, &items); err != nil {
			return nil, err
		}
		if len(items) == 0 {
			return nil, fmt.Errorf("%w: empty JSON-RPC batch", ErrInvalidRequest)
		}
	} else if raw[0] != '{' {
		return nil, fmt.Errorf("%w: expected JSON object or array", ErrInvalidRequest)
	}
	for i, item := range items {
		m, err := parseMessage(item)
		if err != nil {
			return nil, fmt.Errorf("%w: message %d: %v", ErrInvalidRequest, i, err)
		}
		p.Messages = append(p.Messages, m)
	}
	return p, nil
}

// Read keys before decoding values: encoding/json otherwise folds case and
// silently takes the last occurrence of a duplicate field.
func object(raw []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("expected object")
	}
	fields := make(map[string]json.RawMessage)
	for d.More() {
		tok, err := d.Token()
		if err != nil {
			return nil, err
		}
		k, ok := tok.(string)
		if !ok || fields[k] != nil {
			return nil, errors.New("invalid or duplicate field")
		}
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return nil, err
		}
		fields[k] = v
	}
	if _, err := d.Token(); err != nil {
		return nil, err
	}
	if d.Decode(new(any)) != io.EOF {
		return nil, errors.New("trailing data")
	}
	return fields, nil
}

func parseMessage(raw []byte) (*Message, error) {
	f, err := object(raw)
	if err != nil {
		return nil, err
	}
	for k := range f {
		switch k {
		case "jsonrpc", "id", "method", "params", "result", "error":
		default:
			return nil, errors.New("unknown JSON-RPC field")
		}
	}
	m := &Message{ID: f["id"], Params: f["params"], Result: f["result"]}
	if json.Unmarshal(f["jsonrpc"], &m.JSONRPC) != nil || m.JSONRPC != JSONRPCVersion {
		return nil, errors.New("invalid jsonrpc version")
	}
	if m.HasID() {
		if _, ok := CanonicalIDKey(m.ID); !ok && !(string(m.ID) == "null" && f["error"] != nil) {
			return nil, errors.New("invalid MCP request ID")
		}
	}
	if method := f["method"]; method != nil {
		if m.Result != nil || f["error"] != nil || json.Unmarshal(method, &m.Method) != nil || m.Method == "" {
			return nil, errors.New("invalid request or notification")
		}
		if v := m.Params; v != nil && v[0] != '{' && v[0] != '[' {
			return nil, errors.New("invalid params")
		}
		return m, nil
	}
	if !m.HasID() || m.Params != nil || (m.Result == nil) == (f["error"] == nil) {
		return nil, errors.New("invalid response envelope")
	}
	if v := f["error"]; v != nil {
		e, err := object(v)
		if err != nil || len(e) > 3 || len(e) == 3 && e["data"] == nil {
			return nil, errors.New("invalid error object")
		}
		m.Error = &RPCError{Data: e["data"]}
		if string(e["code"]) == "null" || json.Unmarshal(e["code"], &m.Error.Code) != nil || string(e["message"]) == "null" || json.Unmarshal(e["message"], &m.Error.Message) != nil {
			return nil, errors.New("invalid error code or message")
		}
	}
	return m, nil
}

// EncodeLine marshals a Packet into a compact single-line JSON byte slice
// guaranteed to contain no raw newline (\n) or carriage return (\r) bytes.
// Suitable for strict MCP stdio framing.
func EncodeLine(p *Packet) ([]byte, error) {
	if p == nil || len(p.Messages) == 0 {
		return nil, errors.New("cannot encode empty packet")
	}
	var raw []byte
	var err error
	if p.IsBatch {
		raw, err = json.Marshal(p.Messages)
	} else {
		raw, err = json.Marshal(p.Messages[0])
	}
	if err != nil {
		return nil, fmt.Errorf("marshal JSON-RPC packet: %w", err)
	}
	return compactSingleLine(raw)
}

// EncodeMessageLine marshals a single Message into a compact single-line JSON byte slice
// without raw newline or carriage return bytes.
func EncodeMessageLine(m *Message) ([]byte, error) {
	if m == nil {
		return nil, errors.New("cannot encode nil message")
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("marshal JSON-RPC message: %w", err)
	}
	return compactSingleLine(raw)
}

func compactSingleLine(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	buf.Grow(len(raw))
	if err := json.Compact(&buf, raw); err != nil {
		return nil, fmt.Errorf("compact JSON-RPC payload: %w", err)
	}
	out := buf.Bytes()
	if bytes.IndexByte(out, '\n') >= 0 || bytes.IndexByte(out, '\r') >= 0 {
		return nil, errors.New("encoded JSON-RPC payload contains raw newline characters")
	}
	return out, nil
}
