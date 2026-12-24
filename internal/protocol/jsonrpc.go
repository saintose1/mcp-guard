package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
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

// HasID reports whether the message has a non-empty, non-null JSON-RPC ID.
func (m *Message) HasID() bool {
	if m == nil {
		return false
	}
	trimmed := bytes.TrimSpace(m.ID)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

// IsRequest reports whether the message is a JSON-RPC request expecting a response.
func (m *Message) IsRequest() bool {
	return m != nil && m.Method != "" && m.HasID()
}

// IsNotification reports whether the message is a JSON-RPC notification (no ID).
func (m *Message) IsNotification() bool {
	return m != nil && m.Method != "" && !m.HasID()
}

// IsResponse reports whether the message is a JSON-RPC response (result or error).
func (m *Message) IsResponse() bool {
	if m == nil || m.Method != "" {
		return false
	}
	return len(bytes.TrimSpace(m.Result)) > 0 || m.Error != nil
}

// CanonicalIDKey returns a canonical collision-free map key for a JSON-RPC ID.
// Numeric IDs and string IDs are placed in distinct namespaces ("n:" vs "s:").
func CanonicalIDKey(id json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", false
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", false
		}
		return "s:" + s, true
	}
	var num json.Number
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&num); err != nil {
		return "", false
	}
	if i, err := num.Int64(); err == nil {
		return "n:" + strconv.FormatInt(i, 10), true
	}
	if f, err := num.Float64(); err == nil {
		return "n:" + strconv.FormatFloat(f, 'g', -1, 64), true
	}
	return "n:" + num.String(), true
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

// ParsePacket parses a raw JSON payload as either a single JSON-RPC 2.0 message
// or a non-empty JSON-RPC 2.0 batch array.
func ParsePacket(raw []byte) (*Packet, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty JSON-RPC payload")
	}
	switch trimmed[0] {
	case '{':
		var msg Message
		if err := json.Unmarshal(trimmed, &msg); err != nil {
			return nil, fmt.Errorf("invalid JSON-RPC message: %w", err)
		}
		if err := validateMessage(&msg); err != nil {
			return nil, err
		}
		return &Packet{IsBatch: false, Messages: []*Message{&msg}}, nil
	case '[':
		var rawMsgs []json.RawMessage
		if err := json.Unmarshal(trimmed, &rawMsgs); err != nil {
			return nil, fmt.Errorf("invalid JSON-RPC batch: %w", err)
		}
		if len(rawMsgs) == 0 {
			return nil, errors.New("empty JSON-RPC batch is invalid per JSON-RPC 2.0")
		}
		msgs := make([]*Message, 0, len(rawMsgs))
		for i, rm := range rawMsgs {
			var msg Message
			if err := json.Unmarshal(rm, &msg); err != nil {
				return nil, fmt.Errorf("invalid JSON-RPC batch element %d: %w", i, err)
			}
			if err := validateMessage(&msg); err != nil {
				return nil, fmt.Errorf("batch element %d: %w", i, err)
			}
			msgs = append(msgs, &msg)
		}
		return &Packet{IsBatch: true, Messages: msgs}, nil
	default:
		return nil, fmt.Errorf("unexpected leading byte %q in JSON-RPC payload", trimmed[0])
	}
}

func validateMessage(m *Message) error {
	if m.JSONRPC != JSONRPCVersion {
		return fmt.Errorf("unsupported jsonrpc version %q (expected %q)", m.JSONRPC, JSONRPCVersion)
	}
	if m.Method == "" && len(bytes.TrimSpace(m.Result)) == 0 && m.Error == nil {
		return errors.New("JSON-RPC message must contain method, result, or error")
	}
	if len(bytes.TrimSpace(m.ID)) > 0 && !bytes.Equal(bytes.TrimSpace(m.ID), []byte("null")) {
		trimmed := bytes.TrimSpace(m.ID)
		if trimmed[0] == '{' || trimmed[0] == '[' || bytes.Equal(trimmed, []byte("true")) || bytes.Equal(trimmed, []byte("false")) {
			return errors.New("JSON-RPC id must be a string, number, or null")
		}
	}
	return nil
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
