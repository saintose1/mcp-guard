package pinning

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"

	"github.com/saintose1/mcp-guard/internal/protocol"
)

// ToolSnapshot captures the canonical representation of a tool's security-relevant fields.
type ToolSnapshot struct {
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description"`
	InputSchema string `json:"input_schema"`
	Annotations string `json:"annotations,omitempty"`
}

// CanonicalJSON normalizes arbitrary JSON by recursively sorting object keys
// and removing insignificant whitespace. Empty input canonicalizes to "null".
func CanonicalJSON(raw json.RawMessage) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return []byte("null"), nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("decode JSON for canonicalization: %w", err)
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(b)
	case json.Number:
		// Normalize numeric formatting so 1.0 and 1 canonicalize consistently when integral.
		if i, err := val.Int64(); err == nil {
			buf.WriteString(strconv.FormatInt(i, 10))
		} else if f, err := val.Float64(); err == nil {
			buf.WriteString(strconv.FormatFloat(f, 'g', -1, 64))
		} else {
			buf.WriteString(val.String())
		}
	case float64:
		buf.WriteString(strconv.FormatFloat(val, 'g', -1, 64))
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonical(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(b)
	}
	return nil
}

// ComputeHash computes the canonical SHA-256 fingerprint of an MCP tool definition
// covering name, title, description, canonicalized inputSchema, and canonicalized annotations.
func ComputeHash(tool protocol.Tool) (string, ToolSnapshot, error) {
	canonSchema, err := CanonicalJSON(tool.InputSchema)
	if err != nil {
		return "", ToolSnapshot{}, fmt.Errorf("canonicalize inputSchema for %q: %w", tool.Name, err)
	}
	canonAnn, err := CanonicalJSON(tool.Annotations)
	if err != nil {
		return "", ToolSnapshot{}, fmt.Errorf("canonicalize annotations for %q: %w", tool.Name, err)
	}

	snap := ToolSnapshot{
		Name:        tool.Name,
		Title:       tool.Title,
		Description: tool.Description,
		InputSchema: string(canonSchema),
	}
	if string(canonAnn) != "null" {
		snap.Annotations = string(canonAnn)
	}

	// Construct canonical payload object with fixed sorted keys.
	var payload bytes.Buffer
	payload.WriteString(`{"annotations":`)
	payload.Write(canonAnn)
	payload.WriteString(`,"description":`)
	descBytes, err := json.Marshal(tool.Description)
	if err != nil {
		return "", ToolSnapshot{}, err
	}
	payload.Write(descBytes)
	payload.WriteString(`,"inputSchema":`)
	payload.Write(canonSchema)
	payload.WriteString(`,"name":`)
	nameBytes, err := json.Marshal(tool.Name)
	if err != nil {
		return "", ToolSnapshot{}, err
	}
	payload.Write(nameBytes)
	if tool.Title != "" {
		payload.WriteString(`,"title":`)
		titleBytes, err := json.Marshal(tool.Title)
		if err != nil {
			return "", ToolSnapshot{}, err
		}
		payload.Write(titleBytes)
	}
	payload.WriteByte('}')

	sum := sha256.Sum256(payload.Bytes())
	return hex.EncodeToString(sum[:]), snap, nil
}
