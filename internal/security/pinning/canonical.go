package pinning

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/saintose1/mcp-guard/internal/protocol"
)

// CurrentLockFileVersion is the persisted lockfile format version covering
// full tool snapshots (including outputSchema and extension fields) and
// lossless numeric canonicalization.
const CurrentLockFileVersion = "2"

const maxDecimalExpandExponent = 1024

// ToolSnapshot captures the canonical representation of a tool's security-relevant fields.
// An omitted schema/annotations/extra field is stored as "", while an explicit JSON null
// is stored as "null" so absent and null remain distinguishable.
type ToolSnapshot struct {
	Name         string `json:"name"`
	Title        string `json:"title,omitempty"`
	Description  string `json:"description"`
	InputSchema  string `json:"input_schema,omitempty"`
	OutputSchema string `json:"output_schema,omitempty"`
	Annotations  string `json:"annotations,omitempty"`
	Extra        string `json:"extra,omitempty"`
}

// CanonicalJSON normalizes arbitrary JSON by recursively sorting object keys
// and removing insignificant whitespace without losing numeric precision.
// Empty input canonicalizes to "null".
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
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON token during canonicalization")
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func canonicalOptionalJSON(raw json.RawMessage) ([]byte, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false, nil
	}
	canon, err := CanonicalJSON(trimmed)
	if err != nil {
		return nil, false, err
	}
	return canon, true, nil
}

func canonicalExtraMap(extra map[string]json.RawMessage) ([]byte, bool, error) {
	if len(extra) == 0 {
		return nil, false, nil
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		kb, err := json.Marshal(k)
		if err != nil {
			return nil, false, err
		}
		buf.Write(kb)
		buf.WriteByte(':')
		valBytes, err := CanonicalJSON(extra[k])
		if err != nil {
			return nil, false, fmt.Errorf("canonicalize extra field %q: %w", k, err)
		}
		buf.Write(valBytes)
	}
	buf.WriteByte('}')
	return buf.Bytes(), true, nil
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
		buf.WriteString(canonicalizeJSONNumber(val.String()))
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

// canonicalizeJSONNumber normalizes JSON numeric lexemes losslessly without
// converting large integers or high-precision decimals through float64.
// Integral equivalents like 1, 1.0, and 1e0 canonicalize identically, while
// distinct >53-bit integers remain distinct.
func canonicalizeJSONNumber(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "0"
	}

	neg := false
	if s[0] == '-' {
		neg = true
		s = s[1:]
	} else if s[0] == '+' {
		s = s[1:]
	}

	mantissa := s
	exp := 0
	expOverflow := false
	if idx := strings.IndexAny(s, "eE"); idx >= 0 {
		mantissa = s[:idx]
		expStr := s[idx+1:]
		parsedExp, err := strconv.Atoi(expStr)
		if err != nil {
			expOverflow = true
		} else {
			exp = parsedExp
		}
	}

	intPart := mantissa
	fracPart := ""
	if dot := strings.IndexByte(mantissa, '.'); dot >= 0 {
		intPart = mantissa[:dot]
		fracPart = mantissa[dot+1:]
	}

	digits := intPart + fracPart
	scale := exp - len(fracPart)

	// Strip leading zeros.
	firstNonZero := 0
	for firstNonZero < len(digits) && digits[firstNonZero] == '0' {
		firstNonZero++
	}
	if firstNonZero == len(digits) {
		return "0"
	}
	digits = digits[firstNonZero:]

	// Strip trailing zeros, adjusting exponent accordingly.
	lastNonZero := len(digits) - 1
	for lastNonZero > 0 && digits[lastNonZero] == '0' {
		lastNonZero--
		scale++
	}
	digits = digits[:lastNonZero+1]

	// Guard against pathological exponents that would allocate huge strings.
	if expOverflow || scale > maxDecimalExpandExponent || scale < -maxDecimalExpandExponent {
		// Emit normalized scientific notation preserving exact digits.
		var sb strings.Builder
		if neg {
			sb.WriteByte('-')
		}
		sb.WriteByte(digits[0])
		if len(digits) > 1 {
			sb.WriteByte('.')
			sb.WriteString(digits[1:])
		}
		if expOverflow {
			idx := strings.IndexAny(raw, "eE")
			sb.WriteByte('e')
			sb.WriteString(raw[idx+1:])
		} else {
			sciExp := scale + len(digits) - 1
			sb.WriteByte('e')
			sb.WriteString(strconv.Itoa(sciExp))
		}
		return sb.String()
	}

	var sb strings.Builder
	if neg {
		sb.WriteByte('-')
	}
	if scale >= 0 {
		sb.WriteString(digits)
		for i := 0; i < scale; i++ {
			sb.WriteByte('0')
		}
		return sb.String()
	}

	pointPos := len(digits) + scale
	if pointPos > 0 {
		sb.WriteString(digits[:pointPos])
		sb.WriteByte('.')
		sb.WriteString(digits[pointPos:])
		return sb.String()
	}

	sb.WriteString("0.")
	for i := 0; i < -pointPos; i++ {
		sb.WriteByte('0')
	}
	sb.WriteString(digits)
	return sb.String()
}

// ComputeHash computes the canonical SHA-256 fingerprint of an MCP tool definition
// covering name, title, description, inputSchema, outputSchema, annotations, and extra fields.
func ComputeHash(tool protocol.Tool) (string, ToolSnapshot, error) {
	canonInput, hasInput, err := canonicalOptionalJSON(tool.InputSchema)
	if err != nil {
		return "", ToolSnapshot{}, fmt.Errorf("canonicalize inputSchema for %q: %w", tool.Name, err)
	}
	canonOutput, hasOutput, err := canonicalOptionalJSON(tool.OutputSchema)
	if err != nil {
		return "", ToolSnapshot{}, fmt.Errorf("canonicalize outputSchema for %q: %w", tool.Name, err)
	}
	canonAnn, hasAnn, err := canonicalOptionalJSON(tool.Annotations)
	if err != nil {
		return "", ToolSnapshot{}, fmt.Errorf("canonicalize annotations for %q: %w", tool.Name, err)
	}
	canonExtra, hasExtra, err := canonicalExtraMap(tool.Extra)
	if err != nil {
		return "", ToolSnapshot{}, fmt.Errorf("canonicalize extra fields for %q: %w", tool.Name, err)
	}

	snap := ToolSnapshot{
		Name:        tool.Name,
		Title:       tool.Title,
		Description: tool.Description,
	}
	if hasInput {
		snap.InputSchema = string(canonInput)
	}
	if hasOutput {
		snap.OutputSchema = string(canonOutput)
	}
	if hasAnn {
		snap.Annotations = string(canonAnn)
	}
	if hasExtra {
		snap.Extra = string(canonExtra)
	}

	// Construct canonical payload object with fixed sorted keys.
	// Absent optional JSON fields are omitted so absent and explicit null hash differently.
	var payload bytes.Buffer
	payload.WriteByte('{')
	first := true
	writeField := func(key string, val []byte) {
		if !first {
			payload.WriteByte(',')
		}
		first = false
		payload.WriteByte('"')
		payload.WriteString(key)
		payload.WriteString(`":`)
		payload.Write(val)
	}

	if hasAnn {
		writeField("annotations", canonAnn)
	}
	descBytes, err := json.Marshal(tool.Description)
	if err != nil {
		return "", ToolSnapshot{}, err
	}
	writeField("description", descBytes)
	if hasExtra {
		writeField("extra", canonExtra)
	}
	if hasInput {
		writeField("inputSchema", canonInput)
	}
	nameBytes, err := json.Marshal(tool.Name)
	if err != nil {
		return "", ToolSnapshot{}, err
	}
	writeField("name", nameBytes)
	if hasOutput {
		writeField("outputSchema", canonOutput)
	}
	if tool.Title != "" {
		titleBytes, err := json.Marshal(tool.Title)
		if err != nil {
			return "", ToolSnapshot{}, err
		}
		writeField("title", titleBytes)
	}
	payload.WriteByte('}')

	sum := sha256.Sum256(payload.Bytes())
	return hex.EncodeToString(sum[:]), snap, nil
}
