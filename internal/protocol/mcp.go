package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// Common MCP method names.
const (
	MethodCancelled        = "notifications/cancelled"
	MethodInitialize       = "initialize"
	MethodInitialized      = "notifications/initialized"
	MethodToolsList        = "tools/list"
	MethodToolsCall        = "tools/call"
	MethodResourcesList    = "resources/list"
	MethodResourcesRead    = "resources/read"
	MethodPromptsList      = "prompts/list"
	MethodPromptsGet       = "prompts/get"
	MethodToolsListChanged = "notifications/tools/list_changed"
)

// Tool represents an MCP tool definition from tools/list.
// Unknown fields are preserved in Extra for forward compatibility with future MCP specs.
type Tool struct {
	Name         string                     `json:"name"`
	Title        string                     `json:"title,omitempty"`
	Description  string                     `json:"description,omitempty"`
	InputSchema  json.RawMessage            `json:"inputSchema,omitempty"`
	OutputSchema json.RawMessage            `json:"outputSchema,omitempty"`
	Annotations  json.RawMessage            `json:"annotations,omitempty"`
	Extra        map[string]json.RawMessage `json:"-"`
}

func (t *Tool) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw == nil {
		return fmt.Errorf("tool must be a JSON object")
	}
	var decoded Tool
	for k, v := range raw {
		switch k {
		case "name":
			if err := json.Unmarshal(v, &decoded.Name); err != nil {
				return err
			}
		case "title":
			if err := json.Unmarshal(v, &decoded.Title); err != nil {
				return err
			}
		case "description":
			if err := json.Unmarshal(v, &decoded.Description); err != nil {
				return err
			}
		case "inputSchema":
			decoded.InputSchema = append(json.RawMessage(nil), v...)
		case "outputSchema":
			decoded.OutputSchema = append(json.RawMessage(nil), v...)
		case "annotations":
			decoded.Annotations = append(json.RawMessage(nil), v...)
		default:
			if decoded.Extra == nil {
				decoded.Extra = make(map[string]json.RawMessage)
			}
			decoded.Extra[k] = append(json.RawMessage(nil), v...)
		}
	}
	*t = decoded
	return nil
}

func (t Tool) MarshalJSON() ([]byte, error) {
	out := make(map[string]any, len(t.Extra)+6)
	for k, v := range t.Extra {
		out[k] = v
	}
	out["name"] = t.Name
	if t.Title != "" {
		out["title"] = t.Title
	}
	if t.Description != "" {
		out["description"] = t.Description
	}
	if len(bytes.TrimSpace(t.InputSchema)) > 0 {
		out["inputSchema"] = t.InputSchema
	}
	if len(bytes.TrimSpace(t.OutputSchema)) > 0 {
		out["outputSchema"] = t.OutputSchema
	}
	if len(bytes.TrimSpace(t.Annotations)) > 0 {
		out["annotations"] = t.Annotations
	}
	return json.Marshal(out)
}

// ToolsListResult represents the result payload of tools/list.
type ToolsListResult struct {
	Tools      []Tool                     `json:"tools"`
	NextCursor string                     `json:"nextCursor,omitempty"`
	Extra      map[string]json.RawMessage `json:"-"`
}

func (r *ToolsListResult) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw == nil {
		return fmt.Errorf("tools/list result must be a JSON object")
	}
	var decoded ToolsListResult
	for k, v := range raw {
		switch k {
		case "tools":
			if err := json.Unmarshal(v, &decoded.Tools); err != nil {
				return err
			}
		case "nextCursor":
			if err := json.Unmarshal(v, &decoded.NextCursor); err != nil {
				return err
			}
		default:
			if decoded.Extra == nil {
				decoded.Extra = make(map[string]json.RawMessage)
			}
			decoded.Extra[k] = append(json.RawMessage(nil), v...)
		}
	}
	*r = decoded
	return nil
}

func (r ToolsListResult) MarshalJSON() ([]byte, error) {
	out := make(map[string]any, len(r.Extra)+2)
	for k, v := range r.Extra {
		out[k] = v
	}
	tools := r.Tools
	if tools == nil {
		tools = []Tool{}
	}
	out["tools"] = tools
	if r.NextCursor != "" {
		out["nextCursor"] = r.NextCursor
	}
	return json.Marshal(out)
}

// ToolCallParams represents parameters for tools/call.
type ToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
	Meta      json.RawMessage `json:"_meta,omitempty"`
}

// ResourceReadParams represents parameters for resources/read.
type ResourceReadParams struct {
	URI string `json:"uri"`
}

// ParseToolCallParams extracts ToolCallParams from a message's Params field.
func ParseToolCallParams(params json.RawMessage) (*ToolCallParams, error) {
	if len(bytes.TrimSpace(params)) == 0 {
		return nil, fmt.Errorf("missing tools/call params")
	}
	fields, err := object(params)
	if err != nil {
		return nil, err
	}
	p := ToolCallParams{Arguments: fields["arguments"], Meta: fields["_meta"]}
	if v := p.Arguments; v != nil && v[0] != '{' && string(v) != "null" {
		return nil, fmt.Errorf("arguments must be an object or null")
	}
	if json.Unmarshal(fields["name"], &p.Name) != nil || p.Name == "" {
		return nil, fmt.Errorf("tools/call params missing tool name")
	}
	return &p, nil
}

// ParseResourceReadParams extracts ResourceReadParams from a message's Params field.
func ParseResourceReadParams(params json.RawMessage) (*ResourceReadParams, error) {
	if len(bytes.TrimSpace(params)) == 0 {
		return nil, fmt.Errorf("missing resources/read params")
	}
	fields, err := object(params)
	if err != nil {
		return nil, err
	}
	var p ResourceReadParams
	if json.Unmarshal(fields["uri"], &p.URI) != nil || p.URI == "" {
		return nil, fmt.Errorf("resources/read params missing uri")
	}
	return &p, nil
}

// ParseToolsListResult parses a tools/list response result.
func ParseToolsListResult(result json.RawMessage) (*ToolsListResult, error) {
	if len(bytes.TrimSpace(result)) == 0 {
		return nil, fmt.Errorf("empty tools/list result")
	}
	var res ToolsListResult
	if err := json.Unmarshal(result, &res); err != nil {
		return nil, fmt.Errorf("invalid tools/list result: %w", err)
	}
	if res.Tools == nil {
		return nil, fmt.Errorf("missing tools array")
	}
	for _, tool := range res.Tools {
		if tool.Name == "" {
			return nil, fmt.Errorf("invalid tool name")
		}
	}
	return &res, nil
}

// CancelledID returns the request referenced by a cancellation notification.
func (m *Message) CancelledID() json.RawMessage {
	if !m.IsNotification() || m.Method != MethodCancelled {
		return nil
	}
	f, err := object(m.Params)
	if err != nil {
		return nil
	}
	if _, ok := CanonicalIDKey(f["requestId"]); !ok {
		return nil
	}
	return f["requestId"]
}

// ReplaceArguments splices only the value of the validated arguments field.
// InputOffset and RawMessage preserve extensions and numeric lexemes verbatim.
func ReplaceArguments(params, args json.RawMessage) (json.RawMessage, error) {
	if !json.Valid(args) || len(args) == 0 || bytes.TrimSpace(args)[0] != '{' {
		return nil, fmt.Errorf("invalid replacement arguments")
	}
	d := json.NewDecoder(bytes.NewReader(params))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("expected params object")
	}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return nil, err
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return nil, err
		}
		if key == "arguments" {
			end := int(d.InputOffset())
			out := make(json.RawMessage, 0, len(params)-len(value)+len(args))
			out = append(out, params[:end-len(value)]...)
			out = append(out, args...)
			return append(out, params[end:]...), nil
		}
	}
	return nil, fmt.Errorf("missing arguments")
}
