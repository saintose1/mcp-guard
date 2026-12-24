package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// Common MCP method names.
const (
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
	t.Extra = nil
	for k, v := range raw {
		switch k {
		case "name":
			if err := json.Unmarshal(v, &t.Name); err != nil {
				return err
			}
		case "title":
			if err := json.Unmarshal(v, &t.Title); err != nil {
				return err
			}
		case "description":
			if err := json.Unmarshal(v, &t.Description); err != nil {
				return err
			}
		case "inputSchema":
			t.InputSchema = append(json.RawMessage(nil), v...)
		case "outputSchema":
			t.OutputSchema = append(json.RawMessage(nil), v...)
		case "annotations":
			t.Annotations = append(json.RawMessage(nil), v...)
		default:
			if t.Extra == nil {
				t.Extra = make(map[string]json.RawMessage)
			}
			t.Extra[k] = append(json.RawMessage(nil), v...)
		}
	}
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
	r.Extra = nil
	r.Tools = []Tool{}
	for k, v := range raw {
		switch k {
		case "tools":
			if err := json.Unmarshal(v, &r.Tools); err != nil {
				return err
			}
		case "nextCursor":
			if err := json.Unmarshal(v, &r.NextCursor); err != nil {
				return err
			}
		default:
			if r.Extra == nil {
				r.Extra = make(map[string]json.RawMessage)
			}
			r.Extra[k] = append(json.RawMessage(nil), v...)
		}
	}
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
	var p ToolCallParams
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, fmt.Errorf("invalid tools/call params: %w", err)
	}
	if p.Name == "" {
		return nil, fmt.Errorf("tools/call params missing tool name")
	}
	return &p, nil
}

// ParseResourceReadParams extracts ResourceReadParams from a message's Params field.
func ParseResourceReadParams(params json.RawMessage) (*ResourceReadParams, error) {
	if len(bytes.TrimSpace(params)) == 0 {
		return nil, fmt.Errorf("missing resources/read params")
	}
	var p ResourceReadParams
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, fmt.Errorf("invalid resources/read params: %w", err)
	}
	if p.URI == "" {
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
	return &res, nil
}
