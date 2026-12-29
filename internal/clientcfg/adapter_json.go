package clientcfg

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
)

// jsonMCPServersAdapter handles standard JSON configs with a top-level "mcpServers" object
// (Google Antigravity, Claude Code ~/.claude.json & .mcp.json, Claude Desktop, Cursor).
type jsonMCPServersAdapter struct{}

func (jsonMCPServersAdapter) Format() Format    { return FormatJSONMCPServers }
func (jsonMCPServersAdapter) BackupExt() string { return ".json" }

func (jsonMCPServersAdapter) Inspect(raw []byte) ([]ServerInfo, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		// Edge case: 0-byte or whitespace-only files (common for fresh Antigravity mcp_config.json).
		return nil, nil
	}

	root, err := decodeJSONObjectStrict(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse JSON config: %w", err)
	}

	serversRaw, ok := root["mcpServers"]
	if !ok || serversRaw == nil {
		return nil, nil
	}
	servers, ok := serversRaw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("mcpServers is not a JSON object")
	}

	names := sortedMapKeys(servers)
	out := make([]ServerInfo, 0, len(names))
	for _, name := range names {
		entry, ok := servers[name].(map[string]any)
		if !ok {
			continue
		}
		info := ServerInfo{
			Name: name,
			Env:  extractStringMap(entry["env"]),
		}
		if d, ok := entry["disabled"].(bool); ok {
			info.Disabled = d
		}

		cmdVal, err := strictOptionalString(entry["command"], name+".command")
		if err != nil {
			return nil, err
		}
		args, err := strictStringSlice(entry["args"], name+".args")
		if err != nil {
			return nil, err
		}
		urlVal := firstNonEmptyString(entry["url"], entry["serverUrl"], entry["httpUrl"])

		if strings.TrimSpace(cmdVal) == "" && urlVal != "" {
			info.Transport = "remote"
			info.URL = urlVal
			out = append(out, info)
			continue
		}
		if strings.TrimSpace(cmdVal) == "" {
			continue
		}

		info.Transport = "stdio"
		info.RawCommand = cmdVal
		info.RawArgs = args
		if isAlreadyWrapped(cmdVal, args) {
			info.Wrapped = true
			if origCmd, origArgs, ok := extractWrappedTarget(args); ok {
				info.Command = origCmd
				info.Args = origArgs
			} else {
				info.Command = cmdVal
				info.Args = args
			}
		} else {
			info.Command = cmdVal
			info.Args = args
		}
		out = append(out, info)
	}
	return out, nil
}

func (jsonMCPServersAdapter) Wrap(raw []byte, opts WrapOptions) ([]byte, *WrapResult, error) {
	res := &WrapResult{Format: FormatJSONMCPServers}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return raw, res, nil
	}

	root, err := decodeJSONObjectStrict(trimmed)
	if err != nil {
		return nil, nil, fmt.Errorf("parse JSON config: %w", err)
	}

	serversRaw, ok := root["mcpServers"]
	if !ok || serversRaw == nil {
		return raw, res, nil
	}
	servers, ok := serversRaw.(map[string]any)
	if !ok {
		return nil, nil, fmt.Errorf("mcpServers is not a JSON object")
	}

	guardBin := opts.GuardBinary
	if guardBin == "" {
		guardBin = "mcp-guard"
	}

	for _, name := range sortedMapKeys(servers) {
		entry, ok := servers[name].(map[string]any)
		if !ok {
			res.SkippedServers = append(res.SkippedServers, name+" (non-object entry)")
			continue
		}
		cmdVal, err := strictOptionalString(entry["command"], name+".command")
		if err != nil {
			return raw, res, err
		}
		if strings.TrimSpace(cmdVal) == "" {
			res.SkippedServers = append(res.SkippedServers, name+" (HTTP/SSE server - use mcp-guard proxy)")
			continue
		}
		origArgs, err := strictStringSlice(entry["args"], name+".args")
		if err != nil {
			return raw, res, err
		}
		if isAlreadyWrappedWithBinary(cmdVal, origArgs, guardBin) {
			res.SkippedServers = append(res.SkippedServers, name+" (already wrapped)")
			continue
		}

		newArgs := buildWrapArgs(name, opts, cmdVal, origArgs)
		entry["command"] = guardBin
		entry["args"] = newArgs
		servers[name] = entry
		res.WrappedServers = append(res.WrappedServers, name)
		res.Changed = true
	}

	if !res.Changed {
		return raw, res, nil
	}

	sort.Strings(res.WrappedServers)
	updated, _, _, err := patchJSONFields(raw, servers, res.WrappedServers, false, true)
	if err != nil {
		return nil, nil, fmt.Errorf("patch JSON config: %w", err)
	}
	res.Diff = wrapSummary(res.WrappedServers)
	return updated, res, nil
}

func (jsonMCPServersAdapter) UnwrapInPlace(raw []byte) ([]byte, []string, bool, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return raw, nil, false, nil
	}

	root, err := decodeJSONObjectStrict(trimmed)
	if err != nil {
		return nil, nil, false, fmt.Errorf("parse JSON config: %w", err)
	}
	servers, ok := root["mcpServers"].(map[string]any)
	if !ok {
		return raw, nil, false, nil
	}

	var unwrapped []string
	changed := false
	for _, name := range sortedMapKeys(servers) {
		entry, ok := servers[name].(map[string]any)
		if !ok {
			continue
		}
		cmdVal, err := strictOptionalString(entry["command"], name+".command")
		if err != nil {
			return nil, nil, false, err
		}
		args, err := strictStringSlice(entry["args"], name+".args")
		if err != nil {
			return nil, nil, false, err
		}
		if !isAlreadyWrapped(cmdVal, args) {
			continue
		}
		origCmd, origArgs, ok := extractWrappedTarget(args)
		if !ok {
			continue
		}
		entry["command"] = origCmd
		if origArgs == nil {
			origArgs = []string{}
		}
		entry["args"] = origArgs
		servers[name] = entry
		unwrapped = append(unwrapped, name)
		changed = true
	}
	if !changed {
		return raw, nil, false, nil
	}
	sort.Strings(unwrapped)
	return patchJSONFields(raw, servers, unwrapped, false, false)
}

// decodeJSONObjectStrict parses a single JSON object using json.Number (preventing
// float64 precision loss) and rejects duplicate keys anywhere in the object tree (MG-049).
func decodeJSONObjectStrict(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	val, err := decodeJSONValueStrict(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON data")
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("top-level JSON value must be an object")
	}
	return obj, nil
}

const maxJSONConfigDepth = 64

func decodeJSONValueStrict(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONConfigDepth {
		return nil, fmt.Errorf("JSON nesting depth exceeds limit (%d)", maxJSONConfigDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := kTok.(string)
			if !ok {
				return nil, fmt.Errorf("expected string object key")
			}
			if _, dup := obj[key]; dup {
				return nil, fmt.Errorf("duplicate JSON key %q", key)
			}
			val, err := decodeJSONValueStrict(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return nil, fmt.Errorf("expected closing '}'")
		}
		return obj, nil
	case '[':
		arr := make([]any, 0)
		for dec.More() {
			val, err := decodeJSONValueStrict(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return nil, fmt.Errorf("expected closing ']'")
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func strictOptionalString(v any, field string) (string, error) {
	if v == nil {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", field)
	}
	return s, nil
}

func strictStringSlice(v any, field string) ([]string, error) {
	if v == nil {
		return nil, nil
	}
	switch arr := v.(type) {
	case []string:
		return append([]string(nil), arr...), nil
	case []any:
		out := make([]string, 0, len(arr))
		for i, item := range arr {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("%s[%d] must be a string", field, i)
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%s must be an array of strings", field)
	}
}

// patchJSONFields surgically replaces only the edited command/args value spans in raw JSON/JSONC,
// preserving all comments, formatting, trailing commas, and numeric lexemes outside those fields (MG-049).
func patchJSONFields(raw []byte, servers map[string]any, names []string, openCode bool, allowInsertArgs bool) ([]byte, []string, bool, error) {
	clean := StripJSONC(raw)
	prefix := len(raw) - len(clean)
	type replacement struct {
		start, end int
		data       []byte
	}
	var edits []replacement
	editedServers := make(map[string]struct{}, len(names))

	// Visit only objects along the server path. RawMessage + InputOffset gives exact byte spans
	// because StripJSONC preserves byte lengths (except the leading UTF-8 BOM accounted for in prefix).
	var visit func([]byte, int, []string) error
	visit = func(data []byte, offset int, path []string) error {
		dec := json.NewDecoder(bytes.NewReader(data))
		if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
			return fmt.Errorf("invalid server object")
		}
		seenKeys := make(map[string]struct{})
		var (
			cmdEditIdx int = -1
			sawArgs    bool
		)
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := tok.(string)
			if !ok {
				return fmt.Errorf("expected string key")
			}
			if _, dup := seenKeys[key]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seenKeys[key] = struct{}{}

			var v json.RawMessage
			if err := dec.Decode(&v); err != nil {
				return err
			}
			end := offset + int(dec.InputOffset())
			start := end - len(v)
			switch len(path) {
			case 0:
				if openCode && key == "mcp" || !openCode && key == "mcpServers" {
					if err := visit(v, start, []string{key}); err != nil {
						return err
					}
				}
			case 1:
				if openCode && key == "servers" && path[0] == "mcp" {
					if err := visit(v, start, []string{"servers"}); err != nil {
						return err
					}
				} else if _, ok := slices.BinarySearch(names, key); ok {
					if err := visit(v, start, []string{path[0], key}); err != nil {
						return err
					}
				}
			case 2:
				srvName := path[1]
				entry := servers[srvName].(map[string]any)
				if key == "command" {
					b, err := json.Marshal(entry["command"])
					if err != nil {
						return err
					}
					cmdEditIdx = len(edits)
					edits = append(edits, replacement{start, end, b})
					editedServers[srvName] = struct{}{}
				} else if !openCode && key == "args" {
					b, err := json.Marshal(entry["args"])
					if err != nil {
						return err
					}
					sawArgs = true
					edits = append(edits, replacement{start, end, b})
				}
			}
		}
		if len(path) == 2 && !openCode {
			if cmdEditIdx < 0 {
				return fmt.Errorf("missing command field for server %q", path[1])
			}
			if !sawArgs {
				if !allowInsertArgs {
					return fmt.Errorf("missing args field for server %q", path[1])
				}
				entry := servers[path[1]].(map[string]any)
				argsJSON, err := json.Marshal(entry["args"])
				if err != nil {
					return err
				}
				// Appending `, "args": [...]` directly after the command value span is valid
				// in all JSON and JSONC layouts without disturbing surrounding trivia.
				combined := make([]byte, 0, len(edits[cmdEditIdx].data)+len(argsJSON)+10)
				combined = append(combined, edits[cmdEditIdx].data...)
				combined = append(combined, `, "args": `...)
				combined = append(combined, argsJSON...)
				edits[cmdEditIdx].data = combined
			}
		}
		return nil
	}

	if err := visit(clean, prefix, nil); err != nil {
		return raw, nil, false, err
	}
	if len(editedServers) != len(names) {
		return raw, nil, false, fmt.Errorf("ambiguous wrapper fields")
	}

	sort.Slice(edits, func(i, j int) bool { return edits[i].start < edits[j].start })
	var out bytes.Buffer
	last := 0
	for _, e := range edits {
		if e.start < last || e.end > len(raw) {
			return raw, nil, false, fmt.Errorf("overlapping or out-of-bounds edit span")
		}
		out.Write(raw[last:e.start])
		out.Write(e.data)
		last = e.end
	}
	out.Write(raw[last:])
	return out.Bytes(), names, true, nil
}
