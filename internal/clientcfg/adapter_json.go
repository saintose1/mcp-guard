package clientcfg

import (
	"bytes"
	"encoding/json"
	"fmt"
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

	var root map[string]any
	if err := json.Unmarshal(trimmed, &root); err != nil {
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

		cmdVal, _ := entry["command"].(string)
		args := toStringSlice(entry["args"])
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

	var root map[string]any
	if err := json.Unmarshal(trimmed, &root); err != nil {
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
		cmdVal, _ := entry["command"].(string)
		if strings.TrimSpace(cmdVal) == "" {
			res.SkippedServers = append(res.SkippedServers, name+" (HTTP/SSE server - use mcp-guard proxy)")
			continue
		}
		origArgs := toStringSlice(entry["args"])
		if isAlreadyWrapped(cmdVal, origArgs) {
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

	updated, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("marshal updated config: %w", err)
	}
	updated = append(updated, '\n')
	res.Diff = simpleLineDiff(string(prettyOrRaw(trimmed)), string(updated))
	return updated, res, nil
}

func (jsonMCPServersAdapter) UnwrapInPlace(raw []byte) ([]byte, []string, bool, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return raw, nil, false, nil
	}

	var root map[string]any
	if err := json.Unmarshal(trimmed, &root); err != nil {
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
		cmdVal, _ := entry["command"].(string)
		args := toStringSlice(entry["args"])
		if !isAlreadyWrapped(cmdVal, args) {
			continue
		}
		origCmd, origArgs, ok := extractWrappedTarget(args)
		if !ok {
			continue
		}
		entry["command"] = origCmd
		entry["args"] = origArgs
		servers[name] = entry
		unwrapped = append(unwrapped, name)
		changed = true
	}
	if !changed {
		return raw, nil, false, nil
	}
	sort.Strings(unwrapped)
	updated, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, nil, false, err
	}
	updated = append(updated, '\n')
	return updated, unwrapped, true, nil
}
