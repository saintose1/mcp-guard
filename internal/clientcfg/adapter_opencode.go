package clientcfg

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
)

// jsoncOpenCodeAdapter handles OpenCode `opencode.json` and `opencode.jsonc` configs.
// Supports both `mcp.servers.<name>` and flat `mcp.<name>` schemas where local servers
// use `"type": "local"` and `"command": ["npx", "-y", "pkg"]` with `"environment": {...}`.
type jsoncOpenCodeAdapter struct{}

func (jsoncOpenCodeAdapter) Format() Format    { return FormatJSONCOpenCode }
func (jsoncOpenCodeAdapter) BackupExt() string { return ".json" }

func (jsoncOpenCodeAdapter) Inspect(raw []byte) ([]ServerInfo, error) {
	cleaned, err := StripJSONCStrict(raw)
	if err != nil {
		return nil, fmt.Errorf("parse OpenCode JSONC config: %w", err)
	}
	cleaned = bytes.TrimSpace(cleaned)
	if len(cleaned) == 0 {
		return nil, nil
	}

	root, err := decodeJSONObjectStrict(cleaned)
	if err != nil {
		return nil, fmt.Errorf("parse OpenCode JSONC config: %w", err)
	}

	servers := extractOpenCodeServerMap(root)
	if len(servers) == 0 {
		return nil, nil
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
			Env:  extractOpenCodeEnv(entry),
		}
		if d, ok := entry["disabled"].(bool); ok {
			info.Disabled = d
		}
		if en, ok := entry["enabled"].(bool); ok && !en {
			info.Disabled = true
		}

		srvType, _ := entry["type"].(string)
		urlVal := firstNonEmptyString(entry["url"], entry["serverUrl"])
		cmdArr, err := strictOpenCodeCommand(entry["command"], name+".command")
		if err != nil {
			return nil, err
		}

		if strings.EqualFold(srvType, "remote") || (len(cmdArr) == 0 && urlVal != "") {
			info.Transport = "remote"
			info.URL = urlVal
			out = append(out, info)
			continue
		}
		if len(cmdArr) == 0 {
			continue
		}

		info.Transport = "stdio"
		info.RawCommand = cmdArr[0]
		info.RawArgs = cmdArr[1:]
		if isAlreadyWrapped(cmdArr[0], cmdArr[1:]) {
			info.Wrapped = true
			if origCmd, origArgs, ok := extractWrappedTarget(cmdArr[1:]); ok {
				info.Command = origCmd
				info.Args = origArgs
			} else {
				info.Command = cmdArr[0]
				info.Args = cmdArr[1:]
			}
		} else {
			info.Command = cmdArr[0]
			info.Args = cmdArr[1:]
		}
		out = append(out, info)
	}
	return out, nil
}

func (jsoncOpenCodeAdapter) Wrap(raw []byte, opts WrapOptions) ([]byte, *WrapResult, error) {
	res := &WrapResult{Format: FormatJSONCOpenCode}
	cleaned, err := StripJSONCStrict(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("parse OpenCode JSONC config: %w", err)
	}
	cleaned = bytes.TrimSpace(cleaned)
	if len(cleaned) == 0 {
		return raw, res, nil
	}

	root, err := decodeJSONObjectStrict(cleaned)
	if err != nil {
		return nil, nil, fmt.Errorf("parse OpenCode JSONC config: %w", err)
	}

	servers := extractOpenCodeServerMap(root)
	if len(servers) == 0 {
		return raw, res, nil
	}

	guardBin := opts.GuardBinary
	if guardBin == "" {
		guardBin = "mcp-guard"
	}

	for _, name := range sortedMapKeys(servers) {
		entry, ok := servers[name].(map[string]any)
		if !ok {
			continue
		}
		srvType, _ := entry["type"].(string)
		cmdArr, err := strictOpenCodeCommand(entry["command"], name+".command")
		if err != nil {
			return raw, res, err
		}
		urlVal := firstNonEmptyString(entry["url"], entry["serverUrl"])

		if strings.EqualFold(srvType, "remote") || (len(cmdArr) == 0 && urlVal != "") {
			res.SkippedServers = append(res.SkippedServers, name+" (remote HTTP/SSE server - use mcp-guard proxy)")
			continue
		}
		if len(cmdArr) == 0 {
			res.SkippedServers = append(res.SkippedServers, name+" (missing command array)")
			continue
		}
		if isAlreadyWrappedWithBinary(cmdArr[0], cmdArr[1:], guardBin) {
			res.SkippedServers = append(res.SkippedServers, name+" (already wrapped)")
			continue
		}

		wrappedCmd := append([]string{guardBin}, buildWrapArgs(name, opts, cmdArr[0], cmdArr[1:])...)
		entry["command"] = wrappedCmd
		servers[name] = entry
		res.WrappedServers = append(res.WrappedServers, name)
		res.Changed = true
	}

	if !res.Changed {
		return raw, res, nil
	}

	sort.Strings(res.WrappedServers)
	updated, _, _, err := patchJSONFields(raw, servers, res.WrappedServers, true, false)
	if err != nil {
		return nil, nil, fmt.Errorf("patch OpenCode JSONC config: %w", err)
	}
	res.Diff = wrapSummary(res.WrappedServers)
	return updated, res, nil
}

func (jsoncOpenCodeAdapter) UnwrapInPlace(raw []byte) ([]byte, []string, bool, error) {
	cleaned, err := StripJSONCStrict(raw)
	if err != nil {
		return nil, nil, false, fmt.Errorf("parse OpenCode JSONC config: %w", err)
	}
	cleaned = bytes.TrimSpace(cleaned)
	if len(cleaned) == 0 {
		return raw, nil, false, nil
	}

	root, err := decodeJSONObjectStrict(cleaned)
	if err != nil {
		return nil, nil, false, fmt.Errorf("parse OpenCode JSONC config: %w", err)
	}

	servers := extractOpenCodeServerMap(root)
	if len(servers) == 0 {
		return raw, nil, false, nil
	}

	var unwrapped []string
	changed := false
	for _, name := range sortedMapKeys(servers) {
		entry, ok := servers[name].(map[string]any)
		if !ok {
			continue
		}
		cmdArr, err := strictOpenCodeCommand(entry["command"], name+".command")
		if err != nil {
			return nil, nil, false, err
		}
		if len(cmdArr) < 2 || !isAlreadyWrapped(cmdArr[0], cmdArr[1:]) {
			continue
		}
		origCmd, origArgs, ok := extractWrappedTarget(cmdArr[1:])
		if !ok {
			continue
		}
		restored := append([]string{origCmd}, origArgs...)
		entry["command"] = restored
		servers[name] = entry
		unwrapped = append(unwrapped, name)
		changed = true
	}

	if !changed {
		return raw, nil, false, nil
	}
	sort.Strings(unwrapped)
	return patchJSONFields(raw, servers, unwrapped, true, false)
}

// extractOpenCodeServerMap locates the mutable server map inside an OpenCode config,
// supporting both `mcp.servers.<name>` (primary) and flat `mcp.<name>` (where entries
// contain `"type": "local"` / `"type": "remote"` / `"command"` / `"url"`).
func extractOpenCodeServerMap(root map[string]any) map[string]any {
	mcpRaw, ok := root["mcp"]
	if !ok {
		return nil
	}
	mcpObj, ok := mcpRaw.(map[string]any)
	if !ok {
		return nil
	}

	if serversObj, ok := mcpObj["servers"].(map[string]any); ok {
		return serversObj
	}

	// Flat `mcp.<name>` map: verify at least one entry looks like a server object.
	hasServerEntry := false
	for _, v := range mcpObj {
		if entry, ok := v.(map[string]any); ok {
			if _, hasType := entry["type"]; hasType {
				hasServerEntry = true
				break
			}
			if _, hasCmd := entry["command"]; hasCmd {
				hasServerEntry = true
				break
			}
			if _, hasURL := entry["url"]; hasURL {
				hasServerEntry = true
				break
			}
		}
	}
	if hasServerEntry {
		return mcpObj
	}
	return nil
}

func strictOpenCodeCommand(v any, field string) ([]string, error) {
	if v == nil {
		return nil, nil
	}
	switch c := v.(type) {
	case []any, []string:
		return strictStringSlice(c, field)
	case string:
		if strings.TrimSpace(c) != "" {
			return []string{c}, nil
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("%s must be a string or array of strings", field)
	}
}

func extractOpenCodeEnv(entry map[string]any) map[string]string {
	env := extractStringMap(entry["environment"])
	if len(env) > 0 {
		return env
	}
	return extractStringMap(entry["env"])
}
