package clientcfg

import (
	"bytes"
	"sort"
	"strconv"
	"strings"
)

// tomlCodexAdapter handles OpenAI Codex Desktop & CLI `config.toml` files.
// It uses a lossless, section-aware TOML editor that modifies ONLY `command` and `args`
// inside `[mcp_servers.<name>]` sections, preserving all user comments, formatting,
// unrelated tables, and `[mcp_servers.<name>.env]` sub-tables untouched.
type tomlCodexAdapter struct{}

func (tomlCodexAdapter) Format() Format    { return FormatTOMLCodex }
func (tomlCodexAdapter) BackupExt() string { return ".toml" }

type tomlKVRange struct {
	key        string
	startLine  int
	endLine    int // inclusive
	indent     string
	rawValue   string
	inlineComm string
}

type tomlSection struct {
	headerLine int
	endLine    int // exclusive
	serverName string
	isEnv      bool
	kvs        map[string]*tomlKVRange
}

func (tomlCodexAdapter) Inspect(raw []byte) ([]ServerInfo, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return nil, nil
	}

	lines := splitTOMLLines(string(raw))
	sections := parseCodexMCPSections(lines)

	byServer := make(map[string]*ServerInfo)
	order := make([]string, 0, len(sections))
	ensure := func(name string) *ServerInfo {
		if s, ok := byServer[name]; ok {
			return s
		}
		s := &ServerInfo{Name: name}
		byServer[name] = s
		order = append(order, name)
		return s
	}

	for _, sec := range sections {
		srv := ensure(sec.serverName)
		if sec.isEnv {
			if srv.Env == nil {
				srv.Env = make(map[string]string)
			}
			for k, kv := range sec.kvs {
				if val, ok := parseTOMLString(kv.rawValue); ok {
					srv.Env[k] = val
				} else {
					srv.Env[k] = strings.TrimSpace(kv.rawValue)
				}
			}
			continue
		}

		if kv, ok := sec.kvs["enabled"]; ok {
			if strings.EqualFold(strings.TrimSpace(kv.rawValue), "false") {
				srv.Disabled = true
			}
		}
		if kv, ok := sec.kvs["url"]; ok {
			if u, ok := parseTOMLString(kv.rawValue); ok && u != "" {
				srv.URL = u
			}
		}
		if kv, ok := sec.kvs["command"]; ok {
			if cmd, ok := parseTOMLString(kv.rawValue); ok {
				srv.RawCommand = cmd
			}
		}
		if kv, ok := sec.kvs["args"]; ok {
			if arr, ok := parseTOMLStringArray(kv.rawValue); ok {
				srv.RawArgs = arr
			}
		}
		if kv, ok := sec.kvs["env"]; ok {
			if inlineEnv := parseTOMLInlineStringTable(kv.rawValue); len(inlineEnv) > 0 {
				if srv.Env == nil {
					srv.Env = make(map[string]string)
				}
				for ek, ev := range inlineEnv {
					srv.Env[ek] = ev
				}
			}
		}
	}

	sort.Strings(order)
	out := make([]ServerInfo, 0, len(order))
	for _, name := range order {
		srv := byServer[name]
		if srv.RawCommand == "" && srv.URL != "" {
			srv.Transport = "remote"
			out = append(out, *srv)
			continue
		}
		if srv.RawCommand == "" {
			continue
		}
		srv.Transport = "stdio"
		if isAlreadyWrapped(srv.RawCommand, srv.RawArgs) {
			srv.Wrapped = true
			if origCmd, origArgs, ok := extractWrappedTarget(srv.RawArgs); ok {
				srv.Command = origCmd
				srv.Args = origArgs
			} else {
				srv.Command = srv.RawCommand
				srv.Args = srv.RawArgs
			}
		} else {
			srv.Command = srv.RawCommand
			srv.Args = srv.RawArgs
		}
		out = append(out, *srv)
	}
	return out, nil
}

func (tomlCodexAdapter) Wrap(raw []byte, opts WrapOptions) ([]byte, *WrapResult, error) {
	res := &WrapResult{Format: FormatTOMLCodex}
	if len(bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))) == 0 {
		return raw, res, nil
	}

	lineEnding := detectLineEnding(string(raw))
	hadTrailingNewline := strings.HasSuffix(string(raw), "\n")
	lines := splitTOMLLines(string(raw))
	sections := parseCodexMCPSections(lines)

	guardBin := opts.GuardBinary
	if guardBin == "" {
		guardBin = "mcp-guard"
	}
	// Always use forward slashes in TOML strings across all OSes to prevent Windows backslash escape issues.
	guardBinTOML := strings.ReplaceAll(guardBin, `\`, "/")

	// Collect edits from bottom to top so line indices never shift during application.
	type lineEdit struct {
		startLine   int
		endLine     int // inclusive; if startLine > endLine, insert before startLine
		replacement []string
	}
	var edits []lineEdit

	// Sort sections deterministically for result reporting while collecting edits.
	for _, sec := range sections {
		if sec.isEnv {
			continue
		}
		name := sec.serverName
		urlKV, hasURL := sec.kvs["url"]
		cmdKV, hasCmd := sec.kvs["command"]

		if !hasCmd {
			if hasURL && strings.TrimSpace(urlKV.rawValue) != "" {
				res.SkippedServers = append(res.SkippedServers, name+" (remote HTTP/SSE server - use mcp-guard proxy)")
			}
			continue
		}

		origCmd, ok := parseTOMLString(cmdKV.rawValue)
		if !ok || strings.TrimSpace(origCmd) == "" {
			res.SkippedServers = append(res.SkippedServers, name+" (unreadable command value)")
			continue
		}

		var origArgs []string
		argsKV, hasArgs := sec.kvs["args"]
		if hasArgs {
			if parsed, ok := parseTOMLStringArray(argsKV.rawValue); ok {
				origArgs = parsed
			}
		}

		if isAlreadyWrapped(origCmd, origArgs) {
			res.SkippedServers = append(res.SkippedServers, name+" (already wrapped)")
			continue
		}

		// Normalize paths inside wrapped options to forward slashes for clean TOML.
		tomlOpts := opts
		if tomlOpts.PolicyPath != "" {
			tomlOpts.PolicyPath = strings.ReplaceAll(tomlOpts.PolicyPath, `\`, "/")
		}
		newArgs := buildWrapArgs(name, tomlOpts, origCmd, origArgs)

		cmdLine := cmdKV.indent + "command = " + formatTOMLString(guardBinTOML)
		if cmdKV.inlineComm != "" {
			cmdLine += " " + cmdKV.inlineComm
		}
		argsLine := cmdKV.indent + "args = " + formatTOMLStringArray(newArgs)
		if hasArgs {
			argsLine = argsKV.indent + "args = " + formatTOMLStringArray(newArgs)
			if argsKV.inlineComm != "" {
				argsLine += " " + argsKV.inlineComm
			}
			edits = append(edits, lineEdit{
				startLine:   cmdKV.startLine,
				endLine:     cmdKV.endLine,
				replacement: []string{cmdLine},
			})
			edits = append(edits, lineEdit{
				startLine:   argsKV.startLine,
				endLine:     argsKV.endLine,
				replacement: []string{argsLine},
			})
		} else {
			// Insert args right after command line.
			edits = append(edits, lineEdit{
				startLine:   cmdKV.startLine,
				endLine:     cmdKV.endLine,
				replacement: []string{cmdLine, argsLine},
			})
		}

		res.WrappedServers = append(res.WrappedServers, name)
		res.Changed = true
	}

	sort.Strings(res.WrappedServers)
	sort.Strings(res.SkippedServers)

	if !res.Changed {
		return raw, res, nil
	}

	// Apply edits from highest startLine down to lowest.
	sort.Slice(edits, func(i, j int) bool {
		return edits[i].startLine > edits[j].startLine
	})

	outLines := append([]string(nil), lines...)
	for _, ed := range edits {
		updated := make([]string, 0, len(outLines)-(ed.endLine-ed.startLine+1)+len(ed.replacement))
		updated = append(updated, outLines[:ed.startLine]...)
		updated = append(updated, ed.replacement...)
		updated = append(updated, outLines[ed.endLine+1:]...)
		outLines = updated
	}

	joined := strings.Join(outLines, lineEnding)
	if hadTrailingNewline && !strings.HasSuffix(joined, "\n") {
		joined += lineEnding
	}
	res.Diff = simpleLineDiff(strings.ReplaceAll(string(raw), "\r\n", "\n"), strings.ReplaceAll(joined, "\r\n", "\n"))
	return []byte(joined), res, nil
}

func (tomlCodexAdapter) UnwrapInPlace(raw []byte) ([]byte, []string, bool, error) {
	if len(bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))) == 0 {
		return raw, nil, false, nil
	}

	lineEnding := detectLineEnding(string(raw))
	hadTrailingNewline := strings.HasSuffix(string(raw), "\n")
	lines := splitTOMLLines(string(raw))
	sections := parseCodexMCPSections(lines)

	type lineEdit struct {
		startLine   int
		endLine     int
		replacement []string
	}
	var edits []lineEdit
	var unwrapped []string

	for _, sec := range sections {
		if sec.isEnv {
			continue
		}
		cmdKV, hasCmd := sec.kvs["command"]
		argsKV, hasArgs := sec.kvs["args"]
		if !hasCmd || !hasArgs {
			continue
		}
		cmdVal, ok := parseTOMLString(cmdKV.rawValue)
		if !ok {
			continue
		}
		argsVal, ok := parseTOMLStringArray(argsKV.rawValue)
		if !ok || !isAlreadyWrapped(cmdVal, argsVal) {
			continue
		}
		origCmd, origArgs, ok := extractWrappedTarget(argsVal)
		if !ok {
			continue
		}

		cmdLine := cmdKV.indent + "command = " + formatTOMLString(origCmd)
		if cmdKV.inlineComm != "" {
			cmdLine += " " + cmdKV.inlineComm
		}
		argsLine := argsKV.indent + "args = " + formatTOMLStringArray(origArgs)
		if argsKV.inlineComm != "" {
			argsLine += " " + argsKV.inlineComm
		}

		edits = append(edits, lineEdit{startLine: cmdKV.startLine, endLine: cmdKV.endLine, replacement: []string{cmdLine}})
		edits = append(edits, lineEdit{startLine: argsKV.startLine, endLine: argsKV.endLine, replacement: []string{argsLine}})
		unwrapped = append(unwrapped, sec.serverName)
	}

	if len(unwrapped) == 0 {
		return raw, nil, false, nil
	}

	sort.Strings(unwrapped)
	sort.Slice(edits, func(i, j int) bool {
		return edits[i].startLine > edits[j].startLine
	})

	outLines := append([]string(nil), lines...)
	for _, ed := range edits {
		updated := make([]string, 0, len(outLines)-(ed.endLine-ed.startLine+1)+len(ed.replacement))
		updated = append(updated, outLines[:ed.startLine]...)
		updated = append(updated, ed.replacement...)
		updated = append(updated, outLines[ed.endLine+1:]...)
		outLines = updated
	}

	joined := strings.Join(outLines, lineEnding)
	if hadTrailingNewline && !strings.HasSuffix(joined, "\n") {
		joined += lineEnding
	}
	return []byte(joined), unwrapped, true, nil
}

// --- Lossless TOML Section & Value Helpers ---

func detectLineEnding(s string) string {
	if strings.Contains(s, "\r\n") {
		return "\r\n"
	}
	return "\n"
}

func splitTOMLLines(s string) []string {
	s = strings.TrimPrefix(s, "\xEF\xBB\xBF")
	norm := strings.ReplaceAll(s, "\r\n", "\n")
	norm = strings.TrimSuffix(norm, "\n")
	if norm == "" {
		return nil
	}
	return strings.Split(norm, "\n")
}

func parseCodexMCPSections(lines []string) []*tomlSection {
	var sections []*tomlSection
	var current *tomlSection

	closeCurrent := func(endIdx int) {
		if current != nil {
			current.endLine = endIdx
			parseSectionKVs(lines, current)
			sections = append(sections, current)
			current = nil
		}
	}

	for i, rawLine := range lines {
		code, _ := splitTOMLComment(rawLine)
		trimmed := strings.TrimSpace(code)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") && !strings.HasPrefix(trimmed, "[[") {
			closeCurrent(i)
			inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			parts := splitTOMLHeaderPath(inner)
			if len(parts) == 2 && parts[0] == "mcp_servers" && parts[1] != "" {
				current = &tomlSection{
					headerLine: i,
					serverName: parts[1],
					isEnv:      false,
					kvs:        make(map[string]*tomlKVRange),
				}
			} else if len(parts) == 3 && parts[0] == "mcp_servers" && parts[1] != "" && parts[2] == "env" {
				current = &tomlSection{
					headerLine: i,
					serverName: parts[1],
					isEnv:      true,
					kvs:        make(map[string]*tomlKVRange),
				}
			}
		}
	}
	closeCurrent(len(lines))
	return sections
}

func parseSectionKVs(lines []string, sec *tomlSection) {
	for i := sec.headerLine + 1; i < sec.endLine; i++ {
		rawLine := lines[i]
		code, comm := splitTOMLComment(rawLine)
		trimmed := strings.TrimSpace(code)
		if trimmed == "" {
			continue
		}

		eqIdx := findUnquotedByte(code, '=')
		if eqIdx < 0 {
			continue
		}
		keyRaw := strings.TrimSpace(code[:eqIdx])
		key := unquoteTOMLKey(keyRaw)
		if key == "" {
			continue
		}

		indent := leadingWhitespace(rawLine)
		valPart := strings.TrimSpace(code[eqIdx+1:])
		endLine := i
		inlineComm := comm

		// Support multi-line arrays (`args = [\n  ...\n]`) and multi-line inline tables.
		if strings.HasPrefix(valPart, "[") && bracketBalance(valPart) > 0 {
			var combined strings.Builder
			combined.WriteString(valPart)
			bal := bracketBalance(valPart)
			for endLine+1 < sec.endLine && bal > 0 {
				endLine++
				nextCode, nextComm := splitTOMLComment(lines[endLine])
				combined.WriteByte('\n')
				combined.WriteString(nextCode)
				bal += bracketBalance(nextCode)
				if bal <= 0 {
					inlineComm = nextComm
				}
			}
			valPart = strings.TrimSpace(combined.String())
		}

		sec.kvs[key] = &tomlKVRange{
			key:        key,
			startLine:  i,
			endLine:    endLine,
			indent:     indent,
			rawValue:   valPart,
			inlineComm: strings.TrimSpace(inlineComm),
		}
		i = endLine
	}
}

func splitTOMLHeaderPath(inner string) []string {
	var parts []string
	var cur strings.Builder
	inQuote := byte(0)
	escaped := false

	flush := func() {
		s := strings.TrimSpace(cur.String())
		if s != "" {
			parts = append(parts, unquoteTOMLKey(s))
		}
		cur.Reset()
	}

	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if inQuote != 0 {
			cur.WriteByte(c)
			if inQuote == '"' && escaped {
				escaped = false
				continue
			}
			if inQuote == '"' && c == '\\' {
				escaped = true
			} else if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			cur.WriteByte(c)
			continue
		}
		if c == '.' {
			flush()
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return parts
}

func unquoteTOMLKey(k string) string {
	k = strings.TrimSpace(k)
	if len(k) >= 2 && k[0] == '"' && k[len(k)-1] == '"' {
		if s, err := strconv.Unquote(k); err == nil {
			return s
		}
		return k[1 : len(k)-1]
	}
	if len(k) >= 2 && k[0] == '\'' && k[len(k)-1] == '\'' {
		return k[1 : len(k)-1]
	}
	return k
}

func splitTOMLComment(line string) (code, comment string) {
	inQuote := byte(0)
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			if inQuote == '"' && escaped {
				escaped = false
				continue
			}
			if inQuote == '"' && c == '\\' {
				escaped = true
			} else if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '#' {
			return line[:i], line[i:]
		}
	}
	return line, ""
}

func findUnquotedByte(s string, target byte) int {
	inQuote := byte(0)
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if inQuote == '"' && escaped {
				escaped = false
				continue
			}
			if inQuote == '"' && c == '\\' {
				escaped = true
			} else if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == target {
			return i
		}
	}
	return -1
}

func bracketBalance(s string) int {
	bal := 0
	inQuote := byte(0)
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if inQuote == '"' && escaped {
				escaped = false
				continue
			}
			if inQuote == '"' && c == '\\' {
				escaped = true
			} else if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '[' {
			bal++
		} else if c == ']' {
			bal--
		}
	}
	return bal
}

func leadingWhitespace(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return s[:i]
}

func parseTOMLString(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 2 {
		return "", false
	}
	if s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1], true
	}
	if s[0] == '"' && s[len(s)-1] == '"' {
		if u, err := strconv.Unquote(s); err == nil {
			return u, true
		}
		return s[1 : len(s)-1], true
	}
	return "", false
}

func parseTOMLStringArray(raw string) ([]string, bool) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, false
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return []string{}, true
	}

	var elems []string
	var cur strings.Builder
	inQuote := byte(0)
	escaped := false

	flush := func() {
		tok := strings.TrimSpace(cur.String())
		if tok != "" {
			if val, ok := parseTOMLString(tok); ok {
				elems = append(elems, val)
			}
		}
		cur.Reset()
	}

	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if inQuote != 0 {
			cur.WriteByte(c)
			if inQuote == '"' && escaped {
				escaped = false
				continue
			}
			if inQuote == '"' && c == '\\' {
				escaped = true
			} else if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			cur.WriteByte(c)
			continue
		}
		if c == ',' {
			flush()
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return elems, true
}

func parseTOMLInlineStringTable(raw string) map[string]string {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return nil
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil
	}
	out := make(map[string]string)
	var cur strings.Builder
	inQuote := byte(0)
	escaped := false

	flush := func() {
		pair := strings.TrimSpace(cur.String())
		cur.Reset()
		if pair == "" {
			return
		}
		eq := findUnquotedByte(pair, '=')
		if eq < 0 {
			return
		}
		k := unquoteTOMLKey(pair[:eq])
		vRaw := strings.TrimSpace(pair[eq+1:])
		if v, ok := parseTOMLString(vRaw); ok {
			out[k] = v
		} else {
			out[k] = vRaw
		}
	}

	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if inQuote != 0 {
			cur.WriteByte(c)
			if inQuote == '"' && escaped {
				escaped = false
				continue
			}
			if inQuote == '"' && c == '\\' {
				escaped = true
			} else if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			cur.WriteByte(c)
			continue
		}
		if c == ',' {
			flush()
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return out
}

func formatTOMLString(s string) string {
	var sb strings.Builder
	sb.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			sb.WriteString(`\\`)
		case '"':
			sb.WriteString(`\"`)
		case '\n':
			sb.WriteString(`\n`)
		case '\r':
			sb.WriteString(`\r`)
		case '\t':
			sb.WriteString(`\t`)
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteByte('"')
	return sb.String()
}

func formatTOMLStringArray(items []string) string {
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = formatTOMLString(item)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}
