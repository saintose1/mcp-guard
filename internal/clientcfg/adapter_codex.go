package clientcfg

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// tomlCodexAdapter handles OpenAI Codex Desktop & CLI `config.toml` files.
// It uses a lossless, section-aware TOML editor that modifies ONLY `command` and `args`
// inside `[mcp_servers.<name>]` sections, preserving all user comments, formatting,
// unrelated tables, and `[mcp_servers.<name>.env]` sub-tables untouched.
type tomlCodexAdapter struct{}

func (tomlCodexAdapter) Format() Format    { return FormatTOMLCodex }
func (tomlCodexAdapter) BackupExt() string { return ".toml" }

type tomlKVRange struct {
	startLine  int
	endLine    int // inclusive
	indent     string
	rawValue   string
	inlineComm string
}

type tomlSection struct {
	headerLine int
	command    string
	args       []string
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
	sections, err := parseCodexMCPSections(lines)
	if err != nil {
		return nil, err
	}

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
		srv.RawCommand, srv.RawArgs = sec.command, sec.args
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

	lines := splitTOMLLines(string(raw))
	sections, err := parseCodexMCPSections(lines)
	if err != nil {
		return raw, res, err
	}
	expected := map[string]tomlCommand{}

	guardBin := opts.GuardBinary
	if guardBin == "" {
		guardBin = "mcp-guard"
	}
	// Always use forward slashes in TOML strings across all OSes to prevent Windows backslash escape issues.
	guardBinTOML := strings.ReplaceAll(guardBin, `\`, "/")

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

		origCmd, origArgs := sec.command, sec.args
		argsKV, hasArgs := sec.kvs["args"]
		if isAlreadyWrappedWithBinary(origCmd, origArgs, guardBin) {
			res.SkippedServers = append(res.SkippedServers, name+" (already wrapped)")
			continue
		}

		// Normalize paths inside wrapped options to forward slashes for clean TOML.
		tomlOpts := opts
		if tomlOpts.PolicyPath != "" {
			tomlOpts.PolicyPath = strings.ReplaceAll(tomlOpts.PolicyPath, `\`, "/")
		}
		newArgs := buildWrapArgs(name, tomlOpts, origCmd, origArgs)

		expected[name] = tomlCommand{guardBinTOML, newArgs}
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

	joined, err := applyTOMLEdits(raw, edits, expected)
	if err != nil {
		return raw, &WrapResult{Format: FormatTOMLCodex}, err
	}

	res.Diff = wrapSummary(res.WrappedServers)
	return []byte(joined), res, nil
}

func (tomlCodexAdapter) UnwrapInPlace(raw []byte) ([]byte, []string, bool, error) {
	if len(bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))) == 0 {
		return raw, nil, false, nil
	}

	lines := splitTOMLLines(string(raw))
	sections, err := parseCodexMCPSections(lines)
	if err != nil {
		return raw, nil, false, err
	}
	expected := map[string]tomlCommand{}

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
		if !isAlreadyWrapped(sec.command, sec.args) {
			continue
		}
		origCmd, origArgs, ok := extractWrappedTarget(sec.args)
		if !ok {
			continue
		}

		expected[sec.serverName] = tomlCommand{origCmd, origArgs}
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
	joined, err := applyTOMLEdits(raw, edits, expected)
	if err != nil {
		return raw, nil, false, err
	}

	return []byte(joined), unwrapped, true, nil
}

// --- Lossless TOML Section & Value Helpers ---

type lineEdit struct {
	startLine, endLine int
	replacement        []string
}

// Copy untouched lines byte-for-byte, including UTF-8 BOM, mixed line endings, and blank lines (MG-087).
func applyTOMLEdits(raw []byte, edits []lineEdit, expected map[string]tomlCommand) (string, error) {
	bom := ""
	body := string(raw)
	if strings.HasPrefix(body, "\xEF\xBB\xBF") {
		bom = "\xEF\xBB\xBF"
		body = body[len(bom):]
	}
	lines := strings.SplitAfter(body, "\n")
	sort.Slice(edits, func(i, j int) bool { return edits[i].startLine < edits[j].startLine })
	var out strings.Builder
	out.WriteString(bom)
	next := 0
	for _, e := range edits {
		for _, line := range lines[next:e.startLine] {
			out.WriteString(line)
		}
		last := lines[e.endLine]
		sep := "\n"
		if strings.HasSuffix(last, "\r\n") || !strings.HasSuffix(last, "\n") && e.startLine > 0 && strings.HasSuffix(lines[e.startLine-1], "\r\n") {
			sep = "\r\n"
		}
		out.WriteString(strings.Join(e.replacement, sep))
		if strings.HasSuffix(last, "\n") {
			out.WriteString(sep)
		}
		next = e.endLine + 1
	}
	for _, line := range lines[next:] {
		out.WriteString(line)
	}
	result := out.String()
	return result, verifyTOML(result, expected)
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

type tomlCommand struct {
	command string
	args    []string
}

// Generated literals use the JSON-compatible subset of TOML. Decode them
// independently and compare every argument with the intended command.
func verifyTOML(doc string, want map[string]tomlCommand) error {
	sections, err := parseCodexMCPSections(splitTOMLLines(doc))
	if err != nil {
		return err
	}
	for _, sec := range sections {
		exp, ok := want[sec.serverName]
		if !ok || sec.isEnv {
			continue
		}
		c, a := sec.kvs["command"], sec.kvs["args"]
		var cmd string
		var args []string
		if c == nil || a == nil || json.Unmarshal([]byte(c.rawValue), &cmd) != nil || json.Unmarshal([]byte(a.rawValue), &args) != nil || cmd != exp.command || !slices.Equal(args, exp.args) {
			return fmt.Errorf("invalid rewritten command at line %d", sec.headerLine+1)
		}
		delete(want, sec.serverName)
	}
	if len(want) != 0 {
		return fmt.Errorf("missing rewritten TOML section")
	}
	return nil
}

// Consume whole logical statements so headers in strings and arrays are inert.
func tomlStatement(lines []string, start int) (code, comment string, end int, err error) {
	var out strings.Builder
	var quote byte
	multi := false
	depth := 0
	for n := start; n < len(lines); n++ {
		line := lines[n]
		comment = ""
		for i := 0; i < len(line); i++ {
			c := line[i]
			if quote != 0 {
				if quote == '"' && c == '\\' {
					i++
					continue
				}
				if c == quote {
					if !multi {
						quote = 0
						continue
					}
					j := i + 1
					for j < len(line) && line[j] == quote {
						j++
					}
					if j-i >= 3 {
						quote = 0
						multi = false
					}
					i = j - 1
				}
				continue
			}
			switch c {
			case '#':
				comment = line[i:]
				line = line[:i]
			case '"', '\'':
				quote = c
				multi = i+2 < len(line) && line[i+1] == c && line[i+2] == c
				if multi {
					i += 2
				}
			case '[':
				depth++
			case ']':
				depth--
			}
		}
		out.WriteString(line)
		if quote == 0 && depth == 0 {
			return out.String(), comment, n, nil
		}
		if depth < 0 || quote != 0 && !multi {
			break
		}
		out.WriteByte('\n')
	}
	return "", "", start, fmt.Errorf("incomplete TOML statement at line %d", start+1)
}

func parseCodexMCPSections(lines []string) ([]*tomlSection, error) {
	var sections []*tomlSection
	var sec *tomlSection
	seen := map[[2]string]bool{}
	for i := 0; i < len(lines); {
		start := i
		code, comm, end, err := tomlStatement(lines, start)
		if err != nil {
			return nil, err
		}
		i = end + 1
		s := strings.TrimSpace(code)
		if s == "" {
			continue
		}
		invalid := fmt.Errorf("unsupported or invalid TOML at line %d", start+1)
		if strings.HasPrefix(s, "[") {
			sec = nil
			if !strings.HasSuffix(s, "]") || end != start {
				return nil, invalid
			}
			if strings.HasPrefix(s, "[[") {
				if !strings.HasSuffix(s, "]]") {
					return nil, invalid
				}
				continue
			}
			parts := splitTOMLHeaderPath(s[1 : len(s)-1])
			if parts == nil {
				return nil, invalid
			}
			if len(parts) < 2 || parts[0] != "mcp_servers" {
				continue
			}
			env := len(parts) == 3 && parts[2] == "env"
			if !env && len(parts) != 2 {
				continue
			}
			id := [2]string{parts[1], ""}
			if env {
				id[1] = "env"
			}
			if parts[1] == "" || seen[id] {
				return nil, invalid
			}
			seen[id] = true
			sec = &tomlSection{headerLine: start, serverName: parts[1], isEnv: env, kvs: make(map[string]*tomlKVRange)}
			sections = append(sections, sec)
			continue
		}
		if sec == nil {
			continue
		}
		eq := findUnquotedByte(code, '=')
		if eq < 1 {
			return nil, invalid
		}
		keyRaw := strings.TrimSpace(code[:eq])
		key, ok := tomlKey(keyRaw)
		value := strings.TrimSpace(code[eq+1:])
		if !ok || value == "" || sec.kvs[key] != nil || !utf8.ValidString(code) {
			return nil, invalid
		}
		switch {
		case sec.isEnv:
			_, ok = parseTOMLString(value)
		case key == "command":
			sec.command, ok = parseTOMLString(value)
			ok = ok && strings.TrimSpace(sec.command) != ""
		case key == "args":
			sec.args, ok = parseTOMLStringArray(value)
		case value[0] == '{':
			ok = parseTOMLInlineStringTable(value) != nil
		case value[0] == '[':
			_, ok = parseTOMLStringArray(value)
		case value[0] == '"' || value[0] == '\'':
			_, ok = parseTOMLString(value)
		default:
			ok = value == "true" || value == "false" || json.Valid([]byte(value)) && value != "null"
		}
		if !ok {
			return nil, invalid
		}
		sec.kvs[key] = &tomlKVRange{startLine: start, endLine: end, indent: leadingWhitespace(lines[start]), rawValue: value, inlineComm: comm}
	}
	return sections, nil
}

func splitTOMLHeaderPath(inner string) []string {
	var parts []string
	for {
		end := findUnquotedByte(inner, '.')
		if end < 0 {
			end = len(inner)
		}
		key, ok := tomlKey(inner[:end])
		if !ok {
			return nil
		}
		parts = append(parts, key)
		if end == len(inner) {
			return parts
		}
		inner = inner[end+1:]
	}
}

func tomlKey(k string) (string, bool) {
	k = strings.TrimSpace(k)
	if k == "" {
		return "", false
	}
	if k[0] == '"' || k[0] == '\'' {
		return parseTOMLString(k)
	}
	for _, c := range k {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return "", false
		}
	}
	return k, true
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

func leadingWhitespace(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return s[:i]
}

func parseTOMLString(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 2 || !utf8.ValidString(s) || s[0] != s[len(s)-1] || s[0] != '"' && s[0] != '\'' {
		return "", false
	}
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		if c == s[0] || c < 32 && c != '\t' || c == 127 {
			return "", false
		}
		if c == '\\' && s[0] == '"' {
			i++
			if i >= len(s)-1 || !strings.ContainsRune("btnfr\"\\uU", rune(s[i])) {
				return "", false
			}
		}
	}
	if s[0] == '\'' {
		return s[1 : len(s)-1], true
	}
	u, err := strconv.Unquote(s)
	return u, err == nil
}
func parseTOMLStringArray(raw string) ([]string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 2 || s[0] != '[' || s[len(s)-1] != ']' {
		return nil, false
	}
	s = strings.TrimSpace(s[1 : len(s)-1])
	var args []string
	for s != "" {
		end := findUnquotedByte(s, ',')
		if end < 0 {
			end = len(s)
		}
		val, ok := parseTOMLString(s[:end])
		if !ok {
			return nil, false
		}
		args = append(args, val)
		if end == len(s) {
			break
		}
		s = strings.TrimSpace(s[end+1:])
	}
	return args, true
}

func parseTOMLInlineStringTable(raw string) map[string]string {
	s := strings.TrimSpace(raw)
	if len(s) < 2 || s[0] != '{' || s[len(s)-1] != '}' || strings.Contains(s, "\n") {
		return nil
	}
	s = strings.TrimSpace(s[1 : len(s)-1])
	out := make(map[string]string)
	for s != "" {
		end := findUnquotedByte(s, ',')
		if end < 0 {
			end = len(s)
		}
		pair := s[:end]
		eq := findUnquotedByte(pair, '=')
		if eq < 1 {
			return nil
		}
		key, ok := tomlKey(pair[:eq])
		if !ok {
			return nil
		}
		if _, exists := out[key]; exists {
			return nil
		}
		value, ok := parseTOMLString(pair[eq+1:])
		if !ok {
			return nil
		}
		out[key] = value
		if end == len(s) {
			break
		}
		s = strings.TrimSpace(s[end+1:])
		if s == "" {
			return nil
		}
	}
	return out
}

func formatTOMLString(s string) string {
	b, _ := json.Marshal(s)
	return strings.ReplaceAll(string(b), "\x7f", `\u007f`)
}
func formatTOMLStringArray(items []string) string {
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = formatTOMLString(s)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}
