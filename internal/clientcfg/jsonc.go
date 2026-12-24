package clientcfg

import "bytes"

// StripJSONC removes UTF-8 BOM, single-line (//) comments, multi-line (/* */) comments,
// and trailing commas before '}' or ']' from JSONC input without altering string literals
// (such as URLs like "https://opencode.ai/config.json").
func StripJSONC(src []byte) []byte {
	// Strip optional UTF-8 BOM.
	src = bytes.TrimPrefix(src, []byte{0xEF, 0xBB, 0xBF})

	// Pass 1: Strip comments while strictly respecting quoted strings and escapes.
	noComments := make([]byte, 0, len(src))
	inString := false
	escaped := false

	for i := 0; i < len(src); i++ {
		c := src[i]
		if inString {
			noComments = append(noComments, c)
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}

		if c == '"' {
			inString = true
			noComments = append(noComments, c)
			continue
		}

		if c == '/' && i+1 < len(src) {
			next := src[i+1]
			if next == '/' {
				// Single-line comment: skip until newline, keep newline for clean line structure.
				i += 2
				for i < len(src) && src[i] != '\n' {
					i++
				}
				if i < len(src) && src[i] == '\n' {
					noComments = append(noComments, '\n')
				}
				continue
			}
			if next == '*' {
				// Block comment: skip until */
				i += 2
				for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
					if src[i] == '\n' {
						noComments = append(noComments, '\n')
					}
					i++
				}
				if i+1 < len(src) {
					i++ // skip '/'
				}
				continue
			}
		}

		noComments = append(noComments, c)
	}

	// Pass 2: Strip trailing commas immediately preceding '}' or ']' outside strings.
	out := make([]byte, 0, len(noComments))
	inString = false
	escaped = false

	for i := 0; i < len(noComments); i++ {
		c := noComments[i]
		if inString {
			out = append(out, c)
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}

		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}

		if c == ',' {
			// Look ahead past whitespace for '}' or ']'.
			j := i + 1
			for j < len(noComments) && isJSONWhitespace(noComments[j]) {
				j++
			}
			if j < len(noComments) && (noComments[j] == '}' || noComments[j] == ']') {
				// Drop trailing comma.
				continue
			}
		}

		out = append(out, c)
	}

	return out
}

func isJSONWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}
