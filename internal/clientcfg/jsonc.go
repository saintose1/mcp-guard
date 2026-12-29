package clientcfg

import (
	"bytes"
	"errors"
)

// StripJSONCStrict validates and removes UTF-8 BOM, single-line (//) comments, multi-line
// (/* */) comments (replaced with spaces to preserve byte offsets and token boundaries),
// and trailing commas before '}' or ']' from JSONC input, returning an error on unterminated
// block comments or string literals (MG-088).
func StripJSONCStrict(src []byte) ([]byte, error) {
	// Strip optional UTF-8 BOM.
	src = bytes.TrimPrefix(src, []byte{0xEF, 0xBB, 0xBF})

	// Keep byte offsets stable for surgical edits to JSONC and never merge adjacent tokens.
	noComments := bytes.Clone(src)
	inString, escaped := false, false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inString {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			continue
		}
		if c != '/' || i+1 >= len(src) {
			continue
		}
		start := i
		switch src[i+1] {
		case '/':
			for i+1 < len(src) && src[i+1] != '\n' {
				i++
			}
		case '*':
			i += 2
			closed := false
			for i+1 < len(src) {
				if src[i] == '*' && src[i+1] == '/' {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, errors.New("unterminated JSONC block comment")
			}
		default:
			continue
		}
		for j := start; j <= i; j++ {
			if src[j] != '\n' && src[j] != '\r' {
				noComments[j] = ' '
			}
		}
	}
	if inString {
		return nil, errors.New("unterminated JSONC string literal")
	}

	// Pass 2: Strip trailing commas immediately preceding '}' or ']' outside strings,
	// replacing them with spaces so byte offsets remain identical.
	// Only strip a trailing comma after an actual value token (never after ',', '{', '[', ':', or BOF)
	// so malformed JSON like "[,]" or ",,}" is neither silently repaired nor non-idempotent.
	out := make([]byte, 0, len(noComments))
	inString = false
	escaped = false
	var prevSig byte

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
				prevSig = '"'
			}
			continue
		}

		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}

		if c == ',' && prevSig != 0 && prevSig != ',' && prevSig != '{' && prevSig != '[' && prevSig != ':' {
			// Look ahead past whitespace for '}' or ']'.
			j := i + 1
			for j < len(noComments) && isJSONWhitespace(noComments[j]) {
				j++
			}
			if j < len(noComments) && (noComments[j] == '}' || noComments[j] == ']') {
				out = append(out, ' ')
				continue
			}
		}

		if !isJSONWhitespace(c) {
			prevSig = c
		}
		out = append(out, c)
	}

	return out, nil
}

// StripJSONC removes UTF-8 BOM, comments, and trailing commas from JSONC input.
// On unterminated block comments, it returns the raw bytes (minus BOM) so JSON decoding fails.
func StripJSONC(src []byte) []byte {
	out, err := StripJSONCStrict(src)
	if err != nil {
		return bytes.TrimPrefix(src, []byte{0xEF, 0xBB, 0xBF})
	}
	return out
}

func isJSONWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}
