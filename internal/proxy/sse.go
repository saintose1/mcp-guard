package proxy

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
)

// sseEvent represents one completed WHATWG Server-Sent Event block terminated by a blank line.
// Field presence booleans are tracked separately from string values so an explicit empty
// `id:` field resets the client's Last-Event-ID cursor per WHATWG EventSource (MG-070).
type sseEvent struct {
	hasEvent  bool
	eventName string
	hasID     bool
	eventID   string
	hasRetry  bool
	retryVal  string
	hasData   bool
	dataLines []string
}

func (e *sseEvent) isEmpty() bool {
	return !e.hasEvent && !e.hasID && !e.hasRetry && !e.hasData
}

func (e *sseEvent) reset() {
	e.hasEvent = false
	e.eventName = ""
	e.hasID = false
	e.eventID = ""
	e.hasRetry = false
	e.retryVal = ""
	e.hasData = false
	e.dataLines = nil
}

// sseDecoder implements bounded WHATWG EventSource line and event decoding:
//   - Strips a single leading UTF-8 BOM (EF BB BF) at stream start.
//   - Recognizes CRLF, LF, and standalone CR line terminators.
//   - Handles fields without ':' (value is empty string) and removes at most one
//     leading U+0020 space after ':' without trimming significant whitespace.
//   - Preserves empty id resets and NEVER dispatches incomplete events on EOF
//     without a terminating blank line (MG-070).
type sseDecoder struct {
	r             *bufio.Reader
	maxLineBytes  int
	maxEventBytes int
	maxLines      int
	started       bool
	eventBytes    int
	eventLines    int
}

func newSSEDecoder(src io.Reader, maxLineBytes, maxEventBytes, maxLines int) *sseDecoder {
	if maxLineBytes <= 0 {
		maxLineBytes = 1 << 20
	}
	if maxEventBytes <= 0 {
		maxEventBytes = 8 << 20
	}
	if maxLines <= 0 {
		maxLines = 4096
	}
	return &sseDecoder{
		r:             bufio.NewReaderSize(src, 64*1024),
		maxLineBytes:  maxLineBytes,
		maxEventBytes: maxEventBytes,
		maxLines:      maxLines,
	}
}

// readLine reads one WHATWG line terminated by CRLF, LF, or CR, enforcing maxLineBytes.
// terminated is false only when EOF was reached mid-line without a line ending.
func (d *sseDecoder) readLine() (line []byte, terminated bool, err error) {
	if !d.started {
		d.started = true
		bom, perr := d.r.Peek(3)
		if perr == nil && bytes.Equal(bom, []byte{0xEF, 0xBB, 0xBF}) {
			_, _ = d.r.Discard(3)
		}
	}
	var buf []byte
	for {
		b, rerr := d.r.ReadByte()
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				if len(buf) == 0 {
					return nil, false, io.EOF
				}
				return buf, false, io.EOF
			}
			return nil, false, rerr
		}
		if b == '\n' {
			return buf, true, nil
		}
		if b == '\r' {
			// Consume paired LF if CRLF; leave next byte unread for standalone CR.
			if next, perr := d.r.Peek(1); perr == nil && len(next) == 1 && next[0] == '\n' {
				_, _ = d.r.ReadByte()
			}
			return buf, true, nil
		}
		if len(buf) >= d.maxLineBytes {
			return nil, false, errFrameLimit
		}
		buf = append(buf, b)
	}
}

// Next reads until either a comment line (comment != ""), a completed blank-line-terminated
// event (ev != nil), or stream end / error. Incomplete trailing buffers on EOF are discarded
// per WHATWG EventSource specification.
func (d *sseDecoder) Next(ev *sseEvent) (comment string, dispatched bool, err error) {
	for {
		rawLine, terminated, rerr := d.readLine()
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return "", false, rerr
		}
		if errors.Is(rerr, io.EOF) && !terminated {
			// Stream ended without a blank-line terminator: per WHATWG EventSource,
			// do NOT dispatch an incomplete event.
			ev.reset()
			d.eventBytes = 0
			d.eventLines = 0
			return "", false, io.EOF
		}

		if len(rawLine) == 0 {
			d.eventBytes = 0
			d.eventLines = 0
			if !ev.isEmpty() {
				return "", true, nil
			}
			if errors.Is(rerr, io.EOF) {
				return "", false, io.EOF
			}
			continue
		}

		d.eventLines++
		d.eventBytes += len(rawLine) + 1
		if d.eventLines > d.maxLines || d.eventBytes > d.maxEventBytes {
			return "", false, errFrameLimit
		}

		line := string(rawLine)
		if strings.HasPrefix(line, ":") {
			return line, false, nil
		}

		field := line
		value := ""
		if idx := strings.IndexByte(line, ':'); idx >= 0 {
			field = line[:idx]
			value = line[idx+1:]
			if strings.HasPrefix(value, " ") {
				value = value[1:]
			}
		}

		switch field {
		case "event":
			ev.hasEvent = true
			ev.eventName = value
		case "data":
			ev.hasData = true
			ev.dataLines = append(ev.dataLines, value)
		case "id":
			// WHATWG EventSource ignores id fields containing NUL (U+0000).
			if !strings.ContainsRune(value, '\x00') {
				ev.hasID = true
				ev.eventID = value
			}
		case "retry":
			if isAllASCIIDigits(value) {
				ev.hasRetry = true
				ev.retryVal = value
			}
		default:
			// Unknown fields are ignored per WHATWG EventSource.
		}

		if errors.Is(rerr, io.EOF) {
			ev.reset()
			return "", false, io.EOF
		}
	}
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
