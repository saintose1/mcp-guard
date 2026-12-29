package proxy

import (
	"bufio"
	"errors"
	"io"
)

var errFrameLimit = errors.New("transport frame limit exceeded")

// readFrame excludes LF and an optional preceding CR from the byte budget.
func readFrame(r *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if err == nil {
			part = part[:len(part)-1]
		}
		if len(part) > limit-len(line)+1 {
			return nil, errFrameLimit
		}
		line = append(line, part...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF && len(line) > 0 {
			err = nil
		}
		if err != nil {
			return nil, err
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) > limit {
			return nil, errFrameLimit
		}
		return line, nil
	}
}
