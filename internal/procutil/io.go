package procutil

import (
	"bufio"
	"errors"
	"io"
	"os/exec"
	"sync"
)

// DefaultMaxFrameBytes is the bounded per-line JSON-RPC frame size (4 MiB).
const DefaultMaxFrameBytes = 4 << 20

// DefaultMaxStderrBytes is the default bounded stderr tail capture (16 KiB).
const DefaultMaxStderrBytes = 16 << 10

// ErrLineTooLong is returned when an input frame exceeds the configured byte limit.
var ErrLineTooLong = errors.New("transport frame limit exceeded")

// BoundedBuffer is a concurrency-safe bounded tail buffer suitable for cmd.Stderr.
// Writes beyond maxBytes discard the oldest bytes so memory stays strictly bounded
// while preserving the most recent diagnostic output, and String() can be called
// safely at any time without racing with os/exec's stderr copy goroutine.
type BoundedBuffer struct {
	mu        sync.Mutex
	maxBytes  int
	buf       []byte
	truncated bool
}

// NewBoundedBuffer creates a thread-safe tail buffer capped at maxBytes.
func NewBoundedBuffer(maxBytes int) *BoundedBuffer {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxStderrBytes
	}
	return &BoundedBuffer{maxBytes: maxBytes}
}

// Write appends p to the buffer, retaining only the latest maxBytes.
func (b *BoundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	n := len(p)
	if n == 0 {
		return 0, nil
	}
	if n >= b.maxBytes {
		b.buf = append(b.buf[:0], p[n-b.maxBytes:]...)
		b.truncated = true
		return n, nil
	}
	overflow := len(b.buf) + n - b.maxBytes
	if overflow > 0 {
		copy(b.buf, b.buf[overflow:])
		b.buf = b.buf[:len(b.buf)-overflow]
		b.truncated = true
	}
	b.buf = append(b.buf, p...)
	return n, nil
}

// String returns a safe snapshot of the captured bytes.
func (b *BoundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// Truncated reports whether earlier bytes were dropped due to the size cap.
func (b *BoundedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

// ReadLineLimited reads a single LF-delimited line up to limit bytes (excluding trailing CR/LF).
func ReadLineLimited(r *bufio.Reader, limit int) ([]byte, error) {
	if limit <= 0 {
		limit = DefaultMaxFrameBytes
	}
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if err == nil {
			part = part[:len(part)-1]
		}
		if len(part) > limit-len(line)+1 {
			return nil, ErrLineTooLong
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
			return nil, ErrLineTooLong
		}
		return line, nil
	}
}

// ProcessHandle owns a started child process tree and guarantees that Stop and Wait
// execute cleanly and idempotently across all exit paths.
type ProcessHandle struct {
	cmd      *exec.Cmd
	stopOnce sync.Once
	stopFn   func()
	waitOnce sync.Once
	waitErr  error
}

// Stop terminates the child process tree idempotently.
func (p *ProcessHandle) Stop() {
	if p == nil {
		return
	}
	p.stopOnce.Do(func() {
		if p.stopFn != nil {
			p.stopFn()
		} else if p.cmd != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
	})
}

// Wait reaps the direct child process exactly once and returns its wait error.
func (p *ProcessHandle) Wait() error {
	if p == nil || p.cmd == nil {
		return nil
	}
	p.waitOnce.Do(func() {
		p.waitErr = p.cmd.Wait()
	})
	return p.waitErr
}

// Close stops the process tree and reaps the child process exactly once.
func (p *ProcessHandle) Close() error {
	if p == nil {
		return nil
	}
	p.Stop()
	return p.Wait()
}
