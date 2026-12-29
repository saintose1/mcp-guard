package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/saintose1/mcp-guard/internal/protocol"
	"github.com/saintose1/mcp-guard/internal/security/pipeline"
)

// StdioOptions configures a stdio MCP proxy session.
type StdioOptions struct {
	Command      string
	Args         []string
	Env          []string
	WorkDir      string
	ClientIn     io.Reader // Interrupted via Close on shutdown if supported.
	ClientOut    io.Writer // STRICTLY reserved for newline-delimited JSON-RPC only
	ErrOut       io.Writer // Diagnostics and child stderr
	Pipeline     *pipeline.Pipeline
	MaxLineBytes int
	MaxJSONDepth int
}

// StdioProxy wraps a child MCP server communicating over newline-delimited JSON-RPC on stdio.
type StdioProxy struct {
	opts    StdioOptions
	errSink *syncWriter
	writeMu sync.Mutex
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// NewStdioProxy constructs a stdio MCP wrapper proxy.
func NewStdioProxy(opts StdioOptions) *StdioProxy {
	if opts.ErrOut == nil {
		opts.ErrOut = io.Discard
	}
	if opts.MaxLineBytes <= 0 {
		opts.MaxLineBytes = 8 << 20
	}
	return &StdioProxy{
		opts:    opts,
		errSink: &syncWriter{w: opts.ErrOut},
	}
}

// Run spawns the wrapped MCP server and proxies bidirectional JSON-RPC traffic
// until client EOF, child termination, or context cancellation.
func (p *StdioProxy) Run(ctx context.Context) error {
	if p.opts.Command == "" {
		return errors.New("stdio proxy requires a target command")
	}
	if p.opts.ClientIn == nil || p.opts.ClientOut == nil {
		return errors.New("stdio proxy requires ClientIn and ClientOut")
	}
	if p.opts.Pipeline == nil {
		return errors.New("stdio proxy requires a security pipeline")
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.Command(p.opts.Command, p.opts.Args...)
	if len(p.opts.Env) > 0 {
		cmd.Env = p.opts.Env
	}
	cmd.Dir = p.opts.WorkDir
	// Own the pipes independently of Cmd.Wait so buffered output can drain
	// even when a descendant inherits the child's descriptors.
	inR, inW, err := os.Pipe()
	if err != nil {
		return err
	}
	defer inR.Close()
	outR, outW, err := os.Pipe()
	if err != nil {
		inW.Close()
		return err
	}
	defer outR.Close()
	defer outW.Close()
	cmd.Stdin = inR
	cmd.Stdout = outW
	if p.opts.Pipeline.LogPayloads() {
		cmd.Stderr = p.errSink
	}
	cmd.WaitDelay = 350 * time.Millisecond
	stopTree, err := startChild(cmd, p.logErr)
	if err != nil {
		inW.Close()
		return fmt.Errorf("start MCP server: %w", err)
	}
	inR.Close()
	outW.Close()

	wait := make(chan error, 1)
	go func() { wait <- cmd.Wait() }()
	client := make(chan error, 1)
	server := make(chan error, 1)
	failure := make(chan error, 1)
	report := func(err error) {
		select {
		case failure <- err:
		default:
		}
	}
	go func() { client <- p.readClient(run, &syncWriter{w: inW}, report) }()
	go func() { server <- p.readServer(run, outR) }()

	var result, exit error
	select {
	case result = <-client:
		client = nil
	case result = <-server:
		server = nil
	case exit = <-wait:
		wait = nil
	case result = <-failure:
	case <-ctx.Done():
		result = ctx.Err()
	}
	// Half-close on client EOF. Do not cancel correlation until replies drain.
	go inW.Close()
	if client != nil {
		if c, ok := p.opts.ClientIn.(io.Closer); ok {
			go c.Close()
		}
	}
	const grace = 1500 * time.Millisecond
	if wait != nil && result == nil {
		timer := time.NewTimer(grace)
		select {
		case exit = <-wait:
			wait = nil
		case <-timer.C:
		case <-ctx.Done():
			result = ctx.Err()
		case result = <-failure:
		}
		timer.Stop()
	}
	stopTree()
	if wait != nil {
		// A forced stop after the drain deadline is not a spontaneous exit.
		select {
		case <-wait:
		case <-time.After(grace):
			return errors.New("child did not exit after termination")
		}
	}
	if result != nil {
		cancel()
	}
	if server != nil {
		select {
		case err := <-server:
			if result == nil {
				result = err
			}
		case <-time.After(grace):
			if result == nil {
				result = errors.New("server output drain timed out")
			}
		}
	}
	cancel()
	if client != nil {
		select {
		case err := <-client:
			if result == nil && err != nil && !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, os.ErrClosed) && !errors.Is(err, context.Canceled) {
				result = err
			}
		case <-time.After(100 * time.Millisecond):
			// An arbitrary io.Reader cannot be interrupted. Its next read checks run.
		}
	}
	select {
	case err := <-failure:
		if result == nil {
			result = err
		}
	default:
	}
	if errors.Is(exit, exec.ErrWaitDelay) {
		exit = nil
	}
	return errors.Join(result, exit)
}

func writePacket(dst io.Writer, pkt *protocol.Packet) error {
	if pkt == nil || len(pkt.Messages) == 0 {
		return nil
	}
	line, err := protocol.EncodeLine(pkt)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	n, err := dst.Write(line)
	if err == nil && n != len(line) {
		return io.ErrShortWrite
	}
	return err
}
func (p *StdioProxy) writeToClient(pkt *protocol.Packet) error {
	if pkt == nil || len(pkt.Messages) == 0 {
		return nil
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return writePacket(p.opts.ClientOut, pkt)
}

func (p *StdioProxy) readServer(ctx context.Context, src io.Reader) error {
	r := bufio.NewReaderSize(src, 64<<10)
	for {
		b, err := readFrame(r, p.opts.MaxLineBytes)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if len(bytes.TrimSpace(b)) == 0 {
			continue
		}
		pkt, err := protocol.ParsePacketDepth(b, p.opts.MaxJSONDepth)
		if err != nil {
			p.logErr("suppressed non-JSON-RPC line from server stdout")
			continue
		}
		if err = p.writeToClient(p.opts.Pipeline.ProcessServerPacket(ctx, pkt)); err != nil {
			return err
		}
	}
}

const maxApprovals = 16

type approvalSlot struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func (p *StdioProxy) readClient(ctx context.Context, child io.Writer, report func(error)) error {
	r := bufio.NewReaderSize(p.opts.ClientIn, 64<<10)
	var mu sync.Mutex
	waiting := map[string]approvalSlot{}
	// Include workers that have left approval but are still writing.
	slots := make(chan struct{}, maxApprovals+1)

	defer func() {
		mu.Lock()
		for _, s := range waiting {
			s.cancel()
		}
		mu.Unlock()

	}()
	for {
		b, err := readFrame(r, p.opts.MaxLineBytes)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if len(bytes.TrimSpace(b)) == 0 {
			continue
		}
		pkt, err := protocol.ParsePacketDepth(b, p.opts.MaxJSONDepth)
		if err != nil {
			code := protocol.ErrorCode(err)
			msg := "invalid JSON-RPC packet"
			if code == protocol.CodeInvalidRequest {
				msg = "Invalid Request"
			}
			reply := protocol.NewErrorResponse(nil, code, msg, nil)
			if err = p.writeToClient(&protocol.Packet{Messages: []*protocol.Message{reply}}); err != nil {
				return err
			}
			continue
		}
		var immediate protocol.Packet
		immediate.IsBatch = pkt.IsBatch
		remaining := pkt.Messages[:0]
		mu.Lock()
		for _, m := range pkt.Messages {
			if id := m.CancelledID(); id != nil {
				key, _ := protocol.CanonicalIDKey(id)
				if s, ok := waiting[key]; ok {
					s.cancel()
					continue
				}
			}
			if m.IsRequest() {
				key, _ := protocol.CanonicalIDKey(m.ID)
				if _, busy := waiting[key]; busy {
					immediate.Messages = append(immediate.Messages, protocol.NewErrorResponse(m.ID, protocol.CodeInvalidRequest, "approval already pending", nil))
					continue
				}
			}
			remaining = append(remaining, m)
		}
		mu.Unlock()
		if err := p.writeToClient(&immediate); err != nil {
			return err
		}
		pkt.Messages = remaining
		if len(remaining) == 0 {
			continue
		}

		// Preserve frame order until the worker reaches a real approval wait.
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		ready := make(chan struct{})
		release := sync.OnceFunc(func() { close(ready) })

		go func() {
			defer release()
			defer func() { <-slots }()
			var keys []string
			work := pipeline.WithApprovalWait(ctx, func(id json.RawMessage) context.Context {
				key, _ := protocol.CanonicalIDKey(id)
				mu.Lock()
				defer mu.Unlock()
				if len(waiting) >= maxApprovals {
					return nil
				}
				if _, busy := waiting[key]; busy {
					return nil
				}
				c, stop := context.WithCancel(ctx)
				waiting[key] = approvalSlot{c, stop}
				keys = append(keys, key)
				release()
				return c
			})
			fwd, reply := p.opts.Pipeline.ProcessClientPacket(work, pkt)
			mu.Lock()
			for _, key := range keys {
				slot := waiting[key]
				delete(waiting, key)
				if slot.ctx.Err() != nil {
					p.discardCancelled(ctx, key, fwd)
					p.discardCancelled(ctx, key, reply)
				}
				slot.cancel()
			}
			mu.Unlock()
			if ctx.Err() != nil {
				return
			}
			err := p.writeToClient(reply)
			if err == nil {
				err = writePacket(child, fwd)
			}
			if err != nil {
				if fwd != nil {
					p.opts.Pipeline.ForgetPacket(ctx, fwd)
				}
				report(err)
			}
		}()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ready:
		}
	}
}

func (p *StdioProxy) logErr(format string, args ...any) {
	_, _ = fmt.Fprintf(p.errSink, "[mcp-guard] "+format+"\n", args...)
}

// Cancellation can win after an approval is resolved but before dispatch.
func (p *StdioProxy) discardCancelled(ctx context.Context, key string, part *protocol.Packet) {
	if part == nil {
		return
	}
	kept := part.Messages[:0]
	for _, m := range part.Messages {
		k, _ := protocol.CanonicalIDKey(m.ID)
		if k != key {
			kept = append(kept, m)
		} else if m.IsRequest() {
			p.opts.Pipeline.ForgetPacket(ctx, &protocol.Packet{Messages: []*protocol.Message{m}})
		}
	}
	part.Messages = kept
}
