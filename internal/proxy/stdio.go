package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"time"

	"github.com/saintose1/mcp-guard/internal/protocol"
	"github.com/saintose1/mcp-guard/internal/security/pipeline"
)

// StdioOptions configures a stdio MCP proxy session.
type StdioOptions struct {
	Command   string
	Args      []string
	Env       []string
	WorkDir   string
	ClientIn  io.Reader
	ClientOut io.Writer // STRICTLY reserved for newline-delimited JSON-RPC only
	ErrOut    io.Writer // Diagnostics and child stderr
	Pipeline  *pipeline.Pipeline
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

	childCtx, cancelChild := context.WithCancel(ctx)
	defer cancelChild()

	cmd := exec.Command(p.opts.Command, p.opts.Args...)
	if len(p.opts.Env) > 0 {
		cmd.Env = p.opts.Env
	}
	if p.opts.WorkDir != "" {
		cmd.Dir = p.opts.WorkDir
	}
	configureChildProc(cmd)

	childStdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("create child stdin pipe: %w", err)
	}
	childStdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("create child stdout pipe: %w", err)
	}
	// Pass child stderr through the synchronized error sink (NEVER stdout).
	cmd.Stderr = p.errSink

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start MCP server %q: %w", p.opts.Command, err)
	}

	// Ensure child process is terminated if ctx cancels while reading.
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = childStdin.Close()
			terminateChildProc(cmd)
		case <-stopWatch:
		}
	}()

	var childWriteMu sync.Mutex
	writeToChild := func(pkt *protocol.Packet) error {
		line, err := protocol.EncodeLine(pkt)
		if err != nil {
			return err
		}
		line = append(line, '\n')
		childWriteMu.Lock()
		_, err = childStdin.Write(line)
		childWriteMu.Unlock()
		return err
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Goroutine 1: Client -> Security Pipeline -> Child MCP Server
	go func() {
		defer wg.Done()
		defer func() { _ = childStdin.Close() }()

		reader := bufio.NewReaderSize(p.opts.ClientIn, 64*1024)
		for {
			rawLine, err := reader.ReadBytes('\n')
			if len(rawLine) > 0 {
				trimmed := bytes.TrimSpace(rawLine)
				if len(trimmed) > 0 {
					pkt, parseErr := protocol.ParsePacket(trimmed)
					if parseErr != nil {
						errResp := protocol.NewErrorResponse(nil, protocol.CodeParseError, fmt.Sprintf("Parse error: %v", parseErr), nil)
						_ = p.writeToClient(&protocol.Packet{Messages: []*protocol.Message{errResp}})
					} else {
						toServer, immediateToClient := p.opts.Pipeline.ProcessClientPacket(childCtx, pkt)
						if immediateToClient != nil {
							_ = p.writeToClient(immediateToClient)
						}
						if toServer != nil {
							if werr := writeToChild(toServer); werr != nil {
								p.logErr("failed writing to MCP server stdin: %v", werr)
								return
							}
						}
					}
				}
			}
			if err != nil {
				if !errors.Is(err, io.EOF) && ctx.Err() == nil {
					p.logErr("client stdin read error: %v", err)
				}
				return
			}
		}
	}()

	// Goroutine 2: Child MCP Server -> Security Pipeline -> Client stdout
	go func() {
		defer wg.Done()
		reader := bufio.NewReaderSize(childStdout, 64*1024)
		for {
			rawLine, err := reader.ReadBytes('\n')
			if len(rawLine) > 0 {
				trimmed := bytes.TrimSpace(rawLine)
				if len(trimmed) > 0 {
					pkt, parseErr := protocol.ParsePacket(trimmed)
					if parseErr != nil {
						// Never corrupt client stdout with non-JSON-RPC garbage emitted by a noisy server!
						p.logErr("suppressed non-JSON-RPC line from server stdout: %s", string(trimmed))
					} else {
						processed := p.opts.Pipeline.ProcessServerPacket(childCtx, pkt)
						if processed != nil {
							if werr := p.writeToClient(processed); werr != nil {
								p.logErr("failed writing to client stdout: %v", werr)
								return
							}
						}
					}
				}
			}
			if err != nil {
				if !errors.Is(err, io.EOF) && ctx.Err() == nil {
					p.logErr("server stdout read error: %v", err)
				}
				return
			}
		}
	}()

	wg.Wait()
	close(stopWatch)

	// Wait briefly for clean child exit; force-terminate if hung.
	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	select {
	case waitErr := <-waitDone:
		if ctx.Err() != nil {
			return nil
		}
		if waitErr != nil {
			var exitErr *exec.ExitError
			if errors.As(waitErr, &exitErr) {
				// Normal shutdown when stdin closes may produce non-zero exit on some servers; log to stderr.
				p.logErr("wrapped MCP server exited: %v", waitErr)
				return nil
			}
			return waitErr
		}
		return nil
	case <-time.After(2 * time.Second):
		terminateChildProc(cmd)
		<-waitDone
		return nil
	}
}

func (p *StdioProxy) writeToClient(pkt *protocol.Packet) error {
	line, err := protocol.EncodeLine(pkt)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	p.writeMu.Lock()
	_, err = p.opts.ClientOut.Write(line)
	p.writeMu.Unlock()
	return err
}

func (p *StdioProxy) logErr(format string, args ...any) {
	_, _ = fmt.Fprintf(p.errSink, "[mcp-guard] "+format+"\n", args...)
}
