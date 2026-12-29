package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/hitl"
	"github.com/saintose1/mcp-guard/internal/protocol"
	"github.com/saintose1/mcp-guard/internal/security/pipeline"
)

func TestSupervisorChild(t *testing.T) {
	switch os.Getenv("GUARD_SUPERVISOR_CHILD") {
	case "":
		return
	case "exit":
		os.Exit(7)
	case "silent":
		select {
		case <-time.After(12 * time.Second):
			os.Exit(4)
		}
	case "tree":
		cmd := exec.Command(os.Args[0], "-test.run=^TestSupervisorChild$")
		cmd.Env = append(os.Environ(), "GUARD_SUPERVISOR_CHILD=leaf")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			os.Exit(2)
		}
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	case "leaf":
		signal.Ignore(syscall.SIGTERM)
		conn, err := net.Dial("tcp", os.Getenv("GUARD_TREE_ADDR"))
		if err != nil {
			os.Exit(3)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.Copy(io.Discard, conn)
		os.Exit(0)
	case "echo":
		r := bufio.NewScanner(os.Stdin)
		for r.Scan() {
			pkt, err := protocol.ParsePacket(r.Bytes())
			if err != nil {
				os.Exit(4)
			}
			m := pkt.Messages[0]
			if m.Method != "ping" {
				os.Exit(5)
			}
			fmt.Printf(`{"jsonrpc":"2.0","id":%s,"result":{}}`+"\n", m.ID)
		}
		os.Exit(0)
	}
}
func childOpts(t *testing.T, mode string, in io.Reader, out io.Writer, a hitl.Approver) StdioOptions {
	t.Helper()
	cfg, _ := config.FromPreset("developer")
	cfg.Pinning.Enabled = false
	cfg.Global.AskTools = []string{"ask"}
	p, err := pipeline.New(pipeline.Options{Config: cfg, Approver: a})
	if err != nil {
		t.Fatal(err)
	}
	return StdioOptions{Command: os.Args[0], Args: []string{"-test.run=^TestSupervisorChild$"}, Env: append(os.Environ(), "GUARD_SUPERVISOR_CHILD="+mode), ClientIn: in, ClientOut: out, Pipeline: p}
}

type brokenOutput struct{}

func (brokenOutput) Write(b []byte) (int, error) { return len(b) - 1, nil }
func TestProcessSupervisor(t *testing.T) {
	for _, mode := range []string{"exit", "silent", "echo"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			r, w := io.Pipe()
			defer r.Close()
			defer w.Close()
			var in io.Reader = r
			if mode == "silent" {
				in = strings.NewReader("")
			}
			if mode == "echo" {
				in = strings.NewReader("bad\n")
			}
			err := NewStdioProxy(childOpts(t, mode, in, brokenOutput{}, nil)).Run(ctx)
			if ctx.Err() != nil {
				t.Fatal("supervisor stuck")
			}
			var exit *exec.ExitError
			if mode == "exit" && (!errors.As(err, &exit) || exit.ExitCode() != 7) {
				t.Fatal("lost exit status", err)
			}
			if mode == "echo" && !errors.Is(err, io.ErrShortWrite) {
				t.Fatal("lost write error", err)
			}
			if mode == "silent" && err != nil {
				t.Fatal(err)
			}
		})
	}
}
func TestProcessTree(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ln.SetDeadline(time.Now().Add(6 * time.Second))
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	opts := childOpts(t, "tree", r, io.Discard, nil)
	opts.Env = append(opts.Env, "GUARD_TREE_ADDR="+ln.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- NewStdioProxy(opts).Run(ctx) }()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	w.Close()
	if _, err = conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("descendant alive", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type pendingApproval struct{ started, stopped chan struct{} }

func (a pendingApproval) RequestApproval(ctx context.Context, _ hitl.ApprovalRequest) (hitl.ApprovalResponse, error) {
	close(a.started)
	<-ctx.Done()
	close(a.stopped)
	return hitl.ApprovalResponse{Decision: hitl.DecisionAllowOnce}, nil
}
func TestPingAndCancelDuringApproval(t *testing.T) {
	a := pendingApproval{make(chan struct{}), make(chan struct{})}
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	out, sink := io.Pipe()
	defer out.Close()
	defer sink.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	opts := childOpts(t, "echo", r, sink, a)
	done := make(chan error, 1)
	go func() { done <- NewStdioProxy(opts).Run(ctx); sink.Close() }()
	replies := make(chan string, 4)
	go func() {
		s := bufio.NewScanner(out)
		for s.Scan() {
			replies <- s.Text()
		}
		close(replies)
	}()
	fmt.Fprintln(w, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"ask"},"id":1}`)
	select {
	case <-a.started:
	case <-ctx.Done():
		t.Fatal("HITL not started")
	}
	ping := func(id int) {
		fmt.Fprintf(w, `{"jsonrpc":"2.0","method":"ping","id":%d}`+"\n", id)
		select {
		case line := <-replies:
			var msg protocol.Message
			if json.Unmarshal([]byte(line), &msg) != nil || msg.IDString() != fmt.Sprint(id) || msg.Error != nil {
				t.Fatal(line)
			}
		case <-ctx.Done():
			t.Fatal("blocked ping")
		}
	}
	ping(2)
	fmt.Fprintln(w, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
	select {
	case <-a.stopped:
	case <-ctx.Done():
		t.Fatal("HITL not cancelled")
	}
	ping(3)
	w.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
func TestBoundedFrames(t *testing.T) {
	for _, n := range []int{7, 8, 9} {
		for _, suffix := range []string{"", "\n", "\r\n"} {
			b, err := readFrame(bufio.NewReader(strings.NewReader(strings.Repeat("x", n)+suffix)), 8)
			if n > 8 && !errors.Is(err, errFrameLimit) || n <= 8 && (len(b) != n || err != nil) {
				t.Fatalf("%d %q %v", n, suffix, err)
			}
		}
	}
	if _, err := readFrame(bufio.NewReader(bytes.NewReader(nil)), 8); err != io.EOF {
		t.Fatal(err)
	}
}

func TestSSEFrameLimits(t *testing.T) {
	for _, n := range []int{2, 3, 4} {
		for _, kind := range []string{"line", "event", "count"} {
			opts := HTTPOptions{MaxSSELineBytes: 100, MaxSSEEventBytes: 100, MaxSSELines: 100}
			raw := ":" + strings.Repeat("x", n-1) + "\n"
			switch kind {
			case "line":
				opts.MaxSSELineBytes = 3
			case "event":
				opts.MaxSSEEventBytes = 4
			case "count":
				opts.MaxSSELines = 3
				raw = strings.Repeat(":x\n", n)
			}
			hp := &HTTPProxy{opts: opts}
			rec := httptest.NewRecorder()
			hp.streamSSE(context.Background(), rec, strings.NewReader(raw))
			dst := rec.Body
			if strings.Contains(dst.String(), `"error"`) != (n > 3) {
				t.Errorf("%s %d: %s", kind, n, dst.String())
			}
		}
	}
}

func localRequest(method, body string) *http.Request {
	return httptest.NewRequest(method, "http://127.0.0.1:8080/", strings.NewReader(body))
}
func TestLocalOrigin(t *testing.T) {
	var calls atomic.Int32
	p := testHTTP(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1); io.WriteString(w, callReply) })
	for _, tc := range []struct {
		host, origin string
		allow        bool
	}{
		{"127.0.0.1:8080", "", true}, {"localhost:8080", "http://localhost:8080", true}, {"[::1]:8080", "http://[::1]:8080", true},
		{"example.org:8080", "", false}, {"localhost:8081", "", false}, {"localhost:8080", "https://localhost:8080", false},
		{"localhost:8080", "http://localhost:8081", false}, {"localhost:8080", "null", false}, {"127.0.0.1:8080", "http://other.example", false},
	} {
		before := calls.Load()
		r := localRequest("POST", callRequest)
		r.Host = tc.host
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		if tc.allow && (w.Code != 200 || calls.Load() != before+1) || !tc.allow && (w.Code != 403 || calls.Load() != before) {
			t.Errorf("%+v => %d calls %d", tc, w.Code, calls.Load()-before)
		}
	}
}

func TestHTTPBodyLimits(t *testing.T) {
	for _, chunked := range []bool{false, true} {
		for _, n := range []int{0, 1, 2} {
			p := testHTTP(t, func(w http.ResponseWriter, r *http.Request) {
				reply := callReply + strings.Repeat(" ", n)
				if chunked {
					w.(http.Flusher).Flush()
				} else {
					w.Header().Set("Content-Length", fmt.Sprint(len(reply)))
				}
				io.WriteString(w, reply)
			})
			p.opts.MaxRequestBytes = int64(len(callRequest) + 1)
			p.opts.MaxResponseBytes = int64(len(callReply) + 1)
			for _, extra := range []int{0, n} {
				req := localRequest("POST", callRequest+strings.Repeat(" ", extra))
				if chunked {
					req.ContentLength = -1
				}
				w := httptest.NewRecorder()
				p.ServeHTTP(w, req)
				want := 200
				if n == 2 {
					want = 502
				}
				if extra == 2 {
					want = 413
				}
				if w.Code != want {
					t.Fatalf("chunked %t n=%d extra=%d got %d want %d", chunked, n, extra, w.Code, want)
				}
			}
		}
	}
}

func TestHTTPRedirect(t *testing.T) {
	var followed atomic.Bool
	p := testHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/follow" {
			followed.Store(true)
			return
		}
		http.Redirect(w, r, "/follow", http.StatusFound)
	})
	for _, method := range []string{"POST", "GET", "DELETE"} {
		w := httptest.NewRecorder()
		p.ServeHTTP(w, localRequest(method, callRequest))
		if w.Code != 502 || followed.Load() {
			t.Fatal(method, w.Code, followed.Load())
		}
	}
}

type failingResponse struct{ *httptest.ResponseRecorder }

func (f failingResponse) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestUpstreamCancellation(t *testing.T) {
	for _, mode := range []string{"headers", "body", "idle", "writer", "shutdown"} {
		t.Run(mode, func(t *testing.T) {
			started, stopped := make(chan struct{}), make(chan struct{})
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			p := testHTTP(t, func(w http.ResponseWriter, r *http.Request) {
				defer close(stopped)
				io.Copy(io.Discard, r.Body)
				if mode != "headers" {
					if mode == "body" {
						w.Header().Set("Content-Type", "application/json")
					} else {
						w.Header().Set("Content-Type", "text/event-stream")
					}
					if mode == "writer" {
						io.WriteString(w, ":keepalive\n\n")
					}
					w.(http.Flusher).Flush()
				}
				close(started)
				select {
				case <-r.Context().Done():
				case <-ctx.Done():
				}
			})
			switch mode {
			case "headers":
				p.opts.ResponseHeaderTimeout = 200 * time.Millisecond
			case "body":
				p.opts.BodyTimeout = 200 * time.Millisecond
			case "idle":
				p.opts.SSEIdleTimeout = 200 * time.Millisecond
			}
			rec := httptest.NewRecorder()
			var dst http.ResponseWriter = rec
			if mode == "writer" {
				dst = failingResponse{rec}
			}
			done := make(chan struct{})
			go func() { defer close(done); p.ServeHTTP(dst, localRequest("POST", callRequest).WithContext(ctx)) }()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("no upstream")
			}
			if mode == "shutdown" {
				if err := p.Shutdown(ctx); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-stopped:
			case <-ctx.Done():
				t.Fatal("upstream not cancelled")
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("handler stuck")
			}
			if (mode == "headers" || mode == "body") && rec.Code != 502 {
				t.Fatal(rec.Code)
			}
		})
	}
}

func TestHTTPRedactPreservesParams(t *testing.T) {
	const secret = "AKIA" + "IOSFODNN7EXAMPLE"
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"value":"` + secret + `"},"_meta":{"id":9223372036854775809},"extra":"keep"}}`
	var count atomic.Int32
	p := testHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		b, _ := io.ReadAll(r.Body)
		if !bytes.Contains(b, []byte("9223372036854775809")) || !bytes.Contains(b, []byte("keep")) || bytes.Contains(b, []byte(secret)) || r.ContentLength != int64(len(b)) {
			t.Errorf("bad params: %s", b)
		}
		io.WriteString(w, callReply)
	})
	cfg, _ := config.FromPreset("developer")
	cfg.Pinning.Enabled = false
	cfg.DLP.OutboundAction = "redact"
	pipe, err := pipeline.New(pipeline.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	p.opts.Pipeline = pipe
	w := httptest.NewRecorder()
	p.ServeHTTP(w, localRequest("POST", body))
	if w.Code != 200 || count.Load() != 1 {
		t.Fatal(w.Code)
	}
	req := localRequest("POST", body)
	req.Header.Set("Mcp-Param-Value", secret)
	w = httptest.NewRecorder()
	p.ServeHTTP(w, req)
	if w.Code != 400 || count.Load() != 1 {
		t.Fatal("inconsistent reflected params sent upstream")
	}
}

func TestStdioCancelWhileBlocked(t *testing.T) {
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	a := pendingApproval{make(chan struct{}), make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	p := NewStdioProxy(childOpts(t, "silent", r, io.Discard, a))
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	fmt.Fprintln(w, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"ask"},"id":1}`)
	select {
	case <-a.started:
	case <-ctx.Done():
		t.Fatal("not pending")
	}
	cancel()
	select {
	case <-a.stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("approval not interrupted")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("Run did not stop")
	}
}

func TestLiveSSEShutdown(t *testing.T) {
	closed := make(chan struct{})
	p := testHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, ":ready\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(closed)
	})
	p.opts.ListenAddr = "127.0.0.1:0"
	if err := p.StartAsync(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "http://"+p.Addr()+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	if err = p.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-ctx.Done():
		t.Fatal("SSE upstream still active")
	}
}
