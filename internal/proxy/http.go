package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/saintose1/mcp-guard/internal/protocol"
	"github.com/saintose1/mcp-guard/internal/security/pipeline"
)

// HTTPOptions configures a Streamable HTTP MCP reverse proxy.
type HTTPOptions struct {
	ListenAddr  string
	UpstreamURL string
	Pipeline    *pipeline.Pipeline
	ErrOut      io.Writer
	HTTPClient  *http.Client
}

// HTTPProxy is a Streamable HTTP (POST JSON-RPC + GET/POST SSE) reverse proxy
// applying the exact same MCP-Guard security pipeline as the stdio wrapper.
type HTTPProxy struct {
	opts       HTTPOptions
	upstream   *url.URL
	client     *http.Client
	httpServer *http.Server
	listener   net.Listener
}

// NewHTTPProxy constructs a Streamable HTTP MCP reverse proxy.
func NewHTTPProxy(opts HTTPOptions) (*HTTPProxy, error) {
	if opts.UpstreamURL == "" {
		return nil, errors.New("upstream URL is required")
	}
	u, err := url.Parse(opts.UpstreamURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream URL %q", opts.UpstreamURL)
	}
	if opts.Pipeline == nil {
		return nil, errors.New("HTTP proxy requires a security pipeline")
	}
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:8080"
	}
	if opts.ErrOut == nil {
		opts.ErrOut = io.Discard
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{
			// Do not impose a short global timeout because SSE streams are long-lived.
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				MaxIdleConns:          100,
				IdleConnTimeout:       90 * time.Second,
				TLSHandshakeTimeout:   10 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
			},
		}
	}

	p := &HTTPProxy{
		opts:     opts,
		upstream: u,
		client:   client,
	}
	p.httpServer = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 15 * time.Second,
	}
	return p, nil
}

// StartAsync starts listening on ListenAddr in a background goroutine.
func (p *HTTPProxy) StartAsync() error {
	ln, err := net.Listen("tcp", p.opts.ListenAddr)
	if err != nil {
		return err
	}
	p.listener = ln
	go func() {
		if err := p.httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_, _ = fmt.Fprintf(p.opts.ErrOut, "[mcp-guard] http proxy error: %v\n", err)
		}
	}()
	return nil
}

// Addr returns the bound listener address once started.
func (p *HTTPProxy) Addr() string {
	if p.listener != nil {
		return p.listener.Addr().String()
	}
	return p.opts.ListenAddr
}

// Serve runs the HTTP proxy until ctx is cancelled.
func (p *HTTPProxy) Serve(ctx context.Context) error {
	if err := p.StartAsync(); err != nil {
		return err
	}
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return p.Shutdown(shutdownCtx)
}

// Shutdown gracefully stops the HTTP proxy server.
func (p *HTTPProxy) Shutdown(ctx context.Context) error {
	return p.httpServer.Shutdown(ctx)
}

// ServeHTTP handles MCP Streamable HTTP POST, GET (SSE), and DELETE requests.
func (p *HTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		p.handlePost(w, r)
	case http.MethodGet:
		p.handleGetSSE(w, r)
	case http.MethodDelete:
		p.handlePassthrough(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (p *HTTPProxy) targetURL(r *http.Request) string {
	target := *p.upstream
	// If upstream has an explicit path (e.g. http://host:9000/mcp) and client calls "/",
	// preserve the upstream path; otherwise join cleanly.
	if r.URL.Path != "" && r.URL.Path != "/" {
		if target.Path == "" || target.Path == "/" {
			target.Path = r.URL.Path
		} else if !strings.HasSuffix(target.Path, r.URL.Path) {
			target.Path = strings.TrimRight(target.Path, "/") + "/" + strings.TrimLeft(r.URL.Path, "/")
		}
	}
	if r.URL.RawQuery != "" {
		target.RawQuery = r.URL.RawQuery
	}
	return target.String()
}

func (p *HTTPProxy) handlePost(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		http.Error(w, fmt.Sprintf("read request body: %v", err), http.StatusBadRequest)
		return
	}

	pkt, err := protocol.ParsePacket(body)
	if err != nil {
		errResp := protocol.NewErrorResponse(nil, protocol.CodeParseError, fmt.Sprintf("Parse error: %v", err), nil)
		writeJSONPacket(w, http.StatusBadRequest, &protocol.Packet{Messages: []*protocol.Message{errResp}})
		return
	}

	toServer, immediateToClient := p.opts.Pipeline.ProcessClientPacket(r.Context(), pkt)

	// If every message in the request was blocked locally, respond immediately without contacting upstream.
	if toServer == nil {
		if immediateToClient != nil {
			writeJSONPacket(w, http.StatusOK, immediateToClient)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}

	encoded, err := protocol.EncodeLine(toServer)
	if err != nil {
		http.Error(w, fmt.Sprintf("encode upstream request: %v", err), http.StatusInternalServerError)
		return
	}

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, p.targetURL(r), bytes.NewReader(encoded))
	if err != nil {
		http.Error(w, fmt.Sprintf("build upstream request: %v", err), http.StatusBadGateway)
		return
	}
	copyRequestHeaders(upReq.Header, r.Header)
	upReq.Header.Set("Content-Type", "application/json")

	upResp, err := p.client.Do(upReq)
	if err != nil {
		errResp := protocol.NewErrorResponse(nil, protocol.CodeInternalError, fmt.Sprintf("Upstream MCP error: %v", err), nil)
		writeJSONPacket(w, http.StatusBadGateway, &protocol.Packet{Messages: []*protocol.Message{errResp}})
		return
	}
	defer upResp.Body.Close()

	ct := strings.ToLower(upResp.Header.Get("Content-Type"))

	// Streamable HTTP SSE response stream.
	if strings.Contains(ct, "text/event-stream") {
		copyResponseHeaders(w.Header(), upResp.Header)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(upResp.StatusCode)

		flusher, _ := w.(http.Flusher)
		// Emit any immediate partial-batch block errors first.
		if immediateToClient != nil {
			for _, em := range immediateToClient.Messages {
				if line, err := protocol.EncodeMessageLine(em); err == nil {
					_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", line)
					if flusher != nil {
						flusher.Flush()
					}
				}
			}
		}
		p.streamSSE(r.Context(), w, upResp.Body, flusher)
		return
	}

	// Standard JSON response (or 202 Accepted for notifications).
	respBody, err := io.ReadAll(io.LimitReader(upResp.Body, 64<<20))
	if err != nil {
		http.Error(w, fmt.Sprintf("read upstream response: %v", err), http.StatusBadGateway)
		return
	}

	copyResponseHeaders(w.Header(), upResp.Header)

	if len(bytes.TrimSpace(respBody)) == 0 {
		if immediateToClient != nil {
			writeJSONPacket(w, http.StatusOK, immediateToClient)
			return
		}
		w.WriteHeader(upResp.StatusCode)
		return
	}

	if strings.Contains(ct, "application/json") || bytes.HasPrefix(bytes.TrimSpace(respBody), []byte("{")) || bytes.HasPrefix(bytes.TrimSpace(respBody), []byte("[")) {
		respPkt, parseErr := protocol.ParsePacket(respBody)
		if parseErr == nil {
			processed := p.opts.Pipeline.ProcessServerPacket(r.Context(), respPkt)
			if immediateToClient != nil {
				merged := mergePackets(pkt.IsBatch, immediateToClient, processed)
				writeJSONPacket(w, upResp.StatusCode, merged)
				return
			}
			if processed != nil {
				writeJSONPacket(w, upResp.StatusCode, processed)
				return
			}
		}
	}

	w.WriteHeader(upResp.StatusCode)
	_, _ = w.Write(respBody)
}

func (p *HTTPProxy) handleGetSSE(w http.ResponseWriter, r *http.Request) {
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, p.targetURL(r), nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	copyRequestHeaders(upReq.Header, r.Header)

	upResp, err := p.client.Do(upReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("upstream SSE error: %v", err), http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()

	copyResponseHeaders(w.Header(), upResp.Header)
	w.WriteHeader(upResp.StatusCode)
	flusher, _ := w.(http.Flusher)

	if strings.Contains(strings.ToLower(upResp.Header.Get("Content-Type")), "text/event-stream") {
		p.streamSSE(r.Context(), w, upResp.Body, flusher)
		return
	}
	_, _ = io.Copy(w, upResp.Body)
}

func (p *HTTPProxy) handlePassthrough(w http.ResponseWriter, r *http.Request) {
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, p.targetURL(r), r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	copyRequestHeaders(upReq.Header, r.Header)
	upResp, err := p.client.Do(upReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()
	copyResponseHeaders(w.Header(), upResp.Header)
	w.WriteHeader(upResp.StatusCode)
	_, _ = io.Copy(w, upResp.Body)
}

// streamSSE parses SSE events from upstream, inspects JSON-RPC data payloads through the
// security pipeline, and flushes processed SSE frames to the client in real time.
func (p *HTTPProxy) streamSSE(ctx context.Context, w io.Writer, src io.Reader, flusher http.Flusher) {
	reader := bufio.NewReaderSize(src, 64*1024)
	var eventName string
	var eventID string
	var retryVal string
	var dataLines []string

	flushEvent := func() {
		if len(dataLines) == 0 && eventName == "" && eventID == "" && retryVal == "" {
			return
		}
		if eventName != "" {
			_, _ = fmt.Fprintf(w, "event: %s\n", eventName)
		}
		if eventID != "" {
			_, _ = fmt.Fprintf(w, "id: %s\n", eventID)
		}
		if retryVal != "" {
			_, _ = fmt.Fprintf(w, "retry: %s\n", retryVal)
		}
		if len(dataLines) > 0 {
			joined := strings.Join(dataLines, "\n")
			if pkt, err := protocol.ParsePacket([]byte(joined)); err == nil {
				processed := p.opts.Pipeline.ProcessServerPacket(ctx, pkt)
				if processed != nil {
					if encoded, err := protocol.EncodeLine(processed); err == nil {
						_, _ = fmt.Fprintf(w, "data: %s\n", encoded)
					}
				}
			} else {
				for _, dl := range dataLines {
					_, _ = fmt.Fprintf(w, "data: %s\n", dl)
				}
			}
		}
		_, _ = fmt.Fprint(w, "\n")
		if flusher != nil {
			flusher.Flush()
		}
		eventName = ""
		eventID = ""
		retryVal = ""
		dataLines = nil
	}

	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			clean := strings.TrimRight(line, "\r\n")
			if clean == "" {
				flushEvent()
			} else if strings.HasPrefix(clean, ":") {
				// Forward SSE comments / keepalives.
				_, _ = fmt.Fprintf(w, "%s\n", clean)
				if flusher != nil {
					flusher.Flush()
				}
			} else if strings.HasPrefix(clean, "event:") {
				eventName = strings.TrimSpace(strings.TrimPrefix(clean, "event:"))
			} else if strings.HasPrefix(clean, "id:") {
				eventID = strings.TrimSpace(strings.TrimPrefix(clean, "id:"))
			} else if strings.HasPrefix(clean, "retry:") {
				retryVal = strings.TrimSpace(strings.TrimPrefix(clean, "retry:"))
			} else if strings.HasPrefix(clean, "data:") {
				dataLines = append(dataLines, strings.TrimPrefix(strings.TrimPrefix(clean, "data:"), " "))
			}
		}
		if err != nil {
			flushEvent()
			return
		}
	}
}

func writeJSONPacket(w http.ResponseWriter, status int, pkt *protocol.Packet) {
	encoded, err := protocol.EncodeLine(pkt)
	if err != nil {
		http.Error(w, "encode response error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Del("Content-Length")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

func mergePackets(isBatch bool, a, b *protocol.Packet) *protocol.Packet {
	var msgs []*protocol.Message
	if a != nil {
		msgs = append(msgs, a.Messages...)
	}
	if b != nil {
		msgs = append(msgs, b.Messages...)
	}
	return &protocol.Packet{IsBatch: isBatch || len(msgs) > 1, Messages: msgs}
}

func copyRequestHeaders(dst, src http.Header) {
	for k, vals := range src {
		if isHopByHopHeader(k) || strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		if isHopByHopHeader(k) || strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func isHopByHopHeader(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"te", "trailers", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}
