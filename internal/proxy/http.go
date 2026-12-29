package proxy

import (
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
	MaxRequestBytes, MaxResponseBytes                            int64
	ResponseHeaderTimeout, BodyTimeout, SSEIdleTimeout           time.Duration
	AllowedOrigins                                               []string
	ListenAddr                                                   string
	UpstreamURL                                                  string
	Pipeline                                                     *pipeline.Pipeline
	ErrOut                                                       io.Writer
	HTTPClient                                                   *http.Client
	MaxJSONDepth, MaxSSELineBytes, MaxSSEEventBytes, MaxSSELines int
}

// HTTPProxy is a Streamable HTTP (POST JSON-RPC + GET/POST SSE) reverse proxy
// applying the exact same MCP-Guard security pipeline as the stdio wrapper.
type HTTPProxy struct {
	lifetime   context.Context
	shutdown   context.CancelFunc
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
		return nil, errors.New("invalid upstream URL")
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
	if opts.MaxSSELineBytes <= 0 {
		opts.MaxSSELineBytes = 1 << 20
	}
	if opts.MaxSSEEventBytes <= 0 {
		opts.MaxSSEEventBytes = 8 << 20
	}
	if opts.MaxSSELines <= 0 {
		opts.MaxSSELines = 4096
	}
	if opts.MaxRequestBytes <= 0 {
		opts.MaxRequestBytes = 32 << 20
	}
	if opts.MaxResponseBytes <= 0 {
		opts.MaxResponseBytes = 64 << 20
	}
	if opts.ResponseHeaderTimeout <= 0 {
		opts.ResponseHeaderTimeout = 30 * time.Second
	}
	if opts.BodyTimeout <= 0 {
		opts.BodyTimeout = 60 * time.Second
	}
	if opts.SSEIdleTimeout <= 0 {
		opts.SSEIdleTimeout = 2 * time.Minute
	}
	for _, origin := range opts.AllowedOrigins {
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || origin != u.Scheme+"://"+u.Host {
			return nil, errors.New("invalid allowed origin")
		}
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{
			// Do not impose a short global timeout because SSE streams are long-lived.
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				ResponseHeaderTimeout: opts.ResponseHeaderTimeout,
				DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				MaxIdleConns:          100,
				IdleConnTimeout:       90 * time.Second,
				TLSHandshakeTimeout:   10 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
			},
		}
	}

	// Do not mutate a caller-supplied client.
	local := *client
	local.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	lifetime, shutdown := context.WithCancel(context.Background())
	p := &HTTPProxy{lifetime: lifetime, shutdown: shutdown,
		opts:     opts,
		upstream: u,
		client:   &local,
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
	p.shutdown()
	p.client.CloseIdleConnections()
	return p.httpServer.Shutdown(ctx)
}

func (p *HTTPProxy) allowed(r *http.Request) bool {
	scheme, defaultPort := "http", "80"
	if r.TLS != nil {
		scheme, defaultPort = "https", "443"
	}
	_, port, err := net.SplitHostPort(p.Addr())
	if err != nil {
		return false
	}
	bind, _, _ := net.SplitHostPort(p.opts.ListenAddr)
	host, actual, err := net.SplitHostPort(r.Host)
	if err != nil {
		host, actual = r.Host, defaultPort
	}
	host = strings.ToLower(host)
	if actual != port || host == "" {
		return false
	}
	if host != "localhost" && host != "127.0.0.1" && host != "::1" && (host != strings.ToLower(bind) || host == "0.0.0.0" || host == "::") {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return true
	}
	if len(origins) != 1 {
		return false
	}
	origin := origins[0]
	if strings.EqualFold(origin, scheme+"://"+r.Host) {
		return true
	}
	for _, allowed := range p.opts.AllowedOrigins {
		if strings.EqualFold(origin, allowed) {
			return true
		}
	}
	return false
}

// ServeHTTP handles MCP Streamable HTTP POST, GET (SSE), and DELETE requests.
func (p *HTTPProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.allowed(r) {
		http.Error(w, "forbidden host or origin", http.StatusForbidden)
		return
	}
	run, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(p.lifetime, cancel)
	defer stop()
	if !identityEncoding(r.Header) {
		http.Error(w, "unsupported request content encoding", http.StatusUnsupportedMediaType)
		return
	}
	ctx, closeExchange := pipeline.WithHTTPExchange(run)
	defer closeExchange()
	r = r.WithContext(ctx)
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
	reqPath := r.URL.EscapedPath()
	// Segment-aware path joining preserving RawPath and base query parameters (MG-069).
	if reqPath != "" && reqPath != "/" {
		baseEscaped := target.EscapedPath()
		if baseEscaped == "" || baseEscaped == "/" {
			target.Path = r.URL.Path
			target.RawPath = r.URL.RawPath
		} else if !hasSegmentSuffix(baseEscaped, reqPath) {
			joinedRaw := strings.TrimRight(baseEscaped, "/") + "/" + strings.TrimLeft(reqPath, "/")
			joinedPath := strings.TrimRight(target.Path, "/") + "/" + strings.TrimLeft(r.URL.Path, "/")
			target.Path = joinedPath
			if target.EscapedPath() != joinedRaw {
				target.RawPath = joinedRaw
			} else {
				target.RawPath = ""
			}
		}
	}
	if r.URL.RawQuery != "" {
		if target.RawQuery == "" {
			target.RawQuery = r.URL.RawQuery
		} else {
			target.RawQuery = target.RawQuery + "&" + r.URL.RawQuery
		}
	}
	return target.String()
}

func hasSegmentSuffix(basePath, suffixPath string) bool {
	b := strings.TrimRight(basePath, "/")
	s := strings.TrimRight(suffixPath, "/")
	if b == s {
		return true
	}
	if s == "" {
		return true
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return strings.HasSuffix(b, s)
}

func (p *HTTPProxy) handlePost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, p.opts.MaxRequestBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, fmt.Sprintf("read request body: %v", err), http.StatusBadRequest)
		return
	}

	pkt, err := protocol.ParsePacketDepth(body, p.opts.MaxJSONDepth)
	if err != nil {
		code := protocol.ErrorCode(err)
		label := "Parse error"
		if code == protocol.CodeInvalidRequest {
			label = "Invalid Request"
		}
		errResp := protocol.NewErrorResponse(nil, code, fmt.Sprintf("%s: %v", label, err), nil)
		writeJSONPacket(w, http.StatusBadRequest, &protocol.Packet{Messages: []*protocol.Message{errResp}})
		return
	}

	if pkt.IsBatch {
		seen := make(map[string]bool)
		for _, msg := range pkt.Messages {
			if !msg.IsRequest() {
				continue
			}
			id, ok := protocol.CanonicalIDKey(msg.ID)
			if !ok || seen[id] {
				http.Error(w, "duplicate or invalid JSON-RPC request ID", http.StatusBadRequest)
				return
			}
			seen[id] = true
		}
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

	// Parameter mirrors cannot be inferred from a rewritten or partial batch.
	for name := range r.Header {
		key := strings.ToLower(name)
		if !strings.HasPrefix(key, "mcp-param") && !strings.HasPrefix(key, "mcp-argument") {
			continue
		}
		if len(pkt.Messages) != 1 || !bytes.Equal(pkt.Messages[0].Params, toServer.Messages[0].Params) {
			http.Error(w, "cannot forward reflected parameters after inspection", http.StatusBadRequest)
			return
		}
	}
	encoded, err := protocol.EncodeLine(toServer)
	if err != nil {
		http.Error(w, fmt.Sprintf("encode upstream request: %v", err), http.StatusInternalServerError)
		return
	}

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, p.targetURL(r), bytes.NewReader(encoded))
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	copyRequestHeaders(upReq.Header, r.Header)
	for _, key := range []string{"Content-MD5", "Content-Digest", "Digest"} {
		upReq.Header.Del(key)
	}
	upReq.Header.Set("Content-Type", "application/json")

	upResp, err := p.doUpstream(upReq)
	if err != nil {
		errResp := protocol.NewErrorResponse(nil, protocol.CodeInternalError, "upstream request failed", nil)
		writeJSONPacket(w, http.StatusBadGateway, &protocol.Packet{Messages: []*protocol.Message{errResp}})
		return
	}
	defer upResp.Body.Close()
	if !identityEncoding(upResp.Header) {
		http.Error(w, "unsupported upstream content encoding", http.StatusBadGateway)
		return
	}

	ct := strings.ToLower(upResp.Header.Get("Content-Type"))

	// Streamable HTTP SSE response stream.
	if strings.Contains(ct, "text/event-stream") {
		copyResponseHeaders(w.Header(), upResp.Header)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(upResp.StatusCode)

		if immediateToClient != nil {
			for _, em := range immediateToClient.Messages {
				line, err := protocol.EncodeMessageLine(em)
				if err != nil || !sendEvent(w, "event: message\ndata: "+string(line)+"\n\n") {
					return
				}
			}
		}
		p.streamSSE(r.Context(), w, upResp.Body)
		return
	}

	// Standard JSON response (or 202 Accepted for notifications).
	respBody, err := p.readBody(upResp)
	if err != nil {
		http.Error(w, "invalid upstream response", http.StatusBadGateway)
		return
	}

	copyResponseHeaders(w.Header(), upResp.Header)

	if len(bytes.TrimSpace(respBody)) == 0 {
		if upResp.StatusCode != http.StatusAccepted && upResp.StatusCode != http.StatusNoContent {
			http.Error(w, "empty upstream JSON-RPC response", http.StatusBadGateway)
			return
		}
		if immediateToClient != nil {
			writeJSONPacket(w, http.StatusOK, immediateToClient)
			return
		}
		w.WriteHeader(upResp.StatusCode)
		return
	}

	respPkt, err := protocol.ParsePacketDepth(respBody, p.opts.MaxJSONDepth)
	if err != nil {
		http.Error(w, "invalid upstream JSON-RPC response", http.StatusBadGateway)
		return
	}
	processed := p.opts.Pipeline.ProcessServerPacket(r.Context(), respPkt)
	if processed == nil && immediateToClient == nil {
		http.Error(w, "rejected upstream message", http.StatusBadGateway)
		return
	}
	if immediateToClient != nil {
		processed = mergePackets(pkt.IsBatch, immediateToClient, processed)
	}
	writeJSONPacket(w, upResp.StatusCode, processed)
}

func (p *HTTPProxy) handleGetSSE(w http.ResponseWriter, r *http.Request) {
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, p.targetURL(r), nil)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	copyRequestHeaders(upReq.Header, r.Header)

	upResp, err := p.doUpstream(upReq)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()
	if !identityEncoding(upResp.Header) {
		http.Error(w, "unsupported upstream content encoding", http.StatusBadGateway)
		return
	}

	if !strings.Contains(strings.ToLower(upResp.Header.Get("Content-Type")), "text/event-stream") {
		http.Error(w, "expected upstream event stream", http.StatusBadGateway)
		return
	}
	copyResponseHeaders(w.Header(), upResp.Header)
	w.WriteHeader(upResp.StatusCode)
	p.streamSSE(r.Context(), w, upResp.Body)
}

func (p *HTTPProxy) handlePassthrough(w http.ResponseWriter, r *http.Request) {
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, p.targetURL(r), r.Body)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	copyRequestHeaders(upReq.Header, r.Header)
	upResp, err := p.doUpstream(upReq)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()
	if !identityEncoding(upResp.Header) {
		http.Error(w, "unsupported upstream content encoding", http.StatusBadGateway)
		return
	}
	body, err := p.readBody(upResp)
	if err != nil {
		http.Error(w, "invalid upstream response", http.StatusBadGateway)
		return
	}
	copyResponseHeaders(w.Header(), upResp.Header)
	w.WriteHeader(upResp.StatusCode)
	_, _ = w.Write(body)
}

func (p *HTTPProxy) readBody(resp *http.Response) ([]byte, error) {
	limit := p.opts.MaxResponseBytes
	if resp.ContentLength > limit {
		return nil, errFrameLimit
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if int64(len(b)) > limit {
		return nil, errFrameLimit
	}
	return b, err
}

type timedBody struct {
	io.ReadCloser
	timer  *time.Timer
	cancel context.CancelFunc
	idle   time.Duration
}

func (b *timedBody) Read(buf []byte) (int, error) {
	n, err := b.ReadCloser.Read(buf)
	if n > 0 && b.idle > 0 {
		b.timer.Reset(b.idle)
	}
	return n, err
}
func (b *timedBody) Close() error {
	b.timer.Stop()
	b.cancel()
	return b.ReadCloser.Close()
}
func (p *HTTPProxy) doUpstream(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(req.Context())
	timer := time.AfterFunc(p.opts.ResponseHeaderTimeout, cancel)
	resp, err := p.client.Do(req.WithContext(ctx))
	timer.Stop()
	if err != nil {
		cancel()
		return nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		cancel()
		resp.Body.Close()
		return nil, errors.New("upstream redirect refused")
	}
	b := &timedBody{ReadCloser: resp.Body, cancel: cancel}
	timeout := p.opts.BodyTimeout
	if req.Method != http.MethodDelete && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		b.idle = p.opts.SSEIdleTimeout
		timeout = b.idle
	}
	b.timer = time.AfterFunc(timeout, cancel)
	resp.Body = b
	return resp, nil
}

// streamSSE parses SSE events from upstream using a WHATWG-compliant decoder, inspects
// JSON-RPC data payloads through the security pipeline, and flushes completed SSE frames (MG-070).
func (p *HTTPProxy) streamSSE(ctx context.Context, w http.ResponseWriter, src io.Reader) {
	// A slow downstream can block a write even after the upstream is cancelled.
	controller := http.NewResponseController(w)
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = controller.SetWriteDeadline(time.Now())
		close(interrupted)
	})
	defer func() {
		if !stop() {
			<-interrupted
		}
	}()

	dec := newSSEDecoder(src, p.opts.MaxSSELineBytes, p.opts.MaxSSEEventBytes, p.opts.MaxSSELines)
	var ev sseEvent
	writeFailed := false

	fail := func() {
		if writeFailed || ctx.Err() != nil {
			return
		}
		msg := protocol.NewErrorResponse(nil, protocol.CodeParseError, "invalid upstream event stream", nil)
		line, _ := protocol.EncodeMessageLine(msg)
		sendEvent(w, "event: message\ndata: "+string(line)+"\n\n")
	}

	flushEvent := func() bool {
		if ev.isEmpty() {
			return true
		}
		var encoded []byte
		if ev.hasData {
			rawData := strings.Join(ev.dataLines, "\n")
			if rawData != "" {
				pkt, err := protocol.ParsePacketDepth([]byte(rawData), p.opts.MaxJSONDepth)
				if err != nil {
					return false
				}
				processed := p.opts.Pipeline.ProcessServerPacket(ctx, pkt)
				encoded, err = protocol.EncodeLine(processed)
				if err != nil {
					return false
				}
			}
		}
		var out strings.Builder
		if ev.hasEvent {
			fmt.Fprintf(&out, "event: %s\n", ev.eventName)
		}
		if ev.hasID {
			// Preserve explicit empty `id:` resets per WHATWG EventSource (MG-070).
			if ev.eventID == "" {
				out.WriteString("id:\n")
			} else {
				fmt.Fprintf(&out, "id: %s\n", ev.eventID)
			}
		}
		if ev.hasRetry {
			fmt.Fprintf(&out, "retry: %s\n", ev.retryVal)
		}
		if ev.hasData {
			if encoded != nil {
				fmt.Fprintf(&out, "data: %s\n", encoded)
			} else {
				out.WriteString("data:\n")
			}
		}
		out.WriteByte('\n')
		if !sendEvent(w, out.String()) {
			writeFailed = true
			return false
		}
		ev.reset()
		return true
	}

	for ctx.Err() == nil {
		comment, dispatched, err := dec.Next(&ev)
		if comment != "" {
			if !sendEvent(w, comment+"\n") {
				writeFailed = true
				return
			}
			continue
		}
		if dispatched {
			if !flushEvent() {
				fail()
				return
			}
			continue
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				fail()
			}
			return
		}
	}
}

func sendEvent(w http.ResponseWriter, data string) bool {
	n, err := w.Write([]byte(data))
	if err != nil || n != len(data) {
		return false
	}
	err = http.NewResponseController(w).Flush()
	return err == nil || errors.Is(err, http.ErrNotSupported)
}
func writeJSONPacket(w http.ResponseWriter, status int, pkt *protocol.Packet) {
	encoded, err := protocol.EncodeLine(pkt)
	if err != nil {
		http.Error(w, "encode response error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Del("Content-Length")
	// Remove representation validators that may no longer match rewritten JSON bytes (MG-069).
	for _, h := range []string{"ETag", "Content-MD5", "Content-Digest", "Digest"} {
		w.Header().Del(h)
	}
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

func identityEncoding(h http.Header) bool {
	for _, v := range h.Values("Content-Encoding") {
		if !strings.EqualFold(strings.TrimSpace(v), "identity") {
			return false
		}
	}
	return true
}

func connectionHeaderTokens(h http.Header) map[string]struct{} {
	var tokens map[string]struct{}
	for _, v := range h.Values("Connection") {
		for _, part := range strings.Split(v, ",") {
			tok := strings.ToLower(strings.TrimSpace(part))
			if tok == "" {
				continue
			}
			if tokens == nil {
				tokens = make(map[string]struct{})
			}
			tokens[tok] = struct{}{}
		}
	}
	return tokens
}

func copyRequestHeaders(dst, src http.Header) {
	dst.Set("Accept-Encoding", "identity")
	connTokens := connectionHeaderTokens(src)
	for k, vals := range src {
		lk := strings.ToLower(k)
		if lk == "accept-encoding" || lk == "content-encoding" || lk == "host" || lk == "content-length" || isHopByHopHeader(lk) {
			continue
		}
		if _, listed := connTokens[lk]; listed {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	connTokens := connectionHeaderTokens(src)
	for k, vals := range src {
		lk := strings.ToLower(k)
		if lk == "content-encoding" || lk == "content-length" || isHopByHopHeader(lk) {
			continue
		}
		if _, listed := connTokens[lk]; listed {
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
		"te", "trailer", "trailers", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}
