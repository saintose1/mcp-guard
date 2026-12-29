package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/saintose1/mcp-guard/internal/config"
	"github.com/saintose1/mcp-guard/internal/security/pipeline"
)

func TestHTTPTargetURLHeadersAndWHATWGSSE(t *testing.T) {
	// MG-069: segment-aware path joining + query merge + RFC 9110 Trailer & dynamic Connection header stripping.
	cfg, _ := config.FromPreset("developer")
	pipe, err := pipeline.New(pipeline.Options{ServerName: "test", Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	hp, err := NewHTTPProxy(HTTPOptions{
		UpstreamURL: "https://upstream.example.com/api/mcp?tenant=acme",
		Pipeline:    pipe,
	})
	if err != nil {
		t.Fatal(err)
	}

	req1, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:8080/mcp?foo=bar", nil)
	got1 := hp.targetURL(req1)
	u1, _ := url.Parse(got1)
	if u1.Path != "/api/mcp" {
		t.Fatalf("expected segment suffix deduplication to /api/mcp, got %q", u1.Path)
	}
	if u1.Query().Get("tenant") != "acme" || u1.Query().Get("foo") != "bar" {
		t.Fatalf("expected merged base+request query, got %q", u1.RawQuery)
	}

	// Non-segment suffix ("cp" vs "/mcp") must NOT be treated as matching suffix.
	req2, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:8080/cp", nil)
	u2, _ := url.Parse(hp.targetURL(req2))
	if u2.Path != "/api/mcp/cp" {
		t.Fatalf("expected /api/mcp/cp for non-segment suffix, got %q", u2.Path)
	}

	// Dynamic Connection header tokens and RFC 9110 Trailer must be stripped.
	src := http.Header{}
	src.Set("Connection", "keep-alive, X-Custom-Hop")
	src.Set("X-Custom-Hop", "secret-hop")
	src.Set("Trailer", "X-Checksum")
	src.Set("Mcp-Session-Id", "sess-1")
	dst := http.Header{}
	copyRequestHeaders(dst, src)
	if dst.Get("X-Custom-Hop") != "" || dst.Get("Trailer") != "" || dst.Get("Connection") != "" {
		t.Fatalf("hop-by-hop headers leaked: %+v", dst)
	}
	if dst.Get("Mcp-Session-Id") != "sess-1" {
		t.Fatalf("allowed MCP header lost: %+v", dst)
	}

	// MG-070: WHATWG EventSource BOM, CR-only, empty id reset, significant spaces, no EOF dispatch without blank line.
	stream := "\xEF\xBB\xBFid:  evt-1 \revent: message\rdata: {\"a\":1}\r\rid\n\ndata: {\"truncated\":true}"
	dec := newSSEDecoder(strings.NewReader(stream), 1024, 4096, 64)
	var ev sseEvent
	var events []sseEvent
	for {
		_, dispatched, err := dec.Next(&ev)
		if dispatched {
			cp := ev
			cp.dataLines = append([]string(nil), ev.dataLines...)
			events = append(events, cp)
			ev.reset()
		}
		if err != nil {
			if err != io.EOF {
				t.Fatalf("unexpected SSE error: %v", err)
			}
			break
		}
	}
	if len(events) != 2 {
		t.Fatalf("expected exactly 2 completed events (trailing EOF event ignored), got %d: %+v", len(events), events)
	}
	if !events[0].hasID || events[0].eventID != " evt-1 " {
		t.Fatalf("expected significant spaces preserved in id, got %q", events[0].eventID)
	}
	if !events[1].hasID || events[1].eventID != "" {
		t.Fatalf("expected bare 'id' line to emit empty id reset, got %+v", events[1])
	}
}

func FuzzSSEDecoder(f *testing.F) {
	f.Add([]byte("event: message\nid: 1\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n"))
	f.Add([]byte("\xEF\xBB\xBF:keepalive\r\nid:\r\nretry: 5000\r\ndata: line1\rdata: line2\r\r"))
	f.Add([]byte("data\n\nid\n\n:comment\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 8192 {
			return
		}
		decodeAll := func(r io.Reader) int {
			dec := newSSEDecoder(r, 4096, 8192, 256)
			var ev sseEvent
			count := 0
			for {
				_, dispatched, err := dec.Next(&ev)
				if dispatched {
					count++
					ev.reset()
				}
				if err != nil {
					return count
				}
			}
		}
		c1 := decodeAll(bytes.NewReader(raw))
		c2 := decodeAll(&oneByteReader{data: raw})
		if c1 != c2 {
			t.Fatalf("chunk-split sensitivity in SSE decoder: full=%d byte-by-byte=%d", c1, c2)
		}
	})
}

type oneByteReader struct {
	data []byte
	pos  int
}

func (r *oneByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	p[0] = r.data[r.pos]
	r.pos++
	return 1, nil
}
