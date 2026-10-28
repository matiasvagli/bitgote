package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/matiasvagli/bitgote/internal/policy"
)

const secretIP = "tcp 93.184.215.15:443"

// handshake CONNECTs to api.secret.com and starts TLS with cfg, trusting
// the proxy's CA unless cfg skips verification. raw is the connection
// under the TLS.
func (h *harness) handshake(t *testing.T, cfg *tls.Config) (tc *tls.Conn, raw net.Conn, err error) {
	t.Helper()
	resp, raw := h.send(t, connectReq("api.secret.com:443", goodAuth))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}
	if !cfg.InsecureSkipVerify {
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(h.srv.CACert()) {
			t.Fatal("CACert is not a PEM certificate")
		}
	}
	tc = tls.Client(raw, cfg)
	return tc, raw, tc.Handshake()
}

// agentConn is the agent's side of an intercepted connection.
type agentConn struct {
	tc *tls.Conn
	br *bufio.Reader
}

func dialAgent(t *testing.T, h *harness) *agentConn {
	t.Helper()
	tc, _, err := h.handshake(t, &tls.Config{ServerName: "api.secret.com"})
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	return &agentConn{tc: tc, br: bufio.NewReader(tc)}
}

// do sends a raw request and reads the whole response.
func (a *agentConn) do(t *testing.T, raw string) (*http.Response, string) {
	t.Helper()
	if _, err := io.WriteString(a.tc, raw); err != nil {
		t.Fatalf("write: %v", err)
	}
	method, _, _ := strings.Cut(raw, " ")
	resp, err := http.ReadResponse(a.br, &http.Request{Method: method})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, string(b)
}

// rawReq builds a request to api.secret.com. A Host among headers replaces
// the default one.
func rawReq(method, target, body string, headers ...string) string {
	s := method + " " + target + " HTTP/1.1\r\n"
	if !slices.ContainsFunc(headers, func(h string) bool { return strings.HasPrefix(strings.ToLower(h), "host:") }) {
		s += "Host: api.secret.com\r\n"
	}
	for _, h := range headers {
		s += h + "\r\n"
	}
	if body != "" {
		s += "Content-Length: " + strconv.Itoa(len(body)) + "\r\n"
	}
	return s + "\r\n" + body
}

// checkDenied checks that the request never left and the proxy said why.
func checkDenied(t *testing.T, h *harness, resp *http.Response, body string, code int, want error) {
	t.Helper()
	if resp.StatusCode != code {
		t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, code, body)
	}
	if n := h.hits.Load(); n != 0 {
		t.Errorf("upstream hits = %d, want 0", n)
	}
	if !resp.Close {
		t.Errorf("a rejection left the connection open")
	}
	for _, v := range []string{tokenValue, alwaysValue, multiValue} {
		if strings.Contains(body, v) {
			t.Errorf("response body %q has a value", body)
		}
	}
	e := lastEvent(t, h)
	if e.Kind != EventDenied || e.Host != "api.secret.com" || !strings.Contains(e.Reason, want.Error()) {
		t.Errorf("event = %+v, want denied with %q", e, want)
	}
	if !strings.Contains(body, e.Reason) {
		t.Errorf("body %q doesn't say why: %q", body, e.Reason)
	}
}

func TestInterceptHandshake(t *testing.T) {
	tests := []struct {
		name      string
		sni       string
		protos    []string
		wantProto string
		wantErr   error
	}{
		{name: "ok", sni: "api.secret.com"},
		{name: "other case", sni: "API.Secret.com"},
		{name: "h2 and http/1.1", sni: "api.secret.com", protos: []string{"h2", "http/1.1"}, wantProto: "http/1.1"},
		{name: "h2 only", sni: "api.secret.com", protos: []string{"h2"}, wantErr: ErrHandshake},
		{name: "other name", sni: "other.secret.com", wantErr: ErrSNIMismatch},
		{name: "no sni", wantErr: ErrSNIMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, testPolicy)
			// With verification off, what stops a bad hello is the proxy.
			cfg := &tls.Config{ServerName: tt.sni, NextProtos: tt.protos, InsecureSkipVerify: tt.wantErr != nil}
			tc, raw, err := h.handshake(t, cfg)
			if got := h.net.got(); len(got) != 0 {
				t.Errorf("dials = %v, want none before a request", got)
			}
			if tt.wantErr != nil {
				if err == nil {
					t.Fatal("handshake succeeded")
				}
				_, _ = io.Copy(io.Discard, raw) // until the proxy closes
				want := Event{Kind: EventDenied, Host: "api.secret.com", Reason: tt.wantErr.Error()}
				if e := lastEvent(t, h); e != want {
					t.Errorf("event = %+v, want %+v", e, want)
				}
				return
			}
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			if p := tc.ConnectionState().NegotiatedProtocol; p != tt.wantProto {
				t.Errorf("protocol = %q, want %q", p, tt.wantProto)
			}
			a := &agentConn{tc: tc, br: bufio.NewReader(tc)}
			if resp, body := a.do(t, rawReq("GET", "/public/x", "")); resp.StatusCode != http.StatusOK || body != "hola" {
				t.Fatalf("response = %d %q, want 200 hola", resp.StatusCode, body)
			}
			want := []Event{
				{Kind: EventIntercept, Host: "api.secret.com"},
				{Kind: EventRequest, Host: "api.secret.com", Method: "GET", Path: "/public/x", Status: 200},
			}
			if got := h.events.got(); !slices.Equal(got, want) {
				t.Errorf("events = %+v, want %+v", got, want)
			}
		})
	}
}

func TestInterceptNoHello(t *testing.T) {
	for _, send := range []string{"", "GET / HTTP/1.1\r\nHost: api.secret.com\r\n\r\n"} {
		h := newHarness(t, testPolicy)
		h.srv.helloTimeout = 50 * time.Millisecond
		resp, c := h.send(t, connectReq("api.secret.com:443", goodAuth))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if _, err := io.WriteString(c, send); err != nil {
			t.Fatalf("write: %v", err)
		}
		// The client's own deadline is 5 seconds.
		if _, err := io.Copy(io.Discard, c); err != nil {
			t.Fatalf("read = %v, want the proxy to close", err)
		}
		want := Event{Kind: EventDenied, Host: "api.secret.com", Reason: ErrHandshake.Error()}
		if e := lastEvent(t, h); e != want || h.hits.Load() != 0 {
			t.Errorf("sent %q: event = %+v, want %+v", send, e, want)
		}
	}
}

// The deadline for the hello must not stay on the connection.
func TestInterceptHelloDeadline(t *testing.T) {
	h := newHarness(t, testPolicy)
	h.srv.helloTimeout = 50 * time.Millisecond
	a := dialAgent(t, h)
	time.Sleep(4 * h.srv.helloTimeout)
	if resp, body := a.do(t, rawReq("GET", "/public/x", "")); resp.StatusCode != http.StatusOK || body != "hola" {
		t.Fatalf("response = %d %q, want 200 hola", resp.StatusCode, body)
	}
}

// An address that is not public is refused at the CONNECT, without connecting.
func TestInterceptDial(t *testing.T) {
	h := newHarness(t, testPolicy)
	h.res.addrs["api.secret.com"] = addrs("127.0.0.1")
	resp, _ := h.send(t, connectReq("api.secret.com:443", goodAuth))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusForbidden)
	}
	e := lastEvent(t, h)
	if e.Kind != EventDenied || e.Host != "api.secret.com" || !strings.Contains(e.Reason, ErrBlockedAddr.Error()) {
		t.Errorf("event = %+v", e)
	}
	if d := h.net.got(); len(d) != 0 {
		t.Errorf("dials = %v, want none", d)
	}
}

// The connection to the host opens when the request is sent, not at the
// CONNECT: a human who takes a while to answer must not find it closed by
// the host for being idle.
func TestInterceptDialsOnRequest(t *testing.T) {
	h := newHarness(t, testPolicy)
	a := dialAgent(t, h)
	if d := h.net.got(); len(d) != 0 {
		t.Fatalf("dials after the handshake = %v, want none", d)
	}
	if resp, body := a.do(t, rawReq("GET", "/public/x", "")); resp.StatusCode != http.StatusOK || body != "hola" {
		t.Fatalf("response = %d %q, want 200 hola", resp.StatusCode, body)
	}
	if d := h.net.got(); len(d) != 1 || d[0] != secretIP {
		t.Errorf("dials = %v, want [%s]", d, secretIP)
	}
}

// A request the policy rejects never opens a connection to the host.
func TestInterceptDeniedDoesNotDial(t *testing.T) {
	h := newHarness(t, testPolicy)
	a := dialAgent(t, h)
	resp, body := a.do(t, rawReq("GET", "/no/such/path", ""))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %q)", resp.StatusCode, body)
	}
	if d := h.net.got(); len(d) != 0 {
		t.Errorf("dials = %v, want none", d)
	}
}

// A host that can't be reached shows up as a 502 on the request.
func TestInterceptDialFails(t *testing.T) {
	h := newHarness(t, testPolicy)
	h.net.fail = []string{"93.184.215.15:443"}
	a := dialAgent(t, h)
	resp, body := a.do(t, rawReq("GET", "/public/x", ""))
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 (body %q)", resp.StatusCode, body)
	}
	e := lastEvent(t, h)
	if e.Kind != EventDenied || e.Host != "api.secret.com" || !strings.Contains(e.Reason, ErrUpstream.Error()) {
		t.Errorf("event = %+v", e)
	}
}

func TestInterceptTarget(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		maxBody int
		want    int
		wantErr error // nil: sent upstream
	}{
		{name: "allowed", raw: rawReq("GET", "/public/x", ""), want: 200},
		{name: "host with the default port", raw: rawReq("GET", "/public/x", "", "Host: api.secret.com:443"), want: 200},
		{name: "host in uppercase", raw: rawReq("GET", "/public/x", "", "Host: API.SECRET.COM"), want: 200},
		{name: "absolute form", raw: rawReq("GET", "https://api.secret.com/public/x", ""), want: 400, wantErr: ErrRequestTarget},
		{name: "connect inside", raw: rawReq("CONNECT", "api.secret.com:443", ""), want: 400, wantErr: ErrRequestTarget},
		{name: "other host", raw: rawReq("GET", "/public/x", "", "Host: example.com"), want: 403, wantErr: ErrHostMismatch},
		{name: "other port", raw: rawReq("GET", "/public/x", "", "Host: api.secret.com:8443"), want: 403, wantErr: ErrHostMismatch},
		{name: "empty host", raw: rawReq("GET", "/public/x", "", "Host:"), want: 403, wantErr: ErrHostMismatch},
		{name: "ref in the path", raw: rawReq("GET", "/public/{{bitgote:demo/prod/TOKEN}}", ""), want: 400, wantErr: ErrRefPlace},
		{name: "ref in the query", raw: rawReq("GET", "/public/x?k={{bitgote:demo/prod/TOKEN}}", ""), want: 400, wantErr: ErrRefPlace},
		{name: "upgrade", raw: rawReq("GET", "/public/x", "", "Connection: Upgrade", "Upgrade: websocket"), want: 501, wantErr: ErrUpgrade},
		{name: "path not allowed", raw: rawReq("GET", "/private", ""), want: 403, wantErr: policy.ErrRequestNotAllowed},
		{name: "method not allowed", raw: rawReq("POST", "/public/x", "a"), want: 403, wantErr: policy.ErrRequestNotAllowed},
		{name: "dot segment", raw: rawReq("GET", "/public/../private", ""), want: 403, wantErr: policy.ErrSuspiciousPath},
		{name: "body at the limit", raw: rawReq("GET", "/public/x", "0123456789"), maxBody: 10, want: 200},
		{name: "body over the limit", raw: rawReq("GET", "/public/x", "0123456789a"), maxBody: 10, want: 413, wantErr: ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, testPolicy)
			if tt.maxBody > 0 {
				h.srv.maxBody = tt.maxBody
			}
			resp, body := dialAgent(t, h).do(t, tt.raw)
			if tt.wantErr != nil {
				checkDenied(t, h, resp, body, tt.want, tt.wantErr)
				return
			}
			if resp.StatusCode != tt.want || body != "hola" || h.hits.Load() != 1 {
				t.Fatalf("response = %d %q, hits %d", resp.StatusCode, body, h.hits.Load())
			}
			if s := h.gotSeen()[0]; s.Host != "api.secret.com" {
				t.Errorf("upstream Host = %q, want api.secret.com", s.Host)
			}
			e := lastEvent(t, h)
			if e.Kind != EventRequest || e.Status != 200 {
				t.Errorf("event = %+v", e)
			}
		})
	}
}

func TestInterceptRequestHeaders(t *testing.T) {
	h := newHarness(t, testPolicy)
	a := dialAgent(t, h)
	a.do(t, rawReq("GET", "/public/a%41b?q=%2F&x", "",
		"Connection: X-Hop, keep-alive", "X-Hop: 1", "Keep-Alive: timeout=5", "Te: trailers", "Trailer: X-T",
		"Proxy-Authorization: Basic eDp5", "Proxy-Connection: keep-alive", "Expect: 100-continue",
		"Accept-Encoding: gzip, br", "X-Keep: yes"))
	a.do(t, rawReq("GET", "/public/x?", ""))
	a.do(t, "GET /public/x HTTP/1.1\r\nHost: api.secret.com\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")

	got := h.gotSeen()
	if len(got) != 3 {
		t.Fatalf("upstream got %d requests, want 3", len(got))
	}
	want := http.Header{"Accept-Encoding": {"identity"}, "X-Keep": {"yes"}}
	if s := got[0]; s.URI != "/public/a%41b?q=%2F&x" || !equalHeader(s.Header, want) {
		t.Errorf("upstream got %q with %v, want %v", s.URI, s.Header, want)
	}
	if s := got[1]; s.URI != "/public/x?" {
		t.Errorf("empty query: upstream got %q", s.URI)
	}
	if s := got[2]; s.Body != "abc" || s.Length != 3 || len(s.TE) != 0 {
		t.Errorf("chunked body: upstream got %q, length %d, transfer-encoding %v", s.Body, s.Length, s.TE)
	}
}

// The agent's own client: it asks for gzip and sends its User-Agent.
func TestInterceptGoClient(t *testing.T) {
	h := newHarness(t, testPolicy)
	if got := get(t, agentClient(t, h), "https://api.secret.com/public/x"); got != "hola" {
		t.Fatalf("body = %q, want hola", got)
	}
	s := h.gotSeen()[0]
	if s.Header.Get("Accept-Encoding") != "identity" || s.Header.Get("User-Agent") != "Go-http-client/1.1" {
		t.Errorf("upstream headers = %v", s.Header)
	}
}

func equalHeader(a, b http.Header) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !slices.Equal(v, b[k]) {
			return false
		}
	}
	return true
}

func TestInterceptKeepAlive(t *testing.T) {
	h := newHarness(t, testPolicy)
	a := dialAgent(t, h)
	for range 2 {
		a.do(t, rawReq("GET", "/public/x", ""))
	}
	if got := h.net.got(); len(got) != 1 {
		t.Fatalf("dials = %v, want the first request's connection reused", got)
	}
	h.setRespond(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, "chau")
	})
	resp, _ := a.do(t, rawReq("GET", "/public/x", ""))
	if resp.Close {
		t.Error("the upstream's Connection: close reached the agent")
	}
	h.setRespond(nil)
	if resp, body := a.do(t, rawReq("GET", "/public/x", "")); resp.StatusCode != 200 || body != "hola" {
		t.Fatalf("after the upstream closed: %d %q", resp.StatusCode, body)
	}
	// The new connection goes through the same checks as the first.
	if got := h.net.got(); !slices.Equal(got, []string{secretIP, secretIP}) {
		t.Errorf("dials = %v, want a second one", got)
	}
	// One lookup at CONNECT, one per connection.
	if got := h.res.got(); len(got) != 3 {
		t.Errorf("lookups = %v, want 3", got)
	}
}
