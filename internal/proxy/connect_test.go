package proxy

import (
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/redact"
)

func TestNew(t *testing.T) {
	p, err := policy.Parse([]byte(strings.ReplaceAll(testPolicy, "UPSTREAM", "127.0.0.1:8443")))
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}
	cfg := func(change func(*Config)) Config {
		c := Config{Policy: p, Token: testToken, Events: &fakeEvents{},
			Secrets: testVault(), Redactor: testRedactor(t), Approver: &fakeApprover{}}
		change(&c)
		return c
	}
	tests := []struct {
		name string
		cfg  Config
		want error
	}{
		{name: "ok", cfg: cfg(func(*Config) {})},
		{name: "no policy", cfg: cfg(func(c *Config) { c.Policy = nil }), want: ErrBadConfig},
		{name: "no events", cfg: cfg(func(c *Config) { c.Events = nil }), want: ErrBadConfig},
		{name: "short token", cfg: cfg(func(c *Config) { c.Token = testToken[1:] }), want: ErrBadConfig},
		{name: "no secrets", cfg: cfg(func(c *Config) { c.Secrets = nil }), want: ErrBadConfig},
		{name: "no redactor", cfg: cfg(func(c *Config) { c.Redactor = nil }), want: ErrBadConfig},
		{name: "no approver", cfg: cfg(func(c *Config) { c.Approver = nil }), want: ErrBadConfig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := New(tt.cfg)
			if !errors.Is(err, tt.want) || (tt.want == nil) != (err == nil) {
				t.Fatalf("New = %v, want %v", err, tt.want)
			}
			if err == nil && (s.dial == nil || s.helloTimeout <= 0 || s.ca == nil || s.approvals == nil ||
				s.maxBody != redact.MaxInput || s.upstreamRoots != nil) {
				t.Errorf("New left a field unset")
			}
		})
	}
}

func TestNewToken(t *testing.T) {
	a, b := NewToken(), NewToken()
	if len(a) < minTokenLen || a == b {
		t.Fatalf("NewToken = %q, %q", a, b)
	}
	if url.UserPassword("bitgote", a).String() != "bitgote:"+a {
		t.Errorf("token %q needs escaping in a url", a)
	}
}

func TestProxyToken(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{name: "no token", raw: connectReq("example.com:443")},
		{name: "wrong token", raw: connectReq("example.com:443", basic("bitgote:"+strings.Repeat("A", len(testToken))))},
		{name: "wrong user", raw: connectReq("example.com:443", basic("other:"+testToken))},
		{name: "token without user", raw: connectReq("example.com:443", basic(testToken))},
		{name: "bearer", raw: connectReq("example.com:443", "Bearer "+testToken)},
		{name: "scheme only", raw: connectReq("example.com:443", "Basic")},
		{name: "bad base64", raw: connectReq("example.com:443", "Basic !!!")},
		{name: "two headers", raw: connectReq("example.com:443", goodAuth, goodAuth)},
		{name: "plain http", raw: "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, testPolicy)
			resp, _ := h.send(t, tt.raw)
			if resp.StatusCode != http.StatusProxyAuthRequired {
				t.Fatalf("status = %d, want 407", resp.StatusCode)
			}
			if got := resp.Header.Get("Proxy-Authenticate"); got != `Basic realm="bitgote"` {
				t.Errorf("Proxy-Authenticate = %q", got)
			}
			if len(h.res.got()) != 0 || len(h.net.got()) != 0 {
				t.Errorf("lookups %v, dials %v before the token was checked", h.res.got(), h.net.got())
			}
			if e := lastEvent(t, h); e != (Event{Kind: EventDenied, Reason: ErrProxyAuth.Error()}) {
				t.Errorf("event = %+v", e)
			}
		})
	}
}

func TestProxyPlainHTTP(t *testing.T) {
	h := newHarness(t, testPolicy)
	resp, _ := h.send(t, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: "+goodAuth+"\r\n\r\n")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if len(h.res.got()) != 0 || len(h.net.got()) != 0 || h.hits.Load() != 0 {
		t.Errorf("plain http reached the network")
	}
	if e := lastEvent(t, h); e != (Event{Kind: EventDenied, Reason: ErrPlainHTTP.Error()}) {
		t.Errorf("event = %+v", e)
	}
}

func TestProxyConnect(t *testing.T) {
	tests := []struct {
		name      string
		policy    string
		target    string
		auth      string
		fail      []string
		want      int
		wantLooks []string
		wantDials []string
		wantHost  string
		wantErr   error
	}{
		{name: "allowed", target: "example.com:443", want: http.StatusOK,
			wantLooks: []string{"ip example.com"}, wantDials: []string{"tcp 93.184.215.14:443"}},
		{name: "scheme in lowercase", target: "Example.com:443", auth: "basic " + goodAuth[len("Basic "):], want: http.StatusOK,
			wantLooks: []string{"ip example.com"}, wantDials: []string{"tcp 93.184.215.14:443"}},
		{name: "not in policy", target: "evil.com:443", want: http.StatusForbidden,
			wantHost: "evil.com", wantErr: policy.ErrHostNotAllowed},
		{name: "invalid host", target: "127.1:443", want: http.StatusForbidden, wantErr: policy.ErrHostNotAllowed},
		{name: "resolves to loopback", target: "rebind.example.com:443", want: http.StatusForbidden,
			wantLooks: []string{"ip rebind.example.com"}, wantHost: "rebind.example.com", wantErr: ErrBlockedAddr},
		{name: "dial fails", target: "example.com:443", fail: []string{"93.184.215.14:443"}, want: http.StatusBadGateway,
			wantLooks: []string{"ip example.com"}, wantDials: []string{"tcp 93.184.215.14:443"}, wantHost: "example.com"},
		{name: "secret host", target: "api.secret.com:443", want: http.StatusOK,
			wantLooks: []string{"ip api.secret.com"}, wantDials: []string{secretIP}},
		// Until approvals of hosts exist, that route fails closed.
		{name: "ask", policy: askPolicy, target: "evil.com:443", want: http.StatusNotImplemented,
			wantHost: "evil.com", wantErr: ErrRouteUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := testPolicy
			if tt.policy != "" {
				src = tt.policy
			}
			h := newHarness(t, src)
			h.net.fail = tt.fail
			auth := goodAuth
			if tt.auth != "" {
				auth = tt.auth
			}
			resp, _ := h.send(t, connectReq(tt.target, auth))
			if resp.StatusCode != tt.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.want)
			}
			if got := h.res.got(); !slices.Equal(got, tt.wantLooks) {
				t.Errorf("lookups = %v, want %v", got, tt.wantLooks)
			}
			if got := h.net.got(); !slices.Equal(got, tt.wantDials) {
				t.Errorf("dials = %v, want %v", got, tt.wantDials)
			}
			if tt.want == http.StatusOK {
				return
			}
			e := lastEvent(t, h)
			if e.Kind != EventDenied || e.Host != tt.wantHost {
				t.Errorf("event = %+v, want denied %q", e, tt.wantHost)
			}
			if tt.wantErr != nil && !strings.Contains(e.Reason, tt.wantErr.Error()) {
				t.Errorf("reason = %q, want %q", e.Reason, tt.wantErr)
			}
		})
	}
}

func TestProxyTunnel(t *testing.T) {
	h := newHarness(t, testPolicy)
	// The deadline for the hello must not stay on the tunnel.
	h.srv.helloTimeout = 50 * time.Millisecond
	c := upstreamClient(t, h)

	if got := get(t, c, "https://example.com/"); got != "hola" {
		t.Fatalf("body = %q, want hola", got)
	}
	time.Sleep(4 * h.srv.helloTimeout)
	if got := get(t, c, "https://example.com/"); got != "hola" {
		t.Fatalf("second body = %q, want hola", got)
	}
	if n := h.hits.Load(); n != 2 {
		t.Errorf("upstream hits = %d, want 2", n)
	}
	if got := h.net.got(); len(got) != 1 {
		t.Errorf("dials = %v, want one connection for both requests", got)
	}
	if e := lastEvent(t, h); e != (Event{Kind: EventTunnel, Host: "example.com"}) {
		t.Errorf("event = %+v", e)
	}
}

func TestProxyTunnelLiteral(t *testing.T) {
	h := newHarness(t, testPolicy)
	h.srv.dial = newDialer()
	up := h.upstream.Listener.Addr().String()

	if got := get(t, upstreamClient(t, h), "https://"+up+"/"); got != "hola" {
		t.Fatalf("body = %q, want hola", got)
	}
	if e := lastEvent(t, h); e != (Event{Kind: EventTunnel, Host: up}) {
		t.Errorf("event = %+v", e)
	}
}

func TestProxyTunnelSNI(t *testing.T) {
	tests := []struct {
		name    string
		literal bool
		sni     string
		wantErr error
	}{
		{name: "same name", sni: "example.com"},
		{name: "same name, other case", sni: "Example.COM"},
		{name: "other name", sni: "other.example.com", wantErr: ErrSNIMismatch},
		{name: "no sni", wantErr: ErrSNIMismatch},
		{name: "ip target", literal: true},
		{name: "ip target with sni", literal: true, sni: "example.com", wantErr: ErrSNIMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, testPolicy)
			target, host := "example.com:443", "example.com"
			if tt.literal {
				target = h.upstream.Listener.Addr().String()
				host = target
			}
			resp, c := h.send(t, connectReq(target, goodAuth))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			// The certificate is not checked: what stops a mismatch has to
			// be the proxy, not the client.
			tc := tls.Client(c, &tls.Config{ServerName: tt.sni, InsecureSkipVerify: true})
			err := tc.Handshake()
			if (err != nil) != (tt.wantErr != nil) {
				t.Fatalf("handshake = %v, want error: %v", err, tt.wantErr != nil)
			}
			want := Event{Kind: EventTunnel, Host: host}
			if tt.wantErr != nil {
				want = Event{Kind: EventDenied, Host: host, Reason: tt.wantErr.Error()}
			}
			if e := lastEvent(t, h); e != want {
				t.Errorf("event = %+v, want %+v", e, want)
			}
		})
	}
}

func TestProxyNoHello(t *testing.T) {
	tests := []struct {
		name string
		send string
	}{
		{name: "silent client"},
		{name: "http in the tunnel", send: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, testPolicy)
			h.srv.helloTimeout = 50 * time.Millisecond
			resp, c := h.send(t, connectReq("example.com:443", goodAuth))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			if _, err := io.WriteString(c, tt.send); err != nil {
				t.Fatalf("write: %v", err)
			}
			// The proxy closes the connection; the client's own deadline
			// is 5 seconds.
			if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("read = %v, want EOF", err)
			}
			if h.hits.Load() != 0 {
				t.Errorf("the upstream got a request")
			}
			want := Event{Kind: EventDenied, Host: "example.com", Reason: ErrNoClientHello.Error()}
			if e := lastEvent(t, h); e != want {
				t.Errorf("event = %+v, want %+v", e, want)
			}
		})
	}
}
