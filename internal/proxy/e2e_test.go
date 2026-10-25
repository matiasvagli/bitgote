package proxy

import (
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/matiasvagli/bitgote/internal/policy"
)

// These tests run the proxy as New builds it: the real resolver and dialer,
// no fakes in between. The upstreams listen on loopback, so the policy has
// to name them by IP literal.

// e2ePolicy intercepts SECRET_UP, where the token may go, tunnels to
// TUNNEL_UP and nothing else.
const e2ePolicy = `version: 1
project: demo
secrets:
  demo/prod/TOKEN:
    allow:
      - host: SECRET_UP
        in: header:Authorization
network:
  allow:
    - host: TUNNEL_UP
`

type e2e struct {
	proxyAddr  string
	tunnelUp   *httptest.Server
	secretUp   *httptest.Server
	hidden     *countingListener // in no policy
	events     *fakeEvents
	approver   *fakeApprover
	agentRoots *x509.CertPool // the proxy's CA only
	gotAuth    atomic.Value   // the Authorization secretUp received
	closeUp    atomic.Bool    // secretUp closes every connection
	proxyConns atomic.Int32   // connections the proxy accepted
}

func newE2E(t *testing.T, extra string) *e2e {
	t.Helper()
	e := &e2e{events: &fakeEvents{}, approver: &fakeApprover{}}
	e.tunnelUp = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "hola")
	}))
	t.Cleanup(e.tunnelUp.Close)
	// secretUp answers with the token it got, as a careless API would.
	e.secretUp = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.gotAuth.Store(r.Header.Get("Authorization"))
		if e.closeUp.Load() {
			w.Header().Set("Connection", "close")
		}
		if r.Header.Get("Authorization") != "Bearer "+tokenValue {
			http.Error(w, "bad token", http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"you":"`+tokenValue+`"}`)
	}))
	t.Cleanup(e.secretUp.Close)
	e.hidden = newCountingListener(t)

	upstreamCA := x509.NewCertPool()
	upstreamCA.AddCert(e.secretUp.Certificate())
	src := strings.NewReplacer(
		"SECRET_UP", e.secretUp.Listener.Addr().String(),
		"TUNNEL_UP", e.tunnelUp.Listener.Addr().String(),
	).Replace(e2ePolicy + extra)
	p, err := policy.Parse([]byte(src))
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}
	srv, err := New(Config{
		Policy: p, Token: testToken, Events: e.events,
		Secrets: testVault(), Redactor: testRedactor(t), Approver: e.approver,
		UpstreamRoots: upstreamCA,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ps := httptest.NewUnstartedServer(srv)
	ps.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			e.proxyConns.Add(1)
		}
	}
	ps.Start()
	t.Cleanup(ps.Close)
	e.proxyAddr = ps.Listener.Addr().String()

	e.agentRoots = x509.NewCertPool()
	if !e.agentRoots.AppendCertsFromPEM(srv.CACert()) {
		t.Fatal("CACert is not a PEM certificate")
	}
	return e
}

// countingListener accepts connections, counts them and closes them.
type countingListener struct {
	net.Listener
	n atomic.Int32
}

func newCountingListener(t *testing.T) *countingListener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	c := &countingListener{Listener: l}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			c.n.Add(1)
			conn.Close()
		}
	}()
	return c
}

func (c *countingListener) port() string {
	_, p, _ := net.SplitHostPort(c.Addr().String())
	return p
}

// The whole way of a secret: the agent writes the reference, the human
// says yes, the upstream gets the value and the agent gets it back
// redacted. The second request goes on the same connection to the proxy;
// when the upstream closed its side, the proxy dials it again.
func TestE2ESecret(t *testing.T) {
	for _, closeUp := range []bool{false, true} {
		t.Run(fmt.Sprintf("upstream closes %v", closeUp), func(t *testing.T) {
			e := newE2E(t, "")
			e.closeUp.Store(closeUp)
			e.approver.answers = []Answer{AnswerSession}
			c := clientVia(t, e.proxyAddr, e.agentRoots)
			up := "https://" + e.secretUp.Listener.Addr().String()
			for i := range 2 {
				req, err := http.NewRequest(http.MethodGet, up+"/v1/me", nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer "+tokenRefText)
				resp, err := c.Do(req)
				if err != nil {
					t.Fatalf("GET %d: %v", i, err)
				}
				b, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					t.Fatalf("read body: %v", err)
				}
				if got, _ := e.gotAuth.Load().(string); got != "Bearer "+tokenValue {
					t.Errorf("upstream got Authorization %q, want the value", got)
				}
				if resp.StatusCode != http.StatusOK || string(b) != `{"you":"[BITGOTE:REDACTED]"}` {
					t.Errorf("GET %d: agent got %d %q, want 200 and the value redacted", i, resp.StatusCode, b)
				}
			}
			if n := e.proxyConns.Load(); n != 1 {
				t.Errorf("agent opened %d connections to the proxy, want 1", n)
			}
			checkNoToken(t, e.events.got())
			if got := len(e.approver.prompts); got != 1 {
				t.Errorf("human asked %d times, want 1", got)
			}
		})
	}
}

// A listed host goes through a tunnel the proxy doesn't open: the agent
// has to trust the upstream itself.
func TestE2ETunnel(t *testing.T) {
	e := newE2E(t, "")
	roots := x509.NewCertPool()
	roots.AddCert(e.tunnelUp.Certificate())
	if got := get(t, clientVia(t, e.proxyAddr, roots), e.tunnelUp.URL); got != "hola" {
		t.Errorf("body = %q, want hola", got)
	}
	want := []Event{{Kind: EventTunnel, Host: e.tunnelUp.Listener.Addr().String()}}
	if got := e.events.got(); !slices.Equal(got, want) {
		t.Errorf("events = %+v, want %+v", got, want)
	}
}

// Ways out the proxy has to close, with the real resolver and dialer.
// hidden listens on loopback and is in no policy: it must never see a
// connection.
func TestE2EEgress(t *testing.T) {
	tests := []struct {
		name     string
		extra    string // appended to e2ePolicy
		target   string // HIDDEN is hidden's port
		answers  []Answer
		want     int
		wantAsks int
		wantErr  error
	}{
		{name: "not in policy", target: "evil.invalid:443",
			want: http.StatusForbidden, wantErr: policy.ErrHostNotAllowed},
		{name: "unlisted loopback literal", target: "127.0.0.1:HIDDEN",
			want: http.StatusForbidden, wantErr: policy.ErrHostNotAllowed},
		{name: "ask, no", extra: "  default: ask\n", target: "evil.invalid:443",
			want: http.StatusForbidden, wantAsks: 1, wantErr: ErrHostNotApproved},
		{name: "ask, approved loopback literal", extra: "  default: ask\n", target: "127.0.0.1:HIDDEN",
			answers: []Answer{AnswerOnce}, want: http.StatusForbidden, wantAsks: 1, wantErr: ErrBlockedAddr},
		{name: "ask, approved name of loopback", extra: "  default: ask\n", target: "localhost:HIDDEN",
			answers: []Answer{AnswerOnce}, want: http.StatusForbidden, wantAsks: 1, wantErr: ErrBlockedAddr},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newE2E(t, tt.extra)
			e.approver.answers = tt.answers
			target := strings.ReplaceAll(tt.target, "HIDDEN", e.hidden.port())
			resp, _ := sendTo(t, e.proxyAddr, connectReq(target, goodAuth))
			resp.Body.Close()
			if resp.StatusCode != tt.want {
				t.Errorf("status = %d, want %d", resp.StatusCode, tt.want)
			}
			if got := len(e.approver.gotHosts()); got != tt.wantAsks {
				t.Errorf("human asked %d times, want %d", got, tt.wantAsks)
			}
			if n := e.hidden.n.Load(); n != 0 {
				t.Errorf("hidden got %d connections", n)
			}
			events := e.events.got()
			checkNoToken(t, events)
			if len(events) == 0 || !strings.Contains(events[len(events)-1].Reason, tt.wantErr.Error()) {
				t.Errorf("events = %+v, want the last to be %q", events, tt.wantErr)
			}
		})
	}
}
