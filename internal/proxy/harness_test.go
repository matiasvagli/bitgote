package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/redact"
	"github.com/matiasvagli/bitgote/internal/secret"
)

const testToken = "TESTTOKEN234567ABCDEFGHIJK"

// testPolicy lists example.com, a name that resolves to loopback and the
// upstream test server by its IP literal. api.secret.com has secrets, so
// it is intercepted. GONE is in the policy but not in the vault.
const testPolicy = `version: 1
project: demo
secrets:
  demo/prod/TOKEN:
    allow:
      - host: api.secret.com
        in: header:Authorization
      - host: api.secret.com
        method: POST
        path: /v1/login
        in: body
  demo/prod/ALWAYS:
    approval: always
    allow:
      - host: api.secret.com
        in: header:X-Api-Key
  demo/prod/MULTILINE:
    allow:
      - host: api.secret.com
        in: header:X-Multi
  demo/prod/GONE:
    allow:
      - host: api.secret.com
        in: header:X-Gone
network:
  allow:
    - host: example.com
    - host: rebind.example.com
    - host: api.secret.com
      method: GET
      path: /public/*
    - host: UPSTREAM
`

// askPolicy asks about hosts outside the policy, such as ask.secret.com
// and rebind.example.net, which resolves to loopback.
const askPolicy = testPolicy + "  default: ask\n"

// The vault's values. They must never show up anywhere but upstream.
const (
	tokenValue  = "tok-SECRET-1234567"
	alwaysValue = "key-ALWAYS-7654321"
	multiValue  = "line-one\nline-two"
)

var (
	tokenRef  = secret.Ref{Project: "demo", Env: "prod", Name: "TOKEN"}
	alwaysRef = secret.Ref{Project: "demo", Env: "prod", Name: "ALWAYS"}
)

// fakeEvents keeps what is recorded. It stays healthy until down is called
// or until it records an event of kind breakOn, like a log that fails on a
// write.
type fakeEvents struct {
	mu      sync.Mutex
	events  []Event
	broken  bool
	breakOn EventKind
}

func (f *fakeEvents) Record(e Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, e)
	if f.breakOn != "" && e.Kind == f.breakOn {
		f.broken = true
	}
}

func (f *fakeEvents) Healthy() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.broken
}

func (f *fakeEvents) down() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.broken = true
}

func (f *fakeEvents) got() []Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.events)
}

// fakeVault holds values by reference.
type fakeVault map[secret.Ref]string

func (f fakeVault) Get(r secret.Ref) (secret.Secret, error) {
	s, ok := f[r]
	if !ok {
		return secret.Secret{}, errors.New("secret not found")
	}
	v, err := secret.NewValue([]byte(s))
	if err != nil {
		return secret.Secret{}, err
	}
	return secret.New(r, v, secret.OriginSet, time.Now())
}

// AddNew keeps the refs it already has, like the vault.
func (f fakeVault) AddNew(ss []secret.Secret) ([]secret.Ref, error) {
	var kept []secret.Ref
	for _, s := range ss {
		if _, ok := f[s.Ref]; ok {
			kept = append(kept, s.Ref)
			continue
		}
		f[s.Ref] = string(s.Value.Reveal())
	}
	return kept, nil
}

func testVault() fakeVault {
	return fakeVault{
		tokenRef:  tokenValue,
		alwaysRef: alwaysValue,
		{Project: "demo", Env: "prod", Name: "MULTILINE"}: multiValue,
	}
}

func testRedactor(t *testing.T) *redact.Redactor {
	t.Helper()
	r, err := redact.New([][]byte{[]byte(tokenValue), []byte(alwaysValue), []byte(multiValue)})
	if err != nil {
		t.Fatalf("redact.New: %v", err)
	}
	return r
}

// seen is a request as the upstream got it.
type seen struct {
	Method, URI, Host string
	Header            http.Header
	Body              string
	Length            int64
	TE                []string
}

// harness runs the proxy in front of an upstream TLS server. Every dial
// reaches the upstream, whatever address the proxy asked for. The upstream
// shows its own CA's certificate to names under secret.com and to the
// providers' hosts.
type harness struct {
	srv      *Server
	proxy    *httptest.Server
	upstream *httptest.Server
	hits     atomic.Int32
	res      *fakeResolver
	net      *fakeNet
	events   *fakeEvents
	approver *fakeApprover
	vault    fakeVault

	mu      sync.Mutex
	seen    []seen
	respond http.HandlerFunc // nil writes "hola"
}

func newHarness(t *testing.T, src string) *harness {
	t.Helper()
	h := &harness{events: &fakeEvents{}, approver: &fakeApprover{}, vault: testVault()}
	upCA, err := newCA(time.Now())
	if err != nil {
		t.Fatalf("newCA: %v", err)
	}
	h.upstream = httptest.NewUnstartedServer(http.HandlerFunc(h.serveUpstream))
	h.upstream.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if !strings.HasSuffix(hello.ServerName, "secret.com") && !isProviderHost(hello.ServerName) {
			return nil, nil
		}
		return upCA.leaf(hello.ServerName)
	}}
	h.upstream.StartTLS()
	t.Cleanup(h.upstream.Close)
	up := h.upstream.Listener.Addr().String()

	p, err := policy.Parse([]byte(strings.ReplaceAll(src, "UPSTREAM", up)))
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(upCA.cert)
	h.srv, err = New(Config{
		Policy: p, Token: testToken, Events: h.events,
		Secrets: h.vault, Redactor: testRedactor(t), Approver: h.approver,
		UpstreamRoots: roots,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h.res = &fakeResolver{addrs: map[string][]netip.Addr{
		"example.com":        addrs("93.184.215.14"),
		"rebind.example.com": addrs("127.0.0.1"),
		"api.secret.com":     addrs("93.184.215.15"),
		"ask.secret.com":     addrs("93.184.215.16"),
		"rebind.example.net": addrs("127.0.0.1"),
		railwayHost:          addrs("93.184.215.20"),
		vercelHost:           addrs("93.184.215.21"),
	}}
	h.net = &fakeNet{to: up}
	h.srv.dial = &dialer{resolver: h.res, dial: h.net.dial}
	h.proxy = httptest.NewServer(h.srv)
	t.Cleanup(h.proxy.Close)
	return h
}

func (h *harness) serveUpstream(w http.ResponseWriter, r *http.Request) {
	h.hits.Add(1)
	b, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	h.seen = append(h.seen, seen{Method: r.Method, URI: r.RequestURI, Host: r.Host, Header: r.Header.Clone(), Body: string(b),
		Length: r.ContentLength, TE: r.TransferEncoding})
	respond := h.respond
	h.mu.Unlock()
	if respond != nil {
		respond(w, r)
		return
	}
	_, _ = io.WriteString(w, "hola")
}

func (h *harness) setRespond(f http.HandlerFunc) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.respond = f
}

func (h *harness) gotSeen() []seen {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.seen)
}

// bufConn reads through the reader that parsed the proxy's response.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// send writes a raw request to the proxy and reads its response.
func (h *harness) send(t *testing.T, raw string) (*http.Response, net.Conn) {
	t.Helper()
	return sendTo(t, h.proxy.Listener.Addr().String(), raw)
}

func sendTo(t *testing.T, proxyAddr, raw string) (*http.Response, net.Conn) {
	t.Helper()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatalf("write: %v", err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, bufConn{Conn: c, r: br}
}

func connectReq(target string, auth ...string) string {
	s := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	for _, a := range auth {
		s += "Proxy-Authorization: " + a + "\r\n"
	}
	return s + "\r\n"
}

func basic(userpass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(userpass))
}

var goodAuth = basic("bitgote:" + testToken)

// checkNoToken also checks for the vault's values.
func checkNoToken(t *testing.T, events []Event) {
	t.Helper()
	for _, e := range events {
		s := e.Host + e.Reason + e.Method + e.Path + e.Ref
		for _, v := range []string{testToken, tokenValue, alwaysValue, multiValue} {
			if strings.Contains(s, v) {
				t.Errorf("event %+v has the proxy token or a value", e)
			}
		}
	}
}

func lastEvent(t *testing.T, h *harness) Event {
	t.Helper()
	events := h.events.got()
	checkNoToken(t, events)
	if len(events) == 0 {
		t.Fatal("no event recorded")
	}
	return events[len(events)-1]
}

func proxyClient(t *testing.T, h *harness, roots *x509.CertPool) *http.Client {
	t.Helper()
	return clientVia(t, h.proxy.Listener.Addr().String(), roots)
}

func clientVia(t *testing.T, proxyAddr string, roots *x509.CertPool) *http.Client {
	t.Helper()
	proxyURL := &url.URL{Scheme: "http", User: url.UserPassword("bitgote", testToken), Host: proxyAddr}
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: roots}}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{
		Transport:     tr,
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// upstreamClient trusts the upstream: it goes through tunnels.
func upstreamClient(t *testing.T, h *harness) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(h.upstream.Certificate())
	return proxyClient(t, h, roots)
}

// agentClient trusts the proxy's CA: it goes through interception.
func agentClient(t *testing.T, h *harness) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(h.srv.CACert()) {
		t.Fatal("CACert is not a PEM certificate")
	}
	return proxyClient(t, h, roots)
}

func get(t *testing.T, c *http.Client, u string) string {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}
