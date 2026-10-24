package proxy

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Without a certificate for the host there is no interception.
func TestInterceptLeafFails(t *testing.T) {
	h := newHarness(t, testPolicy)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	h.srv.ca.key = other // signatures no longer match the CA's certificate
	resp, _ := h.send(t, connectReq("api.secret.com:443", goodAuth))
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", resp.StatusCode)
	}
	if e := lastEvent(t, h); e.Kind != EventDenied || e.Host != "api.secret.com" {
		t.Errorf("event = %+v", e)
	}
	if got := h.net.got(); len(got) != 0 {
		t.Errorf("dials = %v, want none", got)
	}
}

// pipeConn sends the CONNECT in the same write as the client's first bytes,
// and skips the proxy's answer before handing reads to TLS.
type pipeConn struct {
	net.Conn
	connect string
	br      *bufio.Reader
	status  int
}

func (c *pipeConn) Write(b []byte) (int, error) {
	if c.connect != "" {
		all := append([]byte(c.connect), b...)
		c.connect = ""
		if _, err := c.Conn.Write(all); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func (c *pipeConn) Read(b []byte) (int, error) {
	if c.status == 0 {
		resp, err := http.ReadResponse(c.br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			return 0, err
		}
		c.status = resp.StatusCode
	}
	return c.br.Read(b)
}

// A client that doesn't wait for the 200 before its hello still gets in.
func TestInterceptPipelined(t *testing.T) {
	h := newHarness(t, testPolicy)
	c, err := net.Dial("tcp", h.proxy.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	pc := &pipeConn{Conn: c, connect: connectReq("api.secret.com:443", goodAuth), br: bufio.NewReader(c)}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(h.srv.CACert())
	tc := tls.Client(pc, &tls.Config{ServerName: "api.secret.com", RootCAs: roots})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake: %v (CONNECT status %d)", err, pc.status)
	}
	a := &agentConn{tc: tc, br: bufio.NewReader(tc)}
	if resp, body := a.do(t, rawReq("GET", "/public/x", "")); resp.StatusCode != http.StatusOK || body != "hola" {
		t.Fatalf("response = %d %q, want 200 hola", resp.StatusCode, body)
	}
}

// HTTP/2 with prior knowledge doesn't get past the TLS either.
func TestInterceptNoH2C(t *testing.T) {
	h := newHarness(t, testPolicy)
	a := dialAgent(t, h)
	if _, err := io.WriteString(a.tc, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	b, _ := io.ReadAll(a.tc)
	if len(b) > 0 && !strings.HasPrefix(string(b), "HTTP/1.1 ") {
		t.Errorf("proxy answered %q, want HTTP/1.1 or nothing", b)
	}
	if n := h.hits.Load(); n != 0 {
		t.Errorf("upstream hits = %d, want 0", n)
	}
}

// countCache counts the sessions the server hands out.
type countCache struct {
	tls.ClientSessionCache
	puts atomic.Int32
}

func (c *countCache) Put(key string, cs *tls.ClientSessionState) {
	if cs != nil {
		c.puts.Add(1)
	}
	c.ClientSessionCache.Put(key, cs)
}

// No session outlives its connection: the proxy hands out no tickets, so
// every connection goes through the hello check.
func TestInterceptNoResumption(t *testing.T) {
	h := newHarness(t, testPolicy)
	cache := &countCache{ClientSessionCache: tls.NewLRUClientSessionCache(4)}
	for i := range 2 {
		tc, _, err := h.handshake(t, &tls.Config{ServerName: "api.secret.com", ClientSessionCache: cache})
		if err != nil {
			t.Fatalf("handshake %d: %v", i, err)
		}
		// TLS 1.3 tickets come after the handshake; a request reads them.
		a := &agentConn{tc: tc, br: bufio.NewReader(tc)}
		a.do(t, rawReq("GET", "/public/x", ""))
		if tc.ConnectionState().DidResume {
			t.Fatalf("connection %d resumed a session", i)
		}
	}
	if n := cache.puts.Load(); n != 0 {
		t.Errorf("the proxy handed out %d session tickets", n)
	}
}
