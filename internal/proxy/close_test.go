package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Close stops what is in flight: a question waiting for the human is
// withdrawn, and the connections the HTTP server handed over (tunnels,
// intercepted ones, imports) are closed. http.Server.Close reaches none of
// them, so without this a proxy told to stop would go on serving.
func TestCloseStopsWhatIsInFlight(t *testing.T) {
	tests := []struct {
		name   string
		policy string
		// start leaves a connection with something pending in the proxy:
		// a question when hold is set, an open connection otherwise.
		start func(t *testing.T, h *harness) net.Conn
		hold  bool
		// asked is the approval event Close has to withdraw.
		asked Event
	}{
		{name: "host question", policy: askPolicy, hold: true,
			start: func(t *testing.T, h *harness) net.Conn {
				return rawConnect(t, h, "ask.secret.com:443")
			},
			asked: Event{Kind: EventApproval, Host: "ask.secret.com", Reason: "no: context canceled"}},
		{name: "secret question", policy: testPolicy, hold: true,
			start: func(t *testing.T, h *harness) net.Conn {
				c := interceptConn(t, h, "api.secret.com")
				write(t, c, "GET /v1/me HTTP/1.1\r\nHost: api.secret.com\r\nX-Api-Key: {{bitgote:demo/prod/ALWAYS}}\r\n\r\n")
				return c
			},
			asked: Event{Kind: EventApproval, Host: "api.secret.com", Ref: "demo/prod/ALWAYS",
				Method: "GET", Path: "/v1/me", Reason: "no: context canceled"}},
		{name: "import question", policy: importPolicy, hold: true,
			start: func(t *testing.T, h *harness) net.Conn {
				c := interceptConn(t, h, importHost)
				write(t, c, "POST /import/rw HTTP/1.1\r\nHost: bitgote.invalid\r\nContent-Length: 0\r\n\r\n")
				return c
			},
			asked: Event{Kind: EventApproval, Host: railwayHost, Path: "/import/rw", Ref: "demo/prod/TOKEN",
				Reason: "no: context canceled"}},
		{name: "tunnel", policy: testPolicy,
			start: func(t *testing.T, h *harness) net.Conn {
				resp, c := h.send(t, connectReq("example.com:443", goodAuth))
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("connect = %d", resp.StatusCode)
				}
				// The upstream's own certificate: the tunnel doesn't open TLS.
				tc := tls.Client(c, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true})
				if err := tc.Handshake(); err != nil {
					t.Fatalf("handshake through the tunnel: %v", err)
				}
				return tc
			}},
		{name: "intercepted connection", policy: testPolicy,
			start: func(t *testing.T, h *harness) net.Conn {
				c := interceptConn(t, h, "api.secret.com")
				write(t, c, "GET /public/x HTTP/1.1\r\nHost: api.secret.com\r\n\r\n")
				resp, err := http.ReadResponse(bufio.NewReader(c), nil)
				if err != nil {
					t.Fatalf("read response: %v", err)
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d", resp.StatusCode)
				}
				return c // idle, kept alive
			}},
		{name: "import connection", policy: importPolicy,
			start: func(t *testing.T, h *harness) net.Conn {
				return interceptConn(t, h, importHost)
			}},
	}
	for _, tt := range tests {
		for _, late := range []bool{false, true} {
			if late && !tt.hold {
				continue
			}
			name := tt.name
			if late {
				name += ", yes as it closes"
			}
			t.Run(name, func(t *testing.T) {
				h := newHarness(t, tt.policy)
				if tt.hold {
					h.approver.hold = make(chan struct{})
					h.approver.late = late
				}
				c := tt.start(t, h)
				if tt.hold {
					select {
					case <-h.approver.hold:
					case <-time.After(5 * time.Second):
						t.Fatal("the human was never asked")
					}
				}

				closeQuickly(t, h.srv)
				// Something arrives (the refusal) or the connection closes, well
				// before any of the proxy's own timeouts.
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				if _, err := c.Read(make([]byte, 1)); errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal("the connection is still open after Close")
				}
				// Already there, not on its way: Close waits for it, so the
				// audit log closed right after has it.
				if tt.hold && !slices.Contains(h.events.got(), tt.asked) {
					t.Errorf("events after Close = %+v, want %+v", h.events.got(), tt.asked)
				}
				checkNoToken(t, h.events.got())
			})
		}
	}
}

// A connection the proxy takes over after Close is closed at once.
func TestCloseRefusesNewConnections(t *testing.T) {
	h := newHarness(t, testPolicy)
	closeQuickly(t, h.srv)
	closeQuickly(t, h.srv) // a second Close does nothing more
	c := rawConnect(t, h, "example.com:443")
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(c)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("a tunnel opened after Close")
	}
	if strings.Contains(string(b), "200") {
		t.Errorf("answered %q after Close", b)
	}
	if len(h.net.got()) != 0 {
		t.Errorf("dialed %v after Close", h.net.got())
	}
	// Refused on purpose, not because a dial happened to fail.
	waitEvent(t, h, Event{Kind: EventDenied, Reason: ErrClosed.Error()})

	// And a connection already taken over when Close runs.
	a, b2 := net.Pipe()
	defer b2.Close()
	if h.srv.track(a) {
		t.Error("track kept a connection after Close")
	}
	if _, err := a.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("write after a refused track = %v, want it closed", err)
	}
}

// Close running between the dial and the takeover: the upstream already
// connected is closed too, and the client gets nothing.
func TestCloseDuringDialClosesUpstream(t *testing.T) {
	h := newHarness(t, testPolicy)
	far := make(chan net.Conn, 1)
	h.srv.dial.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		near, f := net.Pipe()
		far <- f
		go h.srv.Close()
		// Close waits for this request: wait for it to start, not to end.
		for h.srv.ctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
		for {
			h.srv.connMu.Lock()
			closed := h.srv.conns == nil
			h.srv.connMu.Unlock()
			if closed {
				return near, nil
			}
			time.Sleep(time.Millisecond)
		}
	}
	c := rawConnect(t, h, "example.com:443")
	f := <-far
	_ = f.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := f.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("upstream read = %v, want it closed", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if b, err := io.ReadAll(c); errors.Is(err, os.ErrDeadlineExceeded) || len(b) != 0 {
		t.Errorf("client got %q, %v; want it closed with nothing", b, err)
	}
	waitEvent(t, h, Event{Kind: EventDenied, Host: "example.com", Reason: ErrClosed.Error()})
}

// The requests of a taken connection derive from the proxy's context: once
// it's done, so is theirs, even with the connection still open.
func TestServeTLSRequestsDeriveFromCtx(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	server, client := net.Pipe()
	defer client.Close()
	got := make(chan error, 1)
	go serveTLS(ctx, server, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Context().Err()
	}))
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	write(t, client, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if _, err := http.ReadResponse(bufio.NewReader(client), nil); err != nil {
		t.Fatalf("read response: %v", err)
	}
	if err := <-got; !errors.Is(err, context.Canceled) {
		t.Errorf("request context = %v, want canceled", err)
	}
}

// rawConnect sends a CONNECT and returns the connection without waiting
// for an answer.
func rawConnect(t *testing.T, h *harness, target string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", h.proxy.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	write(t, c, connectReq(target, goodAuth))
	return c
}

// interceptConn opens an intercepted connection to host, trusting the
// proxy's CA.
func interceptConn(t *testing.T, h *harness, host string) net.Conn {
	t.Helper()
	resp, c := h.send(t, connectReq(host+":443", goodAuth))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("connect = %d", resp.StatusCode)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(h.srv.CACert())
	tc := tls.Client(c, &tls.Config{ServerName: host, RootCAs: roots, NextProtos: []string{"http/1.1"}})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake with the proxy: %v", err)
	}
	return tc
}

func write(t *testing.T, c net.Conn, s string) {
	t.Helper()
	if _, err := io.WriteString(c, s); err != nil {
		t.Fatalf("write: %v", err)
	}
}

// closeQuickly closes srv, which has to be done well before closeWait:
// nothing it stopped should take that long.
func closeQuickly(t *testing.T, srv *Server) {
	t.Helper()
	start := time.Now()
	srv.Close()
	if d := time.Since(start); d > closeWait/2 {
		t.Errorf("Close took %v", d)
	}
}

func waitEvent(t *testing.T, h *harness, want Event) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !slices.Contains(h.events.got(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("events = %+v, want %+v", h.events.got(), want)
		}
		time.Sleep(time.Millisecond)
	}
}
