package proxy

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	headerTimeout = 30 * time.Second
	bodyTimeout   = 30 * time.Second
	idleTimeout   = 2 * time.Minute
)

// intercept answers the CONNECT, opens the client's TLS with a certificate
// from the proxy's CA and checks every request before it goes to host.
func (s *Server) intercept(w http.ResponseWriter, r *http.Request, host string) {
	leaf, err := s.ca.leaf(host)
	if err != nil {
		s.deny(w, host, http.StatusInternalServerError, err)
		return
	}
	up, conn, brw, ok := s.open(w, r, host, true)
	if !ok {
		return
	}
	defer s.untrack(conn)
	tc, err := s.handshake(conn, brw.Reader, host, leaf)
	if err != nil {
		s.events.Record(Event{Kind: EventDenied, Host: host, Reason: err.Error()})
		conn.Close()
		up.Close()
		return
	}
	s.events.Record(Event{Kind: EventIntercept, Host: host})
	u := s.newUpstream(host, up, true)
	defer u.close()
	serveTLS(s.ctx, tc, &interceptor{s: s, host: host, up: u})
}

// serveTLS serves the requests of one client connection, HTTP/1 only, and
// returns when it closes. The requests' contexts derive from ctx.
func serveTLS(ctx context.Context, tc net.Conn, h http.Handler) {
	srv := &http.Server{
		Handler:           h,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: headerTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          log.New(io.Discard, "", 0),
		Protocols:         new(http.Protocols),
	}
	srv.Protocols.SetHTTP1(true)
	_ = srv.Serve(newOneConnListener(tc))
}

// handshake answers the CONNECT and runs the TLS handshake as host. The
// hello goes through the same checks as a tunnel's, and has to arrive
// within s.helloTimeout. Errors never carry what the client sent: the TLS
// errors repeat its protocols.
func (s *Server) handshake(conn net.Conn, r io.Reader, host string, leaf *tls.Certificate) (*tls.Conn, error) {
	if _, err := io.WriteString(conn, connectOK); err != nil {
		return nil, ErrHandshake
	}
	var helloErr error
	cfg := &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if helloErr = checkHello(h, host); helloErr != nil {
			return nil, helloErr
		}
		return &tls.Config{
			Certificates: []tls.Certificate{*leaf},
			NextProtos:   []string{"http/1.1"},
			MinVersion:   tls.VersionTLS12,
			// No tickets: a session never outlives its connection.
			SessionTicketsDisabled: true,
		}, nil
	}}
	if err := conn.SetDeadline(time.Now().Add(s.helloTimeout)); err != nil {
		return nil, ErrHandshake
	}
	tc := tls.Server(readerConn{Conn: conn, r: r}, cfg)
	if err := tc.Handshake(); err != nil {
		if helloErr != nil {
			return nil, helloErr
		}
		return nil, ErrHandshake
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, ErrHandshake
	}
	return tc, nil
}

// readerConn reads through r, which may hold bytes already read from Conn.
type readerConn struct {
	net.Conn
	r io.Reader
}

func (c readerConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// oneConnListener hands its connection to http.Server once, then blocks
// until the server closes it, so Serve returns when the connection ends.
type oneConnListener struct {
	conn *closeNotify
	once sync.Once
}

func newOneConnListener(c net.Conn) *oneConnListener {
	return &oneConnListener{conn: &closeNotify{Conn: c, done: make(chan struct{})}}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c != nil {
		return c, nil
	}
	<-l.conn.done
	return nil, net.ErrClosed
}

// Close does nothing: the connection closes itself.
func (l *oneConnListener) Close() error { return nil }

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

type closeNotify struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *closeNotify) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}
