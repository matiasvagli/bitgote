package proxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/matiasvagli/bitgote/internal/policy"
)

const connectOK = "HTTP/1.1 200 Connection established\r\n\r\n"

// connect handles a CONNECT the token already authorized.
func (s *Server) connect(w http.ResponseWriter, r *http.Request) {
	host, route, err := s.policy.Route(r.URL.Host)
	if host == importHost {
		s.importConn(w)
		return
	}
	switch route {
	case policy.RouteDeny:
		s.deny(w, host, http.StatusForbidden, err)
	case policy.RouteTunnel:
		s.tunnel(w, r, host, true)
	case policy.RouteIntercept:
		s.intercept(w, r, host)
	case policy.RouteAsk:
		// Before the lookup: looking up a name can already carry data
		// out. A yes doesn't lift the block on private addresses.
		if err := s.approvals.approveHost(r.Context(), host); err != nil {
			s.deny(w, host, http.StatusForbidden, err)
			return
		}
		s.tunnel(w, r, host, false)
	default:
		s.deny(w, host, http.StatusForbidden, policy.ErrHostNotAllowed)
	}
}

// tunnel connects to host, answers 200 and copies bytes both ways once the
// client's TLS hello names that same host. listed says the policy names
// host, as the dialer wants it.
func (s *Server) tunnel(w http.ResponseWriter, r *http.Request, host string, listed bool) {
	up, conn, brw, ok := s.open(w, r, host, listed)
	if !ok {
		return
	}
	defer s.untrack(conn)
	hello, err := s.readHello(conn, brw.Reader, host)
	if err != nil {
		s.events.Record(Event{Kind: EventDenied, Host: host, Reason: err.Error()})
		conn.Close()
		up.Close()
		return
	}
	s.events.Record(Event{Kind: EventTunnel, Host: host})
	if _, err := up.Write(hello); err != nil {
		conn.Close()
		up.Close()
		return
	}
	splice(conn, brw.Reader, up)
}

// open connects to host and takes over the client's connection, which
// hasn't been answered yet, tracked until the caller untracks it. On
// failure it answers the CONNECT itself, or closes it if the proxy closed.
func (s *Server) open(w http.ResponseWriter, r *http.Request, host string, listed bool) (up, conn net.Conn, brw *bufio.ReadWriter, ok bool) {
	up, err := s.dial.DialContext(r.Context(), host, listed)
	if err != nil {
		s.denyDial(w, host, err)
		return nil, nil, nil, false
	}
	if conn, brw, ok = s.takeOver(w, host); !ok {
		up.Close()
		return nil, nil, nil, false
	}
	return up, conn, brw, true
}

// openLazy is open without the connection to host: it only checks the
// addresses. The caller dials when it has something to send, so a human
// who takes a while to answer doesn't find the connection closed by the
// host for being idle.
func (s *Server) openLazy(w http.ResponseWriter, r *http.Request, host string, listed bool) (conn net.Conn, brw *bufio.ReadWriter, ok bool) {
	if err := s.dial.Check(r.Context(), host, listed); err != nil {
		s.denyDial(w, host, err)
		return nil, nil, false
	}
	return s.takeOver(w, host)
}

// denyDial answers the CONNECT for a host that can't be reached.
func (s *Server) denyDial(w http.ResponseWriter, host string, err error) {
	code := http.StatusBadGateway
	if errors.Is(err, ErrBlockedAddr) {
		code = http.StatusForbidden
	}
	s.deny(w, host, code, err)
}

// takeOver hijacks the client's connection and tracks it.
func (s *Server) takeOver(w http.ResponseWriter, host string) (conn net.Conn, brw *bufio.ReadWriter, ok bool) {
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		s.deny(w, host, http.StatusInternalServerError, err)
		return nil, nil, false
	}
	if !s.track(conn) {
		s.events.Record(Event{Kind: EventDenied, Host: host, Reason: ErrClosed.Error()})
		return nil, nil, false
	}
	return conn, brw, true
}

// readHello answers the CONNECT and reads the client's hello, which has to
// arrive within s.helloTimeout and name host.
func (s *Server) readHello(conn net.Conn, r io.Reader, host string) ([]byte, error) {
	if _, err := io.WriteString(conn, connectOK); err != nil {
		return nil, err
	}
	if err := conn.SetReadDeadline(time.Now().Add(s.helloTimeout)); err != nil {
		return nil, err
	}
	hello, info, err := peekHello(conn, r)
	if err != nil {
		return nil, err
	}
	if err := checkHello(info, host); err != nil {
		return nil, err
	}
	return hello, conn.SetReadDeadline(time.Time{})
}
