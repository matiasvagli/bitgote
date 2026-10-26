package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/matiasvagli/bitgote/internal/secret"
)

// upstream sends the requests of one intercepted connection to its host.
// The first request uses the connection the CONNECT opened; later ones dial
// again, through the same address checks. listed is passed to the dialer.
type upstream struct {
	t     *http.Transport
	mu    sync.Mutex
	first net.Conn
}

func (s *Server) newUpstream(host string, first net.Conn, listed bool) *upstream {
	u := &upstream{first: first}
	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	u.t = &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if c := u.take(); c != nil {
				return c, nil
			}
			return s.dial.DialContext(ctx, host, listed)
		},
		TLSClientConfig:     &tls.Config{RootCAs: s.upstreamRoots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: dialTimeout,
		DisableCompression:  true,
		IdleConnTimeout:     idleTimeout,
		Protocols:           protos,
	}
	return u
}

func (u *upstream) take() net.Conn {
	u.mu.Lock()
	defer u.mu.Unlock()
	c := u.first
	u.first = nil
	return c
}

func (u *upstream) close() {
	u.t.CloseIdleConnections()
	if c := u.take(); c != nil {
		c.Close()
	}
}

// upstreamTimeout caps the upstream's whole answer, headers and body.
const upstreamTimeout = 2 * time.Minute

// forward sends out and answers the agent with the response, values
// redacted. The whole body is read first: what can't be checked doesn't
// get through. The upstream has s.upstreamTimeout, counted from here, once
// the human answered.
func (s *Server) forward(w http.ResponseWriter, u *upstream, out *http.Request, host string) {
	ctx, cancel := context.WithTimeout(out.Context(), s.upstreamTimeout)
	defer cancel()
	resp, err := u.t.RoundTrip(out.WithContext(ctx))
	if err != nil {
		s.fail(w, host, upstreamErr(ctx, err))
		return
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode < 200:
		s.fail(w, host, withStatus(http.StatusBadGateway, fmt.Errorf("%w: status %d", ErrUpstream, resp.StatusCode)))
		return
	case compressed(resp.Header):
		s.fail(w, host, withStatus(http.StatusBadGateway, ErrCompressed))
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(s.maxBody)+1))
	if err != nil {
		s.fail(w, host, upstreamErr(ctx, fmt.Errorf("read body: %w", err)))
		return
	}
	if len(body) > s.maxBody {
		body = []byte(secret.Placeholder)
	} else {
		body = s.redactor.Redact(body)
	}

	dropHop(resp.Header)
	resp.Header.Del("Content-Length")
	dst := w.Header()
	for name, vs := range resp.Header {
		// Names are canonicalized on the way in, so a value in one only
		// shows up ignoring case.
		if s.redactor.ContainsFold([]byte(name)) {
			continue
		}
		for _, v := range vs {
			dst[name] = append(dst[name], string(s.redactor.Redact([]byte(v))))
		}
	}
	if _, ok := dst["Content-Type"]; !ok {
		dst["Content-Type"] = nil // no sniffing
	}
	withBody := out.Method != http.MethodHead && bodyAllowed(resp.StatusCode)
	if withBody {
		dst.Set("Content-Length", strconv.Itoa(len(body)))
	}
	s.events.Record(Event{Kind: EventRequest, Host: host, Method: out.Method, Path: out.URL.Opaque, Status: resp.StatusCode})
	w.WriteHeader(resp.StatusCode)
	if withBody {
		_, _ = w.Write(body)
	}
}

// upstreamErr is err as the agent gets it: ErrUpstreamSlow once ctx's time
// ran out.
func upstreamErr(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return withStatus(http.StatusGatewayTimeout, ErrUpstreamSlow)
	}
	return withStatus(http.StatusBadGateway, fmt.Errorf("%w: %v", ErrUpstream, err))
}

// compressed says if any Content-Encoding is not identity.
func compressed(h http.Header) bool {
	for _, v := range h.Values("Content-Encoding") {
		for _, e := range strings.Split(v, ",") {
			if e = strings.TrimSpace(e); e != "" && !strings.EqualFold(e, "identity") {
				return true
			}
		}
	}
	return false
}

func bodyAllowed(status int) bool {
	return status != http.StatusNoContent && status != http.StatusNotModified
}
