package proxy

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/secret"
)

// interceptor checks each request the agent sends inside an intercepted
// connection, puts in the approved values and forwards it to host.
type interceptor struct {
	s    *Server
	host string
	up   *upstream
}

func (i *interceptor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := i.s.readBody(w, r)
	if err != nil {
		i.s.fail(w, i.host, err)
		return
	}
	out, err := i.s.outgoing(r, i.host, body)
	if err != nil {
		i.s.fail(w, i.host, err)
		return
	}
	i.s.forward(w, i.up, out, i.host)
}

// statusError is an error with the status the agent gets for it.
type statusError struct {
	code int
	err  error
}

func (e *statusError) Error() string { return e.err.Error() }
func (e *statusError) Unwrap() error { return e.err }

func withStatus(code int, err error) error { return &statusError{code: code, err: err} }

// readBody reads r's body, which has to arrive within s.bodyTimeout. The
// limit is lifted before anything is asked: the human's time doesn't count.
// Without a body the server is already reading the connection, to notice a
// client gone; left on, the limit would end that read and cancel the
// request.
func (s *Server) readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Now().Add(s.bodyTimeout)); err != nil {
		return nil, withStatus(http.StatusInternalServerError, fmt.Errorf("read request body: %w", err))
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(s.maxBody)+1))
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		return nil, withStatus(http.StatusRequestTimeout, ErrSlowBody)
	case err != nil:
		return nil, withStatus(http.StatusBadRequest, fmt.Errorf("read request body: %w", err))
	case len(body) > s.maxBody:
		return nil, withStatus(http.StatusRequestEntityTooLarge, ErrTooLarge)
	}
	if err := rc.SetReadDeadline(time.Time{}); err != nil {
		return nil, withStatus(http.StatusInternalServerError, fmt.Errorf("read request body: %w", err))
	}
	return body, nil
}

// fail records the rejection and answers it, closing the connection. The
// reason goes through the redactor in case an error ever quotes a value.
func (s *Server) fail(w http.ResponseWriter, host string, err error) {
	code := http.StatusForbidden
	if se := (*statusError)(nil); errors.As(err, &se) {
		code = se.code
	}
	reason := string(s.redactor.Redact([]byte(err.Error())))
	s.events.Record(Event{Kind: EventDenied, Host: host, Reason: reason})
	w.Header().Set("Connection", "close")
	http.Error(w, "bitgote: "+reason, code)
}

// use is a place a reference was found.
type use struct {
	ref secret.Ref
	in  policy.Location
}

// outgoing checks r, whose body is body, and builds the request for host,
// with the values in place of their references. Nothing is asked before the whole request is
// known to be allowed and the values fit where they go.
func (s *Server) outgoing(r *http.Request, host string, body []byte) (*http.Request, error) {
	if !strings.HasPrefix(r.RequestURI, "/") {
		return nil, withStatus(http.StatusBadRequest, ErrRequestTarget)
	}
	path, query, found := strings.Cut(r.RequestURI, "?")
	if h, _, _ := s.policy.Route(r.Host); h != host {
		return nil, withStatus(http.StatusForbidden, ErrHostMismatch)
	}
	if strings.Contains(r.RequestURI, string(refOpen)) {
		return nil, withStatus(http.StatusBadRequest, ErrRefPlace)
	}
	if _, ok := r.Header["Upgrade"]; ok {
		return nil, withStatus(http.StatusNotImplemented, ErrUpgrade)
	}
	hdr := r.Header.Clone()
	dropHop(hdr)
	hdr.Del("Expect")
	hdr.Del("Content-Length")
	uses, refs, err := findUses(hdr, body)
	if err != nil {
		return nil, err
	}
	if len(refs) == 0 {
		if err := s.policy.AllowRequest(host, r.Method, path); err != nil {
			return nil, err
		}
	} else {
		if body, err = s.substitute(r, host, path, hdr, body, uses, refs); err != nil {
			return nil, err
		}
	}
	out := &http.Request{
		Method: r.Method,
		URL: &url.URL{Scheme: "https", Host: host, Opaque: path, RawQuery: query,
			ForceQuery: found && query == ""},
		Host:          host,
		Header:        hdr,
		Body:          http.NoBody,
		ContentLength: int64(len(body)),
	}
	if len(body) > 0 {
		out.Body = &wipeBody{b: body}
	}
	out.Header.Set("Accept-Encoding", "identity")
	if _, ok := out.Header["User-Agent"]; !ok {
		// Without it, the transport would send its own.
		out.Header["User-Agent"] = []string{""}
	}
	return out.WithContext(r.Context()), nil
}

// findUses returns where each reference is, without repeats, and the
// references in the order they first show up: header values by name, then
// the body.
func findUses(hdr http.Header, body []byte) ([]use, []secret.Ref, error) {
	var uses []use
	var refs []secret.Ref
	add := func(b []byte, in policy.Location) error {
		found, err := FindRefs(b)
		if err != nil {
			return withStatus(http.StatusBadRequest, err)
		}
		for _, ref := range found {
			if u := (use{ref, in}); !slices.Contains(uses, u) {
				uses = append(uses, u)
			}
			if !slices.Contains(refs, ref) {
				refs = append(refs, ref)
			}
		}
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(hdr)) {
		for _, v := range hdr[name] {
			if err := add([]byte(v), policy.Location{Kind: policy.InHeader, Header: name}); err != nil {
				return nil, nil, err
			}
		}
	}
	if err := add(body, policy.Location{Kind: policy.InBody}); err != nil {
		return nil, nil, err
	}
	return uses, refs, nil
}

// substitute authorizes every use, puts the values in hdr and returns the
// body with its values, then asks the human for each reference. The
// values are wiped on the way out; the body only once it is sent.
func (s *Server) substitute(r *http.Request, host, path string, hdr http.Header, body []byte, uses []use, refs []secret.Ref) (_ []byte, err error) {
	// Before revealing anything or asking the human about a send that can't
	// be recorded. The check that closes the window is the last one.
	if !s.events.Healthy() {
		return nil, withStatus(http.StatusServiceUnavailable, ErrAuditDown)
	}
	how := make(map[secret.Ref]policy.Approval)
	for _, u := range uses {
		a, err := s.policy.Authorize(u.ref, policy.Use{Host: host, Method: r.Method, Path: path, In: u.in})
		if err != nil {
			return nil, err
		}
		if how[u.ref] != policy.ApprovalAlways {
			how[u.ref] = a
		}
	}
	values := make(map[secret.Ref][]byte, len(refs))
	defer func() {
		for _, v := range values {
			clear(v)
		}
	}()
	for _, ref := range refs {
		sec, err := s.secrets.Get(ref)
		if err != nil {
			return nil, fmt.Errorf("%w: %s", ErrNoValue, ref)
		}
		values[ref] = sec.Value.Reveal()
	}
	out := body
	defer func() {
		if err != nil {
			clear(out)
		}
	}()
	if slices.ContainsFunc(uses, func(u use) bool { return u.in.Kind == policy.InBody }) {
		f, ferr := bodyFormat(hdr)
		if ferr != nil {
			return nil, withStatus(http.StatusBadRequest, ferr)
		}
		if out, err = Substitute(body, f, values); err != nil {
			return nil, withStatus(http.StatusBadRequest, err)
		}
	}
	for _, vs := range hdr {
		for j, v := range vs {
			b, err := Substitute([]byte(v), FormatHeader, values)
			if err != nil {
				return nil, withStatus(http.StatusBadRequest, err)
			}
			vs[j] = string(b)
			clear(b)
		}
	}
	for _, ref := range refs {
		p := SecretPrompt{Ref: ref, Host: host, Method: r.Method, Path: path}
		if err := s.approvals.approve(r.Context(), p, how[ref]); err != nil {
			return nil, err
		}
	}
	for _, ref := range refs {
		s.events.Record(Event{Kind: EventSecret, Host: host, Ref: ref.String(), Method: r.Method, Path: path})
	}
	// Record is synchronous: if it couldn't write, it already shows here, and
	// the value in out stays in the proxy.
	if !s.events.Healthy() {
		return nil, withStatus(http.StatusServiceUnavailable, ErrAuditDown)
	}
	return out, nil
}

// bodyFormat wants exactly one Content-Type, and one that can carry values.
func bodyFormat(hdr http.Header) (Format, error) {
	ct := hdr["Content-Type"]
	if len(ct) != 1 {
		return 0, fmt.Errorf("%w: %d content types", ErrBodyFormat, len(ct))
	}
	return BodyFormat(ct[0])
}

// dropHop removes the headers that belong to one connection, and the
// proxy's own.
func dropHop(h http.Header) {
	for _, v := range h["Connection"] {
		for _, name := range strings.Split(v, ",") {
			h.Del(strings.TrimSpace(name))
		}
	}
	for name := range h {
		switch name {
		case "Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade":
			delete(h, name)
		default:
			if strings.HasPrefix(name, "Proxy-") {
				delete(h, name)
			}
		}
	}
}

// wipeBody is a request body that wipes its bytes once closed.
type wipeBody struct {
	mu  sync.Mutex
	b   []byte
	off int
}

func (w *wipeBody) Read(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.off >= len(w.b) {
		return 0, io.EOF
	}
	n := copy(p, w.b[w.off:])
	w.off += n
	return n, nil
}

func (w *wipeBody) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	clear(w.b)
	w.b = nil
	return nil
}
