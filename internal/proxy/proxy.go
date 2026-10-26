// Package proxy is the HTTPS proxy the agent's traffic goes through. It
// only connects where the policy allows, puts secret values where the agent
// wrote references to them and redacts them from the responses.
package proxy

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/redact"
	"github.com/matiasvagli/bitgote/internal/secret"
)

const (
	// minTokenLen is the length of rand.Text: 130 bits.
	minTokenLen  = 26
	helloTimeout = 10 * time.Second
)

// Config is what New needs. Every field is required but UpstreamRoots.
type Config struct {
	Policy *policy.Policy
	// Token is the password the agent's processes send in
	// Proxy-Authorization, as user "bitgote". Make it with NewToken.
	Token    string
	Events   recorder
	Secrets  secretSource
	Redactor *redact.Redactor // knows every value Secrets can return
	Approver approver
	// UpstreamRoots verifies the servers behind intercepted connections;
	// nil means the system's roots.
	UpstreamRoots *x509.CertPool
}

// secretSource is the vault, already open.
type secretSource interface {
	Get(secret.Ref) (secret.Secret, error)
	// AddNew stores the secrets whose refs it doesn't have yet and returns
	// the ones it kept as they were. It never overwrites.
	AddNew([]secret.Secret) (kept []secret.Ref, err error)
}

// Server is the proxy. It only accepts CONNECT, from clients that know the
// token.
type Server struct {
	policy       *policy.Policy
	auth         []byte
	events       recorder
	dial         *dialer
	helloTimeout time.Duration

	ca            *ca
	secrets       secretSource
	redactor      *redact.Redactor
	approvals     *approvals
	upstreamRoots *x509.CertPool
	maxBody       int // the longest body checked, each way
	// bodyTimeout caps the agent's sending of a body, upstreamTimeout the
	// upstream's whole answer. Neither counts the human's time.
	bodyTimeout     time.Duration
	upstreamTimeout time.Duration

	// ctx is done once Close runs. Every request, and so every question
	// to the human, derives from it.
	ctx    context.Context
	stop   context.CancelFunc
	connMu sync.Mutex
	conns  map[net.Conn]bool // taken from the HTTP server; nil once closed
	active int               // requests being served
	idle   chan struct{}     // closed once closed and no request is left
}

// NewToken returns a random proxy token that can go in a URL as is.
func NewToken() string { return rand.Text() }

func New(cfg Config) (*Server, error) {
	switch {
	case cfg.Policy == nil:
		return nil, fmt.Errorf("%w: no policy", ErrBadConfig)
	case cfg.Events == nil:
		return nil, fmt.Errorf("%w: no event recorder", ErrBadConfig)
	case len(cfg.Token) < minTokenLen:
		return nil, fmt.Errorf("%w: token too short", ErrBadConfig)
	case cfg.Secrets == nil:
		return nil, fmt.Errorf("%w: no secret source", ErrBadConfig)
	case cfg.Redactor == nil:
		return nil, fmt.Errorf("%w: no redactor", ErrBadConfig)
	case cfg.Approver == nil:
		return nil, fmt.Errorf("%w: no approver", ErrBadConfig)
	}
	authority, err := newCA(time.Now())
	if err != nil {
		return nil, err
	}
	ctx, stop := context.WithCancel(context.Background())
	return &Server{
		policy:          cfg.Policy,
		auth:            []byte("bitgote:" + cfg.Token),
		events:          cfg.Events,
		dial:            newDialer(),
		helloTimeout:    helloTimeout,
		ca:              authority,
		secrets:         cfg.Secrets,
		redactor:        cfg.Redactor,
		approvals:       newApprovals(cfg.Approver, cfg.Events),
		upstreamRoots:   cfg.UpstreamRoots,
		maxBody:         redact.MaxInput,
		bodyTimeout:     bodyTimeout,
		upstreamTimeout: upstreamTimeout,
		ctx:             ctx,
		stop:            stop,
		conns:           make(map[net.Conn]bool),
		idle:            make(chan struct{}),
	}, nil
}

// CACert is the certificate, in PEM, the agent has to trust for
// intercepted hosts. The key never leaves the proxy.
func (s *Server) CACert() []byte { return s.ca.certPEM() }

// closeWait caps how long Close waits for the requests it stopped.
const closeWait = 5 * time.Second

// Close stops what the proxy has in flight, which http.Server.Close doesn't
// reach: it withdraws the questions waiting for the human and closes the
// connections taken over, tunnels and intercepted ones. Any taken over
// later is closed at once. It returns once the requests are done, up to
// closeWait, so what they record (a withdrawn question's no) reaches the
// audit log before the caller closes it.
func (s *Server) Close() {
	s.stop()
	s.connMu.Lock()
	conns := s.conns
	s.conns = nil
	if conns != nil && s.active == 0 {
		close(s.idle)
	}
	s.connMu.Unlock()
	for c := range conns {
		c.Close()
	}
	select {
	case <-s.idle:
	case <-time.After(closeWait):
	}
}

// begin counts a request for Close to wait for. After Close it returns
// false.
func (s *Server) begin() bool {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.conns == nil {
		return false
	}
	s.active++
	return true
}

// end is a begin's request done.
func (s *Server) end() {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	s.active--
	if s.active == 0 && s.conns == nil {
		close(s.idle)
	}
}

// track keeps c, taken from the HTTP server, for Close to close. After
// Close it closes c and returns false.
func (s *Server) track(c net.Conn) bool {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.conns == nil {
		c.Close()
		return false
	}
	s.conns[c] = true
	return true
}

// untrack forgets c once it's done.
func (s *Server) untrack(c net.Conn) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	delete(s.conns, c)
}

// ServeHTTP checks the token before anything else: a client without it
// learns nothing about the policy.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	open := s.begin()
	if open {
		defer s.end()
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(s.ctx, cancel)()
	r = r.WithContext(ctx)
	if !s.authorized(r.Header) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="bitgote"`)
		s.deny(w, "", http.StatusProxyAuthRequired, ErrProxyAuth)
		return
	}
	if !open {
		s.deny(w, "", http.StatusServiceUnavailable, ErrClosed)
		return
	}
	if r.Method != http.MethodConnect {
		s.deny(w, "", http.StatusForbidden, ErrPlainHTTP)
		return
	}
	s.connect(w, r)
}

// authorized wants exactly one Proxy-Authorization with Basic credentials
// equal to s.auth, compared in constant time.
func (s *Server) authorized(h http.Header) bool {
	v := h.Values("Proxy-Authorization")
	if len(v) != 1 {
		return false
	}
	scheme, cred, ok := strings.Cut(v[0], " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(cred)
	return err == nil && subtle.ConstantTimeCompare(b, s.auth) == 1
}

// deny records the rejection and answers with err, which never carries a
// value or the token.
func (s *Server) deny(w http.ResponseWriter, host string, code int, err error) {
	s.events.Record(Event{Kind: EventDenied, Host: host, Reason: err.Error()})
	http.Error(w, "bitgote: "+err.Error(), code)
}
