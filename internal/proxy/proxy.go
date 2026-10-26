// Package proxy is the HTTPS proxy the agent's traffic goes through. It
// only connects where the policy allows, puts secret values where the agent
// wrote references to them and redacts them from the responses.
package proxy

import (
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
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
	return &Server{
		policy:        cfg.Policy,
		auth:          []byte("bitgote:" + cfg.Token),
		events:        cfg.Events,
		dial:          newDialer(),
		helloTimeout:  helloTimeout,
		ca:            authority,
		secrets:       cfg.Secrets,
		redactor:      cfg.Redactor,
		approvals:     newApprovals(cfg.Approver, cfg.Events),
		upstreamRoots: cfg.UpstreamRoots,
		maxBody:       redact.MaxInput,
	}, nil
}

// CACert is the certificate, in PEM, the agent has to trust for
// intercepted hosts. The key never leaves the proxy.
func (s *Server) CACert() []byte { return s.ca.certPEM() }

// ServeHTTP checks the token before anything else: a client without it
// learns nothing about the policy.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r.Header) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="bitgote"`)
		s.deny(w, "", http.StatusProxyAuthRequired, ErrProxyAuth)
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
