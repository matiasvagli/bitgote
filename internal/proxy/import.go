package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/provider"
	"github.com/matiasvagli/bitgote/internal/secret"
)

// importHost is where the agent asks for an import. .invalid never
// resolves, so a request to it can only be answered by the proxy, which
// never dials it.
const (
	importHost = "bitgote.invalid"
	importPath = "/import/"
)

// importTimeout caps the provider's part of an import, once the human said
// yes.
const importTimeout = 60 * time.Second

// What happened to each variable of an import.
const (
	importNew        = "new"        // stored
	importKept       = "kept"       // the vault already had it; not overwritten
	importShort      = "short"      // too short to be a secret: not stored
	importUnreadable = "unreadable" // the provider doesn't give it out
	importSystem     = "system"     // the provider's own: not stored
)

type importReply struct {
	Import string      `json:"import"`
	Refs   []importRef `json:"refs"`
}

type importRef struct {
	Ref    string `json:"ref"`
	Status string `json:"status"`
}

// importConn answers a CONNECT to the import host itself: it opens the
// client's TLS with a certificate from the proxy's CA and serves the
// imports. Nothing is dialed.
func (s *Server) importConn(w http.ResponseWriter) {
	leaf, err := s.ca.leaf(importHost)
	if err != nil {
		s.deny(w, importHost, http.StatusInternalServerError, err)
		return
	}
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		s.deny(w, importHost, http.StatusInternalServerError, err)
		return
	}
	if !s.track(conn) {
		s.events.Record(Event{Kind: EventDenied, Host: importHost, Reason: ErrClosed.Error()})
		return
	}
	defer s.untrack(conn)
	tc, err := s.handshake(conn, brw.Reader, importHost, leaf)
	if err != nil {
		s.events.Record(Event{Kind: EventDenied, Host: importHost, Reason: err.Error()})
		conn.Close()
		return
	}
	s.events.Record(Event{Kind: EventIntercept, Host: importHost})
	serveTLS(s.ctx, tc, http.HandlerFunc(s.serveImport))
}

// serveImport runs POST /import/<name> and answers with what happened to
// each variable, never a value.
func (s *Server) serveImport(w http.ResponseWriter, r *http.Request) {
	reply, err := s.runImport(r)
	if err != nil {
		s.fail(w, importHost, err)
		return
	}
	body, err := json.Marshal(reply)
	if err != nil {
		s.fail(w, importHost, withStatus(http.StatusInternalServerError, err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(s.redactor.Redact(body))
}

func (s *Server) runImport(r *http.Request) (importReply, error) {
	imp, src, err := s.importRequest(r)
	if err != nil {
		return importReply{}, err
	}
	if !s.events.Healthy() {
		return importReply{}, withStatus(http.StatusServiceUnavailable, ErrAuditDown)
	}
	// Before asking: a yes to a token that isn't there means nothing.
	token, err := s.secrets.Get(imp.Token)
	if err != nil {
		return importReply{}, withStatus(http.StatusInternalServerError,
			fmt.Errorf("%w: %s: token %s: %w", ErrImportFailed, imp.Name, imp.Token, err))
	}
	if err := s.approvals.approveImport(r.Context(), ImportPrompt{Import: imp, Host: src.Host()}); err != nil {
		return importReply{}, withStatus(http.StatusForbidden, err)
	}
	// The approval is recorded; the token goes out only if it was.
	if !s.events.Healthy() {
		return importReply{}, withStatus(http.StatusServiceUnavailable, ErrAuditDown)
	}

	ctx, cancel := context.WithTimeout(r.Context(), importTimeout)
	defer cancel()
	u := s.newUpstream(src.Host(), nil, false)
	defer u.close()
	entries, err := provider.Fetch(ctx, src, s.importDoer(u, src, token.Value), imp.Rename)
	if err != nil {
		return importReply{}, withStatus(http.StatusBadGateway, fmt.Errorf("%w: %s: %w", ErrImportFailed, imp.Name, err))
	}
	return s.store(imp, src.Host(), entries)
}

// importRequest checks what the agent sent and finds the import it names.
func (s *Server) importRequest(r *http.Request) (policy.Import, provider.Source, error) {
	if h, _, _ := s.policy.Route(r.Host); h != importHost {
		return policy.Import{}, nil, withStatus(http.StatusForbidden, ErrHostMismatch)
	}
	name, ok := strings.CutPrefix(r.RequestURI, importPath)
	switch {
	case !ok:
		return policy.Import{}, nil, withStatus(http.StatusNotFound, ErrImportRequest)
	case r.Method != http.MethodPost:
		return policy.Import{}, nil, withStatus(http.StatusMethodNotAllowed, ErrImportRequest)
	case r.ContentLength != 0:
		return policy.Import{}, nil, withStatus(http.StatusBadRequest, ErrImportRequest)
	}
	// The name is not echoed: it comes from the agent.
	imp, ok := s.policy.Import(name)
	if !ok {
		return policy.Import{}, nil, withStatus(http.StatusForbidden, ErrImportNotAllowed)
	}
	switch imp.Provider {
	case policy.ProviderRailway:
		return imp, provider.Railway{Project: imp.Project, Environment: imp.Environment, Service: imp.Service}, nil
	case policy.ProviderVercel:
		return imp, provider.Vercel{Project: imp.Project, Team: imp.Team, Target: imp.Target}, nil
	}
	return policy.Import{}, nil, withStatus(http.StatusInternalServerError,
		fmt.Errorf("%w: %s: unknown provider", ErrImportFailed, imp.Name))
}

// importDoer sends the provider's requests with the token, to src's host
// only, without following redirects.
func (s *Server) importDoer(u *upstream, src provider.Source, token secret.Value) provider.Doer {
	return func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != src.Host() || r.Host != "" && r.Host != src.Host() {
			return nil, fmt.Errorf("request not to %s", src.Host())
		}
		v := token.Reveal()
		defer clear(v)
		if !headerSafe(v) {
			return nil, ErrHeaderUnsafe
		}
		auth := src.Auth()
		r.Header.Set(auth.Header, auth.Prefix+string(v))
		return u.t.RoundTrip(r)
	}
}

// store redacts and saves the readable entries and records one event per
// entry. The values are redacted first: from now on they may show up in
// any response, even if saving them fails.
func (s *Server) store(imp policy.Import, host string, entries []provider.Entry) (importReply, error) {
	now := time.Now()
	var news []secret.Secret
	var values [][]byte
	defer func() {
		for _, v := range values {
			clear(v)
		}
	}()
	for _, e := range entries {
		switch e.State {
		case provider.Short, provider.Unreadable, provider.System:
			continue
		case provider.Readable:
		default:
			// Not named: its value, if any, is not in the redactor yet.
			return importReply{}, withStatus(http.StatusInternalServerError,
				fmt.Errorf("%w: %s: a variable in state %v", ErrImportFailed, imp.Name, e.State))
		}
		sec, err := secret.New(imp.Ref(e.Name), e.Value, secret.OriginImported, now)
		if err != nil {
			return importReply{}, withStatus(http.StatusInternalServerError, fmt.Errorf("%w: %s: %w", ErrImportFailed, imp.Name, err))
		}
		news = append(news, sec)
		values = append(values, e.Value.Reveal())
	}
	if err := s.redactor.Add(values); err != nil {
		return importReply{}, withStatus(http.StatusInternalServerError, fmt.Errorf("%w: %s: %w", ErrImportFailed, imp.Name, err))
	}
	// A name goes to the audit log and the vault, where nothing redacts
	// it. One that holds a value, in any case, refuses the import; the
	// error doesn't say which.
	for _, e := range entries {
		if s.redactor.ContainsFold([]byte(e.Name)) {
			return importReply{}, withStatus(http.StatusBadGateway,
				fmt.Errorf("%w: %s: a variable name holds a value", ErrImportFailed, imp.Name))
		}
	}
	kept, err := s.secrets.AddNew(news)
	if err != nil {
		return importReply{}, withStatus(http.StatusInternalServerError, fmt.Errorf("%w: %s: %w", ErrImportFailed, imp.Name, err))
	}

	reply := importReply{Import: imp.Name, Refs: make([]importRef, 0, len(entries))}
	for _, e := range entries {
		ref := imp.Ref(e.Name)
		var status string
		switch {
		case e.State == provider.Short:
			status = importShort
		case e.State == provider.Unreadable:
			status = importUnreadable
		case e.State == provider.System:
			status = importSystem
		case e.State == provider.Readable && slices.Contains(kept, ref):
			status = importKept
		case e.State == provider.Readable:
			status = importNew
		default:
			return importReply{}, withStatus(http.StatusInternalServerError,
				fmt.Errorf("%w: %s: %s: %v", ErrImportFailed, imp.Name, e.Name, e.State))
		}
		s.events.Record(Event{Kind: EventImport, Host: host, Path: importPath + imp.Name, Ref: ref.String(), Reason: status})
		reply.Refs = append(reply.Refs, importRef{Ref: ref.String(), Status: status})
	}
	// The values are stored, but the agent only learns about what the log has.
	if !s.events.Healthy() {
		return importReply{}, withStatus(http.StatusServiceUnavailable, ErrAuditDown)
	}
	return reply, nil
}
