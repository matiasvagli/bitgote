package proxy

import (
	"context"
	"fmt"
	"sync"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/secret"
)

// Answer is the human's reply to a question about a secret or a host. The
// zero value is no.
type Answer int

const (
	AnswerNo      Answer = iota
	AnswerOnce           // [s]í, this request or connection only
	AnswerSession        // [t]oda la sesión, for this ref, host, method and path, or for this host
)

// String names the answer for the audit log.
func (a Answer) String() string {
	switch a {
	case AnswerOnce:
		return "once"
	case AnswerSession:
		return "session"
	}
	return "no"
}

// SecretPrompt is what the human is asked before a value goes out. Method
// and Path come from the agent, but the policy already checked them: the
// method is a token and the path is printable ASCII.
type SecretPrompt struct {
	Ref    secret.Ref
	Host   string // normalized by the policy
	Method string
	Path   string
	// Always says the policy wants a yes for every use, so a session
	// answer counts as once.
	Always bool
}

// approver asks the human. An error is a no. Once ctx is done the answer
// no longer matters, so the question can be withdrawn.
type approver interface {
	ApproveSecret(ctx context.Context, p SecretPrompt) (Answer, error)
	// ApproveHost asks about a connection to host, normalized by the
	// policy: "name" for port 443, "name:port" otherwise.
	ApproveHost(ctx context.Context, host string) (Answer, error)
	// ApproveImport asks before the proxy reads the provider's variables.
	// Only AnswerOnce counts as yes.
	ApproveImport(ctx context.Context, p ImportPrompt) (Answer, error)
}

// ImportPrompt is what the human is asked before an import: the policy's
// entry and the provider's host, where its token goes.
type ImportPrompt struct {
	Import policy.Import
	Host   string
}

// grant is what a session answer covers: exactly what the human was shown,
// so a yes to GET /v1 doesn't let the same secret go to DELETE /v1/x.
type grant struct {
	ref    secret.Ref
	host   string
	method string
	path   string
}

// approvals remembers the session answers and records every answer.
// Nothing is ever approved without asking first: a grant only exists after
// a human said [t].
type approvals struct {
	ask     approver
	events  recorder
	mu      sync.Mutex
	session map[grant]bool
	hosts   map[string]bool
}

func newApprovals(ask approver, events recorder) *approvals {
	return &approvals{ask: ask, events: events, session: make(map[grant]bool), hosts: make(map[string]bool)}
}

// decide turns what the approver returned into the answer that counts: an
// error is no, and a session answer is once when only once is on offer.
// Callers treat an unknown answer as no.
func decide(ans Answer, err error, onceOnly bool) Answer {
	switch {
	case err != nil:
		return AnswerNo
	case ans == AnswerSession && onceOnly:
		return AnswerOnce
	}
	return ans
}

// record logs the answer that counts, with the approver's error if any.
func (a *approvals) record(e Event, ans Answer, err error) {
	e.Kind, e.Reason = EventApproval, ans.String()
	if err != nil {
		e.Reason += ": " + err.Error()
	}
	a.events.Record(e)
}

// late turns an answer that arrived after ctx was done into an error: the
// request it was for is gone, or the proxy is closing.
func late(ctx context.Context, err error) error {
	if err == nil {
		return ctx.Err()
	}
	return err
}

// notApproved wraps sentinel with what was asked about and why it failed.
func notApproved(sentinel error, what string, err error) error {
	if err != nil {
		return fmt.Errorf("%w: %s: %v", sentinel, what, err)
	}
	return fmt.Errorf("%w: %s", sentinel, what)
}

// approve returns nil if the human allows p, now or earlier in the
// session. Anything but ApprovalSession is asked every time.
func (a *approvals) approve(ctx context.Context, p SecretPrompt, how policy.Approval) error {
	g := grant{ref: p.Ref, host: p.Host, method: p.Method, path: p.Path}
	p.Always = how != policy.ApprovalSession
	if !p.Always && a.granted(g) {
		return nil
	}
	ans, err := a.ask.ApproveSecret(ctx, p)
	err = late(ctx, err)
	ans = decide(ans, err, p.Always)
	a.record(Event{Host: p.Host, Ref: p.Ref.String(), Method: p.Method, Path: p.Path}, ans, err)
	switch ans {
	case AnswerSession:
		a.mu.Lock()
		a.session[g] = true
		a.mu.Unlock()
		return nil
	case AnswerOnce:
		return nil
	}
	return notApproved(ErrNotApproved, p.Ref.String(), err)
}

func (a *approvals) granted(g grant) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.session[g]
}

// approveHost returns nil if the human allows a connection to host, now or
// earlier in the session.
func (a *approvals) approveHost(ctx context.Context, host string) error {
	a.mu.Lock()
	ok := a.hosts[host]
	a.mu.Unlock()
	if ok {
		return nil
	}
	ans, err := a.ask.ApproveHost(ctx, host)
	err = late(ctx, err)
	ans = decide(ans, err, false)
	a.record(Event{Host: host}, ans, err)
	switch ans {
	case AnswerSession:
		a.mu.Lock()
		a.hosts[host] = true
		a.mu.Unlock()
		return nil
	case AnswerOnce:
		return nil
	}
	return notApproved(ErrHostNotApproved, host, err)
}

// approveImport returns nil if the human allows this import. It is asked
// every time: a session answer counts as once.
func (a *approvals) approveImport(ctx context.Context, p ImportPrompt) error {
	ans, err := a.ask.ApproveImport(ctx, p)
	err = late(ctx, err)
	ans = decide(ans, err, true)
	a.record(Event{Host: p.Host, Path: importPath + p.Import.Name, Ref: p.Import.Token.String()}, ans, err)
	if ans == AnswerOnce {
		return nil
	}
	return notApproved(ErrImportDenied, p.Import.Name, err)
}
