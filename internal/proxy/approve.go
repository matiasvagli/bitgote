package proxy

import (
	"context"
	"fmt"
	"sync"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/secret"
)

// Answer is the human's reply to a SecretPrompt. The zero value is no.
type Answer int

const (
	AnswerNo      Answer = iota
	AnswerOnce           // [s]í, this request only
	AnswerSession        // [t]oda la sesión, for this secret on this host
)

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

// approver asks the human. An error is a no.
type approver interface {
	ApproveSecret(ctx context.Context, p SecretPrompt) (Answer, error)
}

type grant struct {
	ref  secret.Ref
	host string
}

// approvals remembers the session answers. Nothing is ever approved
// without asking first: a grant only exists after a human said [t].
type approvals struct {
	ask     approver
	mu      sync.Mutex
	session map[grant]bool
}

func newApprovals(ask approver) *approvals {
	return &approvals{ask: ask, session: make(map[grant]bool)}
}

// approve returns nil if the human allows p, now or earlier in the
// session. Anything but ApprovalSession is asked every time.
func (a *approvals) approve(ctx context.Context, p SecretPrompt, how policy.Approval) error {
	g := grant{ref: p.Ref, host: p.Host}
	p.Always = how != policy.ApprovalSession
	if !p.Always && a.granted(g) {
		return nil
	}
	ans, err := a.ask.ApproveSecret(ctx, p)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrNotApproved, p.Ref, err)
	}
	switch ans {
	case AnswerSession:
		if !p.Always {
			a.mu.Lock()
			a.session[g] = true
			a.mu.Unlock()
		}
		return nil
	case AnswerOnce:
		return nil
	}
	return fmt.Errorf("%w: %s", ErrNotApproved, p.Ref)
}

func (a *approvals) granted(g grant) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.session[g]
}
