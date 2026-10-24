package proxy

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/secret"
)

// fakeApprover answers with answers in order, then with AnswerNo.
type fakeApprover struct {
	mu      sync.Mutex
	answers []Answer
	err     error
	prompts []SecretPrompt
}

func (f *fakeApprover) ApproveSecret(_ context.Context, p SecretPrompt) (Answer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prompts = append(f.prompts, p)
	if f.err != nil {
		return AnswerSession, f.err
	}
	if len(f.answers) == 0 {
		return AnswerNo, nil
	}
	a := f.answers[0]
	f.answers = f.answers[1:]
	return a, nil
}

func (f *fakeApprover) got() []SecretPrompt {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.prompts)
}

func TestApprovals(t *testing.T) {
	token := secret.Ref{Project: "demo", Env: "prod", Name: "TOKEN"}
	other := secret.Ref{Project: "demo", Env: "prod", Name: "OTHER"}
	use := func(r secret.Ref, host string) SecretPrompt {
		return SecretPrompt{Ref: r, Host: host, Method: "GET", Path: "/v1"}
	}
	type call struct {
		p    SecretPrompt
		how  policy.Approval
		ok   bool
		asks bool // the human is asked
	}
	tests := []struct {
		name    string
		answers []Answer
		err     error
		calls   []call
	}{
		{name: "session answer covers the session", answers: []Answer{AnswerSession},
			calls: []call{
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, ok: true, asks: true},
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, ok: true},
			}},
		{name: "once asks again", answers: []Answer{AnswerOnce, AnswerOnce},
			calls: []call{
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, ok: true, asks: true},
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, ok: true, asks: true},
			}},
		{name: "always ignores a session answer", answers: []Answer{AnswerSession, AnswerOnce},
			calls: []call{
				{p: use(token, "api.secret.com"), how: policy.ApprovalAlways, ok: true, asks: true},
				{p: use(token, "api.secret.com"), how: policy.ApprovalAlways, ok: true, asks: true},
			}},
		{name: "always does not use a session grant", answers: []Answer{AnswerSession},
			calls: []call{
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, ok: true, asks: true},
				{p: use(token, "api.secret.com"), how: policy.ApprovalAlways, asks: true},
			}},
		{name: "unknown approval acts as always", answers: []Answer{AnswerSession},
			calls: []call{
				{p: use(token, "api.secret.com"), how: "", ok: true, asks: true},
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, asks: true},
			}},
		{name: "grant is per host", answers: []Answer{AnswerSession},
			calls: []call{
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, ok: true, asks: true},
				{p: use(token, "api.secret.com:8443"), how: policy.ApprovalSession, asks: true},
			}},
		{name: "grant is per secret", answers: []Answer{AnswerSession},
			calls: []call{
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, ok: true, asks: true},
				{p: use(other, "api.secret.com"), how: policy.ApprovalSession, asks: true},
			}},
		{name: "no", answers: []Answer{AnswerNo},
			calls: []call{{p: use(token, "api.secret.com"), how: policy.ApprovalSession, asks: true}}},
		{name: "unknown answer", answers: []Answer{Answer(7)},
			calls: []call{{p: use(token, "api.secret.com"), how: policy.ApprovalSession, asks: true}}},
		{name: "error", err: errors.New("tty closed"),
			calls: []call{
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, asks: true},
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, asks: true},
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeApprover{answers: tt.answers, err: tt.err}
			a := newApprovals(f)
			for i, c := range tt.calls {
				before := len(f.got())
				err := a.approve(context.Background(), c.p, c.how)
				if (err == nil) != c.ok {
					t.Fatalf("call %d: approve = %v, want ok: %v", i, err, c.ok)
				}
				if err != nil && !errors.Is(err, ErrNotApproved) {
					t.Errorf("call %d: error %v is not ErrNotApproved", i, err)
				}
				prompts := f.got()
				if asked := len(prompts) > before; asked != c.asks {
					t.Fatalf("call %d: asked = %v, want %v", i, asked, c.asks)
				}
				if c.asks {
					want := c.p
					want.Always = c.how != policy.ApprovalSession
					if got := prompts[len(prompts)-1]; got != want {
						t.Errorf("call %d: prompt = %+v, want %+v", i, got, want)
					}
				}
			}
		})
	}
}
