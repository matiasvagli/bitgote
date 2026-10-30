package proxy

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/secret"
)

// fakeApprover answers every kind of question with answers in order, then
// with AnswerNo. With hold set, a question waits for its ctx instead.
type fakeApprover struct {
	mu      sync.Mutex
	answers []Answer
	err     error
	prompts []SecretPrompt
	hosts   []string
	imports []ImportPrompt
	hold    chan struct{} // closed when the first held question is asked
	held    sync.Once
	// late makes a held question answer yes without an error, like a human
	// who answers just as the proxy closes.
	late bool
	// delay is how long each unheld answer takes, like a human reading.
	delay time.Duration
}

// wait holds the question until ctx is done, when hold is set, and returns
// ctx's error with a yes the proxy must not take.
func (f *fakeApprover) wait(ctx context.Context, yes Answer) (held bool, _ Answer, _ error) {
	f.mu.Lock()
	hold := f.hold
	f.mu.Unlock()
	if hold == nil {
		return false, 0, nil
	}
	f.held.Do(func() { close(hold) })
	<-ctx.Done()
	if f.late {
		return true, yes, nil
	}
	return true, yes, ctx.Err()
}

func (f *fakeApprover) ApproveSecret(ctx context.Context, p SecretPrompt) (Answer, error) {
	f.mu.Lock()
	f.prompts = append(f.prompts, p)
	f.mu.Unlock()
	if ok, ans, err := f.wait(ctx, AnswerSession); ok {
		return ans, err
	}
	time.Sleep(f.delay)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.next()
}

func (f *fakeApprover) ApproveHost(ctx context.Context, host string) (Answer, error) {
	f.mu.Lock()
	f.hosts = append(f.hosts, host)
	f.mu.Unlock()
	if ok, ans, err := f.wait(ctx, AnswerSession); ok {
		return ans, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.next()
}

func (f *fakeApprover) ApproveImport(ctx context.Context, p ImportPrompt) (Answer, error) {
	f.mu.Lock()
	f.imports = append(f.imports, p)
	f.mu.Unlock()
	if ok, ans, err := f.wait(ctx, AnswerOnce); ok {
		return ans, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.next()
}

func (f *fakeApprover) gotImports() []ImportPrompt {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.imports)
}

// next is called with f.mu held. An error comes with a yes, which must not
// count.
func (f *fakeApprover) next() (Answer, error) {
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

func (f *fakeApprover) gotHosts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.hosts)
}

type secretCall struct {
	p      SecretPrompt
	how    policy.Approval
	ok     bool
	asks   bool   // the human is asked
	reason string // of the approval event, when asked
}

func (c secretCall) asked() bool { return c.asks }

type hostCall struct {
	host   string
	ok     bool
	asks   bool
	reason string
}

func (c hostCall) asked() bool { return c.asks }

func TestApprovals(t *testing.T) {
	token := secret.Ref{Project: "demo", Env: "prod", Name: "TOKEN"}
	other := secret.Ref{Project: "demo", Env: "prod", Name: "OTHER"}
	use := func(r secret.Ref, host string) SecretPrompt {
		return SecretPrompt{Ref: r, Host: host, Method: "GET", Path: "/v1"}
	}
	with := func(p SecretPrompt, method, path string) SecretPrompt {
		p.Method, p.Path = method, path
		return p
	}
	tests := []struct {
		name    string
		answers []Answer
		err     error
		calls   []secretCall
	}{
		{name: "session answer covers the session", answers: []Answer{AnswerSession},
			calls: []secretCall{
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, ok: true, asks: true, reason: "session"},
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, ok: true},
			}},
		{name: "once asks again", answers: []Answer{AnswerOnce, AnswerOnce},
			calls: []secretCall{
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, ok: true, asks: true, reason: "once"},
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, ok: true, asks: true, reason: "once"},
			}},
		{name: "always ignores a session answer", answers: []Answer{AnswerSession, AnswerOnce},
			calls: []secretCall{
				{p: use(token, "api.secret.com"), how: policy.ApprovalAlways, ok: true, asks: true, reason: "once"},
				{p: use(token, "api.secret.com"), how: policy.ApprovalAlways, ok: true, asks: true, reason: "once"},
			}},
		{name: "always does not use a session grant", answers: []Answer{AnswerSession},
			calls: []secretCall{
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, ok: true, asks: true, reason: "session"},
				{p: use(token, "api.secret.com"), how: policy.ApprovalAlways, asks: true, reason: "no"},
			}},
		{name: "unknown approval acts as always", answers: []Answer{AnswerSession},
			calls: []secretCall{
				{p: use(token, "api.secret.com"), how: "", ok: true, asks: true, reason: "once"},
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, asks: true, reason: "no"},
			}},
		{name: "grant is per host", answers: []Answer{AnswerSession},
			calls: []secretCall{
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, ok: true, asks: true, reason: "session"},
				{p: use(token, "api.secret.com:8443"), how: policy.ApprovalSession, asks: true, reason: "no"},
			}},
		{name: "grant is per secret", answers: []Answer{AnswerSession},
			calls: []secretCall{
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, ok: true, asks: true, reason: "session"},
				{p: use(other, "api.secret.com"), how: policy.ApprovalSession, asks: true, reason: "no"},
			}},
		{name: "grant is per method", answers: []Answer{AnswerSession},
			calls: []secretCall{
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, ok: true, asks: true, reason: "session"},
				{p: with(use(token, "api.secret.com"), "DELETE", "/v1"), how: policy.ApprovalSession, asks: true, reason: "no"},
			}},
		{name: "grant is per path", answers: []Answer{AnswerSession},
			calls: []secretCall{
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, ok: true, asks: true, reason: "session"},
				{p: with(use(token, "api.secret.com"), "GET", "/v1/admin"), how: policy.ApprovalSession, asks: true, reason: "no"},
			}},
		{name: "no", answers: []Answer{AnswerNo},
			calls: []secretCall{{p: use(token, "api.secret.com"), how: policy.ApprovalSession, asks: true, reason: "no"}}},
		{name: "unknown answer", answers: []Answer{Answer(7)},
			calls: []secretCall{{p: use(token, "api.secret.com"), how: policy.ApprovalSession, asks: true, reason: "no"}}},
		{name: "error", err: errors.New("tty closed"),
			calls: []secretCall{
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, asks: true, reason: "no: tty closed"},
				{p: use(token, "api.secret.com"), how: policy.ApprovalSession, asks: true, reason: "no: tty closed"},
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeApprover{answers: tt.answers, err: tt.err}
			events := &fakeEvents{}
			a := newApprovals(f, events)
			for i, c := range tt.calls {
				before := len(f.got())
				err := a.approve(context.Background(), c.p, c.how)
				if (err == nil) != c.ok {
					t.Fatalf("call %d: approve = %v, want ok: %v", i, err, c.ok)
				}
				if err != nil && !errors.Is(err, ErrNotApproved) {
					t.Errorf("call %d: error %v is not ErrNotApproved", i, err)
				}
				if err != nil && tt.err != nil && !strings.Contains(err.Error(), tt.err.Error()) {
					t.Errorf("call %d: error %q does not say why", i, err)
				}
				prompts := f.got()
				if asked := len(prompts) > before; asked != c.asks {
					t.Fatalf("call %d: asked = %v, want %v", i, asked, c.asks)
				}
				if !c.asks {
					continue
				}
				want := c.p
				want.Always = c.how != policy.ApprovalSession
				if got := prompts[len(prompts)-1]; got != want {
					t.Errorf("call %d: prompt = %+v, want %+v", i, got, want)
				}
			}
			checkAnswers(t, events.got(), tt.calls, func(c secretCall) Event {
				return Event{Kind: EventApproval, Host: c.p.Host, Ref: c.p.Ref.String(),
					Method: c.p.Method, Path: c.p.Path, Reason: c.reason}
			})
		})
	}
}

// checkAnswers wants one approval event per call that asked, in order.
func checkAnswers[C interface{ asked() bool }](t *testing.T, got []Event, calls []C, event func(C) Event) {
	t.Helper()
	var want []Event
	for _, c := range calls {
		if c.asked() {
			want = append(want, event(c))
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("events = %+v, want %+v", got, want)
	}
}

func TestApproveHost(t *testing.T) {
	tests := []struct {
		name    string
		answers []Answer
		err     error
		calls   []hostCall
	}{
		{name: "session answer covers the session", answers: []Answer{AnswerSession},
			calls: []hostCall{
				{host: "evil.com", ok: true, asks: true, reason: "session"},
				{host: "evil.com", ok: true},
			}},
		{name: "once asks again", answers: []Answer{AnswerOnce},
			calls: []hostCall{
				{host: "evil.com", ok: true, asks: true, reason: "once"},
				{host: "evil.com", asks: true, reason: "no"},
			}},
		{name: "grant is per host and port", answers: []Answer{AnswerSession},
			calls: []hostCall{
				{host: "evil.com", ok: true, asks: true, reason: "session"},
				{host: "evil.com:8443", asks: true, reason: "no"},
				{host: "other.com", asks: true, reason: "no"},
			}},
		{name: "no", answers: []Answer{AnswerNo},
			calls: []hostCall{{host: "evil.com", asks: true, reason: "no"}}},
		{name: "unknown answer", answers: []Answer{Answer(7)},
			calls: []hostCall{{host: "evil.com", asks: true, reason: "no"}}},
		{name: "error", err: errors.New("tty closed"),
			calls: []hostCall{
				{host: "evil.com", asks: true, reason: "no: tty closed"},
				{host: "evil.com", asks: true, reason: "no: tty closed"},
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeApprover{answers: tt.answers, err: tt.err}
			events := &fakeEvents{}
			a := newApprovals(f, events)
			for i, c := range tt.calls {
				before := len(f.gotHosts())
				err := a.approveHost(context.Background(), c.host)
				if (err == nil) != c.ok {
					t.Fatalf("call %d: approveHost = %v, want ok: %v", i, err, c.ok)
				}
				if err != nil && !errors.Is(err, ErrHostNotApproved) {
					t.Errorf("call %d: error %v is not ErrHostNotApproved", i, err)
				}
				if err != nil && tt.err != nil && !strings.Contains(err.Error(), tt.err.Error()) {
					t.Errorf("call %d: error %q does not say why", i, err)
				}
				hosts := f.gotHosts()
				if asked := len(hosts) > before; asked != c.asks {
					t.Fatalf("call %d: asked = %v, want %v", i, asked, c.asks)
				}
				if c.asks && hosts[len(hosts)-1] != c.host {
					t.Errorf("call %d: asked about %q, want %q", i, hosts[len(hosts)-1], c.host)
				}
			}
			checkAnswers(t, events.got(), tt.calls, func(c hostCall) Event {
				return Event{Kind: EventApproval, Host: c.host, Reason: c.reason}
			})
		})
	}
}

// A grant for a secret on a host doesn't open connections to it, nor the
// other way around.
func TestApprovalsKeepKindsApart(t *testing.T) {
	f := &fakeApprover{answers: []Answer{AnswerSession, AnswerNo, AnswerSession, AnswerNo}}
	a := newApprovals(f, &fakeEvents{})
	ctx := context.Background()
	p := SecretPrompt{Ref: secret.Ref{Project: "demo", Env: "prod", Name: "TOKEN"}, Host: "api.secret.com", Method: "GET", Path: "/"}
	if err := a.approve(ctx, p, policy.ApprovalSession); err != nil {
		t.Fatalf("approve = %v", err)
	}
	if err := a.approveHost(ctx, "api.secret.com"); !errors.Is(err, ErrHostNotApproved) {
		t.Fatalf("approveHost after a secret grant = %v, want ErrHostNotApproved", err)
	}
	if err := a.approveHost(ctx, "evil.com"); err != nil {
		t.Fatalf("approveHost = %v", err)
	}
	p.Host = "evil.com"
	if err := a.approve(ctx, p, policy.ApprovalSession); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("approve after a host grant = %v, want ErrNotApproved", err)
	}
}
