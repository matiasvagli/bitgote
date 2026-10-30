package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/proxy"
	"github.com/matiasvagli/bitgote/internal/secret"
	"github.com/matiasvagli/bitgote/internal/tty"
)

func TestApproverAnswers(t *testing.T) {
	tests := []struct {
		name   string
		choice tty.Choice
		err    error
		want   proxy.Answer
	}{
		{"no", tty.ChoiceNo, nil, proxy.AnswerNo},
		{"once", tty.ChoiceOnce, nil, proxy.AnswerOnce},
		{"session", tty.ChoiceSession, nil, proxy.AnswerSession},
		{"error is no", tty.ChoiceSession, tty.ErrInterrupted, proxy.AnswerNo},
		{"unknown choice is no", tty.Choice(99), nil, proxy.AnswerNo},
	}
	ref, err := secret.ParseRef("zona/prod/TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, ask := range []func(ttyApprover) (proxy.Answer, error){
				func(a ttyApprover) (proxy.Answer, error) {
					return a.ApproveSecret(context.Background(), proxy.SecretPrompt{Ref: ref, Host: "api.example.com", Method: "GET", Path: "/v1"})
				},
				func(a ttyApprover) (proxy.Answer, error) {
					return a.ApproveHost(context.Background(), "api.example.com")
				},
				func(a ttyApprover) (proxy.Answer, error) {
					return a.ApproveImport(context.Background(), proxy.ImportPrompt{Import: policy.Import{Name: "rw"}})
				},
			} {
				term := &fakeTerminal{choices: []tty.Choice{tt.choice}, err: tt.err}
				got, err := ask(ttyApprover{t: term})
				if got != tt.want {
					t.Errorf("answer = %v, want %v", got, tt.want)
				}
				if !errors.Is(err, tt.err) {
					t.Errorf("error = %v, want %v", err, tt.err)
				}
			}
		})
	}
}

func TestApproverQuestions(t *testing.T) {
	ref, err := secret.ParseRef("zona/prod/TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	p := proxy.SecretPrompt{Ref: ref, Host: "api.example.com", Method: "POST", Path: "/v1/deploy"}

	tests := []struct {
		name     string
		ask      func(ttyApprover) error
		contains []string
		absent   []string
	}{
		{
			name: "secret",
			ask: func(a ttyApprover) error {
				_, err := a.ApproveSecret(context.Background(), p)
				return err
			},
			contains: []string{"zona/prod/TOKEN", "POST", "api.example.com/v1/deploy", "[t]oda la sesión para este método y ruta"},
		},
		{
			name: "secret always",
			ask: func(a ttyApprover) error {
				q := p
				q.Always = true
				_, err := a.ApproveSecret(context.Background(), q)
				return err
			},
			contains: []string{"zona/prod/TOKEN", "[s]í", "[n]o"},
			absent:   []string{"[t]oda"},
		},
		{
			name: "host",
			ask: func(a ttyApprover) error {
				_, err := a.ApproveHost(context.Background(), "evil.example:8443")
				return err
			},
			contains: []string{"evil.example:8443", "[t]oda la sesión"},
		},
		{
			name: "railway import",
			ask: func(a ttyApprover) error {
				_, err := a.ApproveImport(context.Background(), proxy.ImportPrompt{Host: "backboard.railway.com", Import: policy.Import{
					Name: "api", Provider: policy.ProviderRailway, Token: ref, Project: "p1", Environment: "e1", Service: "s1", Into: "prod-api"}})
				return err
			},
			contains: []string{"api", "railway", "proyecto p1", "entorno e1", "servicio s1", "zona/prod-api/", "zona/prod/TOKEN", "backboard.railway.com", "[s]í", "[n]o"},
			absent:   []string{"[t]oda", "target", "equipo"},
		},
		{
			name: "railway import without service",
			ask: func(a ttyApprover) error {
				_, err := a.ApproveImport(context.Background(), proxy.ImportPrompt{Host: "backboard.railway.com", Import: policy.Import{
					Name: "api", Provider: policy.ProviderRailway, Token: ref, Project: "p1", Environment: "e1", Into: "prod-api"}})
				return err
			},
			contains: []string{"entorno e1"},
			absent:   []string{"servicio"},
		},
		{
			name: "vercel import",
			ask: func(a ttyApprover) error {
				_, err := a.ApproveImport(context.Background(), proxy.ImportPrompt{Host: "api.vercel.com", Import: policy.Import{
					Name: "web", Provider: policy.ProviderVercel, Token: ref, Project: "site", Team: "t1", Target: "production", Into: "prod-web"}})
				return err
			},
			contains: []string{"web", "vercel", "proyecto site", "equipo t1", "target production", "zona/prod-web/", "api.vercel.com"},
			absent:   []string{"[t]oda", "entorno"},
		},
		{
			name: "vercel import without team",
			ask: func(a ttyApprover) error {
				_, err := a.ApproveImport(context.Background(), proxy.ImportPrompt{Host: "api.vercel.com", Import: policy.Import{
					Name: "web", Provider: policy.ProviderVercel, Token: ref, Project: "site", Target: "preview", Into: "prod-web"}})
				return err
			},
			contains: []string{"target preview"},
			absent:   []string{"equipo"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			term := &fakeTerminal{choices: []tty.Choice{tty.ChoiceNo}}
			if err := tt.ask(ttyApprover{t: term}); err != nil {
				t.Fatal(err)
			}
			if len(term.asked) != 1 {
				t.Fatalf("asked %d questions, want 1", len(term.asked))
			}
			q := term.asked[0]
			for _, s := range tt.contains {
				if !strings.Contains(q, s) {
					t.Errorf("question %q lacks %q", q, s)
				}
			}
			for _, s := range tt.absent {
				if strings.Contains(q, s) {
					t.Errorf("question %q has %q", q, s)
				}
			}
		})
	}
}

// A done context is passed down, so a withdrawn question is a no.
func TestApproverContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	term := &fakeTerminal{choices: []tty.Choice{tty.ChoiceSession}}
	got, err := ttyApprover{t: term}.ApproveHost(ctx, "api.example.com")
	if got != proxy.AnswerNo || !errors.Is(err, context.Canceled) {
		t.Fatalf("ApproveHost = %v, %v; want no, context.Canceled", got, err)
	}
}
