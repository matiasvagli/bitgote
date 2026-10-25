package tty

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func (p *pty) approve(ctx context.Context, question string) <-chan answer {
	c := make(chan answer, 1)
	go func() {
		choice, err := p.term.Approve(ctx, question)
		c <- answer{choice: choice, err: err}
	}()
	return c
}

func TestApprove(t *testing.T) {
	tests := []struct {
		name, keys string
		want       Choice
		wantErr    error
		echo       string
	}{
		{name: "s", keys: "s\r", want: ChoiceOnce, echo: "s"},
		{name: "sí", keys: "Sí\r", want: ChoiceOnce, echo: "Sí"},
		{name: "t", keys: "t\r", want: ChoiceSession, echo: "t"},
		{name: "toda", keys: "TODA\r", want: ChoiceSession, echo: "TODA"},
		{name: "n", keys: "n\r", echo: "n"},
		{name: "empty", keys: "\r"},
		{name: "both", keys: "ts\r", echo: "ts"},
		{name: "edited to t", keys: "s\x7ft\r", want: ChoiceSession, echo: "s\b \bt"},
		{name: "arrow key", keys: "\x1b[At\r", echo: "[At"},
		{name: "too long", keys: strings.Repeat("t", 65) + "\r", echo: strings.Repeat("t", 64)},
		{name: "pasted lines", keys: "t\rt\r", echo: "t"},
		{name: "ctrl-c", keys: "t\x03", wantErr: ErrInterrupted, echo: "t"},
		{name: "ctrl-d", keys: "\x04", wantErr: ErrCanceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newPTY(t)
			before := p.termios(t)
			c := p.approve(context.Background(), "¿Conectar a evil.com:443?\n[s]í / [t]oda la sesión / [n]o ")
			const prompt = "¿Conectar a evil.com:443?\r\n[s]í / [t]oda la sesión / [n]o "
			p.waitOutput(t, prompt)
			p.typeKeys(t, tt.keys)
			a := await(t, c)
			if a.choice != tt.want || !errors.Is(a.err, tt.wantErr) {
				t.Fatalf("Approve = %v, %v; want %v, %v", a.choice, a.err, tt.want, tt.wantErr)
			}
			want := prompt + tt.echo + "\r\n"
			p.waitOutput(t, want)
			if got := p.output(); got != want {
				t.Fatalf("terminal shows %q, want %q", got, want)
			}
			if p.termios(t) != before {
				t.Fatal("terminal mode not restored")
			}
		})
	}
}

func TestApproveCanceled(t *testing.T) {
	p := newPTY(t)
	before := p.termios(t)
	ctx, cancel := context.WithCancel(context.Background())
	c := p.approve(ctx, "¿Conectar? ")
	p.waitOutput(t, "¿Conectar? ")
	p.typeKeys(t, "t")
	p.waitOutput(t, "¿Conectar? t")
	cancel()
	if a := await(t, c); a.choice != ChoiceNo || !errors.Is(a.err, context.Canceled) {
		t.Fatalf("Approve = %v, %v; want no, context.Canceled", a.choice, a.err)
	}
	p.waitOutput(t, "¿Conectar? t\r\n")
	if p.termios(t) != before {
		t.Fatal("terminal mode not restored")
	}

	// The cancellation doesn't carry over: the next question waits.
	next := p.confirm("¿Otra? ")
	p.waitOutput(t, "¿Otra? ")
	select {
	case a := <-next:
		t.Fatalf("Confirm = %v, %v before the question was answered", a.yes, a.err)
	case <-time.After(200 * time.Millisecond):
	}
	p.typeKeys(t, "s\r")
	if a := await(t, next); !a.yes || a.err != nil {
		t.Fatalf("Confirm = %v, %v; want true", a.yes, a.err)
	}
}

// A question canceled while another is pending is never shown.
func TestApproveCanceledBeforeItsTurn(t *testing.T) {
	p := newPTY(t)
	first := p.confirm("¿Primero? ")
	p.waitOutput(t, "¿Primero? ")
	ctx, cancel := context.WithCancel(context.Background())
	second := p.approve(ctx, "¿Segundo? ")
	time.Sleep(100 * time.Millisecond)
	cancel()
	p.typeKeys(t, "s\r")
	if a := await(t, first); !a.yes || a.err != nil {
		t.Fatalf("first Confirm = %v, %v; want true", a.yes, a.err)
	}
	if a := await(t, second); a.choice != ChoiceNo || !errors.Is(a.err, context.Canceled) {
		t.Fatalf("second Approve = %v, %v; want no, context.Canceled", a.choice, a.err)
	}
	time.Sleep(100 * time.Millisecond)
	if got := p.output(); strings.Contains(got, "¿Segundo? ") {
		t.Fatalf("canceled question shown: %q", got)
	}
}
