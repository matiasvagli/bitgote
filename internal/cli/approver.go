package cli

import (
	"context"
	"fmt"

	"github.com/matiasvagli/bitgote/internal/proxy"
	"github.com/matiasvagli/bitgote/internal/tty"
)

// ttyApprover asks the proxy's questions in the human's terminal. Method,
// host and path come from the agent; the terminal cleans the question
// before showing it.
type ttyApprover struct {
	t terminal
}

func (a ttyApprover) ApproveSecret(ctx context.Context, p proxy.SecretPrompt) (proxy.Answer, error) {
	options := "[s]í una vez / [t]oda la sesión / [n]o"
	if p.Always {
		options = "[s]í / [n]o"
	}
	q := fmt.Sprintf("¿Usar %s en %s %s%s? %s: ", p.Ref, p.Method, p.Host, p.Path, options)
	return answer(a.t.Approve(ctx, q))
}

func (a ttyApprover) ApproveHost(ctx context.Context, host string) (proxy.Answer, error) {
	q := fmt.Sprintf("¿Conectar a %s? [s]í una vez / [t]oda la sesión / [n]o: ", host)
	return answer(a.t.Approve(ctx, q))
}

// answer maps the terminal's choice to the proxy's answer. An error, or a
// choice it doesn't know, is no.
func answer(c tty.Choice, err error) (proxy.Answer, error) {
	if err != nil {
		return proxy.AnswerNo, err
	}
	switch c {
	case tty.ChoiceOnce:
		return proxy.AnswerOnce, nil
	case tty.ChoiceSession:
		return proxy.AnswerSession, nil
	}
	return proxy.AnswerNo, nil
}
