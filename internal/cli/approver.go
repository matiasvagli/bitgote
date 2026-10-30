package cli

import (
	"context"
	"fmt"

	"github.com/matiasvagli/bitgote/internal/policy"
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
	options := "[s]í una vez / [t]oda la sesión para este método y ruta / [n]o"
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

// ApproveImport shows where the variables come from and where they go. All
// of it comes from the sealed policy, not from the agent.
func (a ttyApprover) ApproveImport(ctx context.Context, p proxy.ImportPrompt) (proxy.Answer, error) {
	i := p.Import
	from := "proyecto " + i.Project
	switch i.Provider {
	case policy.ProviderRailway:
		from += ", entorno " + i.Environment
		if i.Service != "" {
			from += ", servicio " + i.Service
		}
	case policy.ProviderVercel:
		if i.Team != "" {
			from += ", equipo " + i.Team
		}
		from += ", target " + i.Target
	}
	q := fmt.Sprintf("¿Importar %s desde %s (%s) a %s/%s/, con el token %s enviado a %s? [s]í / [n]o: ",
		i.Name, i.Provider, from, i.Token.Project, i.Into, i.Token, p.Host)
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
