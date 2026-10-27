package cli

import (
	"fmt"

	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

func init() {
	commands = append(commands, command{
		name: "policy approve", args: "[archivo]", help: "muestra el resumen de reglas y sella la política con confirmación",
		run: runPolicyApprove,
	})
}

func runPolicyApprove(a *app, args []string) error {
	rest, err := parseFlags("policy approve", args, 0, 1, nil)
	if err != nil {
		return err
	}
	path := policyFile
	if len(rest) == 1 {
		path = rest[0]
	}
	// One read: what the human sees and what gets sealed are the same bytes.
	p, err := readPolicy(path)
	if err != nil {
		return err
	}
	vaultPath, err := vault.DefaultPath()
	if err != nil {
		return err
	}

	// A running proxy applies the policy it read when it started and never
	// rereads the seal: a new seal now would leave the vault approving a
	// policy that is not the one in force. Before the passphrase, and again
	// before saving: a proxy may have opened while the human decided.
	if err := checkProxyClosed(); err != nil {
		return err
	}
	fp := p.Fingerprint()
	approved := false
	err = a.withTerminal(func(t terminal) error {
		v, err := unlock(t, vaultPath)
		if err != nil {
			return err
		}
		defer v.Close()

		seal, err := v.Seal(p.Project())
		if err != nil {
			return fmt.Errorf("read seal: %w", err)
		}
		if seal == fp {
			return nil
		}
		if err := t.Print(summary(p)); err != nil {
			return fmt.Errorf("show summary: %w", err)
		}
		ok, err := t.Confirm("¿Aprobar esta política para el proyecto " + tty.Clean(p.Project()) + "?")
		if err != nil {
			return err
		}
		if !ok {
			return ErrNotConfirmed
		}
		if err := checkProxyClosed(); err != nil {
			return err
		}
		if err := v.SetSeal(p.Project(), fp); err != nil {
			return fmt.Errorf("set seal: %w", err)
		}
		if err := v.Save(); err != nil {
			return fmt.Errorf("save vault: %w", err)
		}
		approved = true
		return nil
	})
	if err != nil {
		return err
	}
	if !approved {
		fmt.Fprintln(a.stdout, "La política ya estaba aprobada; no cambió nada.")
		return nil
	}
	fmt.Fprintf(a.stdout, "Política aprobada: %s.\n", fp[:12])
	return nil
}
