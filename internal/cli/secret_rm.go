package cli

import (
	"fmt"

	"github.com/matiasvagli/bitgote/internal/secret"
	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

func init() {
	commands = append(commands, command{
		name: "secret rm", args: "<ref>", help: "borra un secreto, con confirmación",
		run: runSecretRm,
	})
}

func runSecretRm(a *app, args []string) error {
	rest, err := parseFlags("secret rm", args, 1, 1, nil)
	if err != nil {
		return err
	}
	ref, err := secret.ParseRef(rest[0])
	if err != nil {
		return err
	}
	path, err := vault.DefaultPath()
	if err != nil {
		return err
	}
	// Before the passphrase, and again before saving: a proxy may have
	// opened while the human typed.
	if err := checkProxyClosed(); err != nil {
		return err
	}
	err = a.withTerminal(func(t terminal) error {
		v, err := unlock(t, path)
		if err != nil {
			return err
		}
		defer v.Close()
		if _, err := v.Get(ref); err != nil {
			return err
		}
		ok, err := t.Confirm("¿Borrar " + ref.String() + "? No se puede deshacer.")
		if err != nil {
			return err
		}
		if !ok {
			return ErrNotConfirmed
		}
		if err := v.Delete(ref); err != nil {
			return err
		}
		if err := checkProxyClosed(); err != nil {
			return err
		}
		if err := v.Save(); err != nil {
			return fmt.Errorf("save vault: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Borré %s.\n", tty.Clean(ref.String()))
	return nil
}
