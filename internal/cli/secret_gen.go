package cli

import (
	"errors"
	"flag"
	"fmt"

	"github.com/matiasvagli/bitgote/internal/secret"
	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

func init() {
	commands = append(commands, command{
		name: "secret gen", args: "[--length N] <ref>", help: "genera un valor aleatorio y lo guarda; nunca lo muestra",
		run: runSecretGen,
	})
}

func runSecretGen(a *app, args []string) error {
	var length int
	rest, err := parseFlags("secret gen", args, 1, 1, func(fs *flag.FlagSet) {
		fs.IntVar(&length, "length", secret.DefaultGenLength, "largo del valor")
	})
	if err != nil {
		return err
	}
	ref, err := secret.ParseRef(rest[0])
	if err != nil {
		return err
	}
	// Generate before opening the terminal, to fail fast on a bad length.
	// The value only travels from here to New or Rotate.
	value, err := secret.Generate(length)
	if err != nil {
		return err
	}
	path, err := vault.DefaultPath()
	if err != nil {
		return err
	}
	// Before the passphrase, and again before saving: a proxy may have
	// opened while the human typed.
	if err := checkCanSave(); err != nil {
		return err
	}
	err = a.withTerminal(func(t terminal) error {
		v, err := unlock(t, path)
		if err != nil {
			return err
		}
		defer v.Close()

		s, err := v.Get(ref)
		switch {
		case err == nil:
			ok, err := t.Confirm(ref.String() + " ya existe. ¿Reemplazar su valor? El anterior queda guardado.")
			if err != nil {
				return err
			}
			if !ok {
				return ErrNotConfirmed
			}
			if err := s.Rotate(value, secret.OriginGenerated, a.now()); err != nil {
				return fmt.Errorf("rotate %s: %w", ref, err)
			}
		case errors.Is(err, vault.ErrNotFound):
			s, err = secret.New(ref, value, secret.OriginGenerated, a.now())
			if err != nil {
				return fmt.Errorf("new %s: %w", ref, err)
			}
		default:
			return err
		}
		if err := v.Put(s); err != nil {
			if errors.Is(err, vault.ErrRefHoldsValue) {
				return err // ref would show the value it holds
			}
			return fmt.Errorf("store %s: %w", ref, err)
		}
		return withProxyClosed(func() error {
			if err := v.Save(); err != nil {
				return fmt.Errorf("save vault: %w", err)
			}
			return nil
		})
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Generé %s (%d caracteres) y lo guardé. No se muestra.\n", tty.Clean(ref.String()), length)
	return nil
}
