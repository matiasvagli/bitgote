package cli

import (
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/matiasvagli/bitgote/internal/secret"
	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

func init() {
	commands = append(commands, command{
		name: "secret set", args: "<ref>", help: "guarda un valor que tipeás vos, sin eco; nunca lo muestra",
		run: runSecretSet,
	})
}

func runSecretSet(a *app, args []string) error {
	rest, err := parseFlags("secret set", args, 1, 1, nil)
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
	if err := checkCanSave(); err != nil {
		return err
	}
	err = a.withTerminal(func(t terminal) error {
		v, err := unlock(t, path)
		if err != nil {
			return err
		}
		defer v.Close()

		// Ask about replacing before reading the value, so it is not in
		// memory while the human decides.
		s, err := v.Get(ref)
		exists := err == nil
		switch {
		case exists:
			ok, err := t.Confirm(ref.String() + " ya existe. ¿Reemplazar su valor? El anterior queda guardado.")
			if err != nil {
				return err
			}
			if !ok {
				return ErrNotConfirmed
			}
		case !errors.Is(err, vault.ErrNotFound):
			return err
		}

		// The only place a value enters: /dev/tty, never argv or stdin.
		raw, err := t.ReadHidden("Valor de "+ref.String()+" (no se ve): ", secret.MaxValueLen)
		if err != nil {
			return err
		}
		defer clear(raw)
		value, err := secret.NewValue(raw)
		if err != nil {
			return err
		}
		// So the human knows the paste arrived: the screen only shows stars.
		if err := t.Print(fmt.Sprintf("✓ %d caracteres recibidos\n", utf8.RuneCount(raw))); err != nil {
			return err
		}

		if exists {
			if err := s.Rotate(value, secret.OriginSet, a.now()); err != nil {
				return fmt.Errorf("rotate %s: %w", ref, err)
			}
		} else if s, err = secret.New(ref, value, secret.OriginSet, a.now()); err != nil {
			return fmt.Errorf("new %s: %w", ref, err)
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
	fmt.Fprintf(a.stdout, "Guardé %s. No se muestra.\n", tty.Clean(ref.String()))
	return nil
}
