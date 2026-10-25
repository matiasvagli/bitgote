package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/secret"
	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

func TestSecretRm(t *testing.T) {
	const val = "valor-secreto-reconocible"
	ref := secret.Ref{Project: "app", Env: "prod", Name: "TOKEN"}
	other := secret.Ref{Project: "app", Env: "prod", Name: "OTRO"}
	seed := map[string]string{"app/prod/TOKEN": val, "app/prod/OTRO": "otro-valor-reconocible"}

	t.Run("confirmed", func(t *testing.T) {
		testEnv(t)
		path := seedVault(t, seed)
		term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{true}}
		a, stdout, stderr := newTestApp(term)
		if err := runSecretRm(a, []string{"app/prod/TOKEN"}); err != nil {
			t.Fatalf("runSecretRm: %v", err)
		}
		if len(term.asked) != 2 || term.asked[1] != "¿Borrar app/prod/TOKEN? No se puede deshacer." {
			t.Errorf("asked %q", term.asked)
		}
		if stdout.String() != "Borré app/prod/TOKEN.\n" {
			t.Errorf("stdout = %q", stdout)
		}
		if strings.Contains(stdout.String()+stderr.String(), val) {
			t.Error("output leaks a value")
		}
		if !wiped(term.given) {
			t.Error("passphrase buffer not wiped")
		}
		v := reopenVault(t, path)
		if _, err := v.Get(ref); !errors.Is(err, vault.ErrNotFound) {
			t.Errorf("Get after rm = %v, want ErrNotFound", err)
		}
		if _, err := v.Get(other); err != nil {
			t.Errorf("other secret gone: %v", err)
		}
	})

	t.Run("declined", func(t *testing.T) {
		testEnv(t)
		path := seedVault(t, seed)
		term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{false}}
		a, stdout, _ := newTestApp(term)
		if err := runSecretRm(a, []string{"app/prod/TOKEN"}); !errors.Is(err, ErrNotConfirmed) {
			t.Fatalf("error = %v, want ErrNotConfirmed", err)
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout = %q, want empty", stdout)
		}
		if _, err := reopenVault(t, path).Get(ref); err != nil {
			t.Errorf("secret gone: %v", err)
		}
	})

	t.Run("confirm fails", func(t *testing.T) {
		testEnv(t)
		path := seedVault(t, seed)
		term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}}
		a, _, _ := newTestApp(term)
		if err := runSecretRm(a, []string{"app/prod/TOKEN"}); !errors.Is(err, tty.ErrCanceled) {
			t.Fatalf("error = %v, want ErrCanceled", err)
		}
		if _, err := reopenVault(t, path).Get(ref); err != nil {
			t.Errorf("secret gone: %v", err)
		}
	})

	t.Run("missing", func(t *testing.T) {
		testEnv(t)
		seedVault(t, seed)
		term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{true}}
		a, stdout, _ := newTestApp(term)
		err := runSecretRm(a, []string{"app/prod/NADA"})
		if !errors.Is(err, vault.ErrNotFound) {
			t.Fatalf("error = %v, want ErrNotFound", err)
		}
		if len(term.asked) != 1 || len(term.confirms) != 1 {
			t.Errorf("asked %q, want only the passphrase", term.asked)
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout = %q, want empty", stdout)
		}
	})
}

func TestSecretRmErrors(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		setup func(t *testing.T)
		pass  string
		want  error
		asked int
	}{
		{"no args", nil, nil, testPass, ErrUsage, 0},
		{"two args", []string{"app/prod/A", "app/prod/B"}, nil, testPass, ErrUsage, 0},
		{"flag", []string{"--yes", "app/prod/A"}, nil, testPass, ErrUsage, 0},
		{"bad ref", []string{"nope"}, nil, testPass, secret.ErrInvalidRef, 0},
		{"no vault", []string{"app/prod/A"}, nil, testPass, vault.ErrNoVault, 1},
		{"wrong passphrase", []string{"app/prod/A"}, func(t *testing.T) { seedVault(t, map[string]string{"app/prod/A": "valor-reconocible"}) }, "otra passphrase larga", vault.ErrWrongPassphrase, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			if tt.setup != nil {
				tt.setup(t)
			}
			term := &fakeTerminal{hidden: [][]byte{[]byte(tt.pass)}, confirms: []bool{true}}
			a, stdout, _ := newTestApp(term)
			if err := runSecretRm(a, tt.args); !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
			if len(term.asked) != tt.asked {
				t.Errorf("asked %q, want %d questions", term.asked, tt.asked)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout)
			}
		})
	}
}
