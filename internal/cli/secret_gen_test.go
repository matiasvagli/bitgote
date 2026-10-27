package cli

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/matiasvagli/bitgote/internal/secret"
	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

// seedVault creates the test vault at the default path (testEnv must have
// run) holding the given secrets, ref to value, and returns the path.
func seedVault(t *testing.T, secrets map[string]string) string {
	t.Helper()
	path, err := vault.DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.Create(path, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	for r, val := range secrets {
		ref, err := secret.ParseRef(r)
		if err != nil {
			t.Fatal(err)
		}
		value, err := secret.NewValue([]byte(val))
		if err != nil {
			t.Fatal(err)
		}
		s, err := secret.New(ref, value, secret.OriginSet, time.Date(2026, 1, 2, 3, 4, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		if err := v.Put(s); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	return path
}

// reopenVault opens the vault again, to see what a command saved.
func reopenVault(t *testing.T, path string) *vault.Vault {
	t.Helper()
	v, err := vault.Open(path, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Close() })
	return v
}

func TestSecretGen(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want int
	}{
		{"default length", []string{"app/prod/TOKEN"}, 48},
		{"length 20", []string{"--length", "20", "app/prod/TOKEN"}, 20},
		{"min length", []string{"--length", "16", "app/prod/TOKEN"}, 16},
		{"max length", []string{"--length=256", "app/prod/TOKEN"}, 256},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			path := seedVault(t, nil)
			term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}}
			a, stdout, stderr := newTestApp(term)
			if err := runSecretGen(a, tt.args); err != nil {
				t.Fatalf("runSecretGen: %v", err)
			}
			if len(term.asked) != 1 {
				t.Errorf("asked %q, want only the passphrase", term.asked)
			}
			if !wiped(term.given) {
				t.Error("passphrase buffer not wiped")
			}
			want := "Generé app/prod/TOKEN (" + strconv.Itoa(tt.want) + " caracteres) y lo guardé. No se muestra.\n"
			if stdout.String() != want {
				t.Errorf("stdout = %q, want %q", stdout, want)
			}
			if stderr.Len() != 0 {
				t.Errorf("stderr = %q, want empty", stderr)
			}
			v := reopenVault(t, path)
			s, err := v.Get(secret.Ref{Project: "app", Env: "prod", Name: "TOKEN"})
			if err != nil {
				t.Fatal(err)
			}
			if s.Origin != secret.OriginGenerated {
				t.Errorf("origin = %q, want generated", s.Origin)
			}
			if !s.CreatedAt.Equal(a.now()) || !s.UpdatedAt.Equal(a.now()) {
				t.Errorf("dates = %v, %v, want %v", s.CreatedAt, s.UpdatedAt, a.now())
			}
			if !s.Previous.IsZero() {
				t.Error("new secret has a previous value")
			}
		})
	}
}

func TestSecretGenBadLength(t *testing.T) {
	for _, length := range []string{"5", "300", "0", "-1", "15", "257"} {
		t.Run(length, func(t *testing.T) {
			testEnv(t)
			path := seedVault(t, nil)
			term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}}
			a, stdout, _ := newTestApp(term)
			err := runSecretGen(a, []string{"--length", length, "app/prod/TOKEN"})
			if !errors.Is(err, secret.ErrInvalidLength) {
				t.Fatalf("error = %v, want ErrInvalidLength", err)
			}
			if len(term.asked) != 0 {
				t.Errorf("asked %q before failing", term.asked)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout)
			}
			infos, err := reopenVault(t, path).List("")
			if err != nil || len(infos) != 0 {
				t.Errorf("vault changed: %v, %v", infos, err)
			}
		})
	}
}

func TestSecretGenUsage(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"no args", nil},
		{"two refs", []string{"app/prod/A", "app/prod/B"}},
		{"unknown flag", []string{"--yes", "app/prod/A"}},
		{"length not a number", []string{"--length", "x", "app/prod/A"}},
		{"flag after ref", []string{"app/prod/A", "--length", "20"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			term := &fakeTerminal{}
			a, _, _ := newTestApp(term)
			if err := runSecretGen(a, tt.args); !errors.Is(err, ErrUsage) {
				t.Fatalf("error = %v, want ErrUsage", err)
			}
			if len(term.asked) != 0 {
				t.Errorf("asked %q", term.asked)
			}
		})
	}
}

func TestSecretGenBadRef(t *testing.T) {
	testEnv(t)
	term := &fakeTerminal{}
	a, _, _ := newTestApp(term)
	if err := runSecretGen(a, []string{"no-es-una-ref"}); !errors.Is(err, secret.ErrInvalidRef) {
		t.Fatalf("error = %v, want ErrInvalidRef", err)
	}
	if len(term.asked) != 0 {
		t.Errorf("asked %q", term.asked)
	}
}

func TestSecretGenExisting(t *testing.T) {
	const old = "valor-viejo-reconocible"
	ref := secret.Ref{Project: "app", Env: "prod", Name: "TOKEN"}
	oldValue, err := secret.NewValue([]byte(old))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("confirmed", func(t *testing.T) {
		testEnv(t)
		path := seedVault(t, map[string]string{"app/prod/TOKEN": old})
		term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{true}}
		a, stdout, stderr := newTestApp(term)
		if err := runSecretGen(a, []string{"app/prod/TOKEN"}); err != nil {
			t.Fatalf("runSecretGen: %v", err)
		}
		if len(term.asked) != 2 || !strings.Contains(term.asked[1], "app/prod/TOKEN ya existe") {
			t.Errorf("asked %q", term.asked)
		}
		for _, out := range []string{stdout.String(), stderr.String()} {
			if strings.Contains(out, old) {
				t.Errorf("output leaks the old value: %q", out)
			}
		}
		v := reopenVault(t, path)
		s, err := v.Get(ref)
		if err != nil {
			t.Fatal(err)
		}
		if s.Origin != secret.OriginGenerated || s.Value.Equal(oldValue) || !s.Previous.Equal(oldValue) {
			t.Errorf("secret not rotated: origin %q", s.Origin)
		}
		infos, err := v.List("app")
		if err != nil || len(infos) != 1 || !infos[0].HasPrevious {
			t.Errorf("List = %+v, %v, want one with HasPrevious", infos, err)
		}
	})

	t.Run("declined", func(t *testing.T) {
		testEnv(t)
		path := seedVault(t, map[string]string{"app/prod/TOKEN": old})
		term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{false}}
		a, stdout, _ := newTestApp(term)
		if err := runSecretGen(a, []string{"app/prod/TOKEN"}); !errors.Is(err, ErrNotConfirmed) {
			t.Fatalf("error = %v, want ErrNotConfirmed", err)
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout = %q, want empty", stdout)
		}
		s, err := reopenVault(t, path).Get(ref)
		if err != nil {
			t.Fatal(err)
		}
		if s.Origin != secret.OriginSet || !s.Value.Equal(oldValue) || !s.Previous.IsZero() {
			t.Error("secret changed without confirmation")
		}
	})

	t.Run("confirm fails", func(t *testing.T) {
		testEnv(t)
		path := seedVault(t, map[string]string{"app/prod/TOKEN": old})
		term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}}
		a, _, _ := newTestApp(term)
		if err := runSecretGen(a, []string{"app/prod/TOKEN"}); !errors.Is(err, tty.ErrCanceled) {
			t.Fatalf("error = %v, want ErrCanceled", err)
		}
		s, err := reopenVault(t, path).Get(ref)
		if err != nil || !s.Value.Equal(oldValue) {
			t.Errorf("secret changed: %v", err)
		}
	})
}

func TestSecretGenVaultErrors(t *testing.T) {
	t.Run("no vault", func(t *testing.T) {
		testEnv(t)
		term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}}
		a, _, _ := newTestApp(term)
		if err := runSecretGen(a, []string{"app/prod/TOKEN"}); !errors.Is(err, vault.ErrNoVault) {
			t.Fatalf("error = %v, want ErrNoVault", err)
		}
	})
	t.Run("wrong passphrase", func(t *testing.T) {
		testEnv(t)
		path := seedVault(t, nil)
		term := &fakeTerminal{hidden: [][]byte{[]byte("otra passphrase larga")}}
		a, _, _ := newTestApp(term)
		if err := runSecretGen(a, []string{"app/prod/TOKEN"}); !errors.Is(err, vault.ErrWrongPassphrase) {
			t.Fatalf("error = %v, want ErrWrongPassphrase", err)
		}
		if infos, err := reopenVault(t, path).List(""); err != nil || len(infos) != 0 {
			t.Errorf("vault changed: %v, %v", infos, err)
		}
		if !wiped(term.given) {
			t.Error("passphrase buffer not wiped")
		}
	})
	t.Run("no terminal", func(t *testing.T) {
		testEnv(t)
		a, _, _ := newTestApp(&fakeTerminal{})
		a.openTerminal = func() (terminal, error) { return nil, tty.ErrNoTerminal }
		if err := runSecretGen(a, []string{"app/prod/TOKEN"}); !errors.Is(err, tty.ErrNoTerminal) {
			t.Fatalf("error = %v, want ErrNoTerminal", err)
		}
	})
}

// A generated value is random, but the ref may hold another one of the
// vault: the error must not name it.
func TestSecretGenRefHoldsValue(t *testing.T) {
	testEnv(t)
	path := seedVault(t, map[string]string{"other/prod/DB_PASS": heldValue})
	term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}}
	a, stdout, _ := newTestApp(term)

	err := runSecretGen(a, []string{"app/prod/X_" + strings.ToUpper(heldValue)})
	if !errors.Is(err, vault.ErrRefHoldsValue) {
		t.Fatalf("err = %v, want vault.ErrRefHoldsValue", err)
	}
	if strings.Contains(strings.ToLower(err.Error()), heldValue) {
		t.Errorf("error %q shows the ref", err)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want nothing", stdout)
	}
	if _, err := reopenVault(t, path).Get(secret.Ref{Project: "app", Env: "prod", Name: "X_HELDVALUE12"}); !errors.Is(err, vault.ErrNotFound) {
		t.Errorf("Get = %v, want ErrNotFound", err)
	}
}
