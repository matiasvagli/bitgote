package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/secret"
	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

const (
	setValue = "s3cr3t-value-for-tests-1"
	oldValue = "old-value-for-tests-0000"
)

// storedValue is what the vault holds for ref, compared without Reveal.
func storedValue(t *testing.T, v *vault.Vault, ref, want string) (matches bool, s secret.Secret) {
	t.Helper()
	r, err := secret.ParseRef(ref)
	if err != nil {
		t.Fatal(err)
	}
	s, err = v.Get(r)
	if err != nil {
		t.Fatalf("Get %s: %v", ref, err)
	}
	w, err := secret.NewValue([]byte(want))
	if err != nil {
		t.Fatal(err)
	}
	return s.Value.Equal(w), s
}

func TestSecretSetNew(t *testing.T) {
	testEnv(t)
	path := seedVault(t, nil)
	term := &fakeTerminal{hidden: [][]byte{[]byte(testPass), []byte(setValue)}}
	a, stdout, stderr := newTestApp(term)

	if err := runSecretSet(a, []string{"app/prod/TOKEN"}); err != nil {
		t.Fatalf("runSecretSet: %v", err)
	}

	ok, s := storedValue(t, reopenVault(t, path), "app/prod/TOKEN", setValue)
	if !ok {
		t.Error("the vault does not hold the value that was typed")
	}
	if s.Origin != secret.OriginSet || !s.Previous.IsZero() {
		t.Errorf("origin = %q, previous zero = %v, want set and no previous", s.Origin, s.Previous.IsZero())
	}
	if len(term.hidden) != 0 || len(term.asked) != 2 {
		t.Errorf("asked %q, want the passphrase and then the value", term.asked)
	}
	if !wiped(term.given) {
		t.Error("the passphrase or the value buffer was not wiped")
	}
	if want := "Guardé app/prod/TOKEN. No se muestra.\n"; stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout, want)
	}
	// The human sees how much arrived, in characters (not bytes), never what.
	if want := "✓ 24 caracteres recibidos\n"; term.out.String() != want {
		t.Errorf("terminal = %q, want %q", term.out.String(), want)
	}
	for name, out := range map[string]string{"stdout": stdout.String(), "stderr": stderr.String(), "terminal": term.out.String()} {
		if strings.Contains(out, setValue) {
			t.Errorf("%s shows the value", name)
		}
	}
}

func TestSecretSetExisting(t *testing.T) {
	tests := []struct {
		name     string
		confirm  bool
		wantErr  error
		wantNow  string
		wantPrev bool
	}{
		{"replace", true, nil, setValue, true},
		{"human says no", false, ErrNotConfirmed, oldValue, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			path := seedVault(t, map[string]string{"app/prod/TOKEN": oldValue})
			term := &fakeTerminal{
				hidden:   [][]byte{[]byte(testPass), []byte(setValue)},
				confirms: []bool{tt.confirm},
			}
			a, _, _ := newTestApp(term)

			err := runSecretSet(a, []string{"app/prod/TOKEN"})
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}

			ok, s := storedValue(t, reopenVault(t, path), "app/prod/TOKEN", tt.wantNow)
			if !ok {
				t.Errorf("the stored value is not %q", tt.wantNow)
			}
			if s.Previous.IsZero() == tt.wantPrev {
				t.Errorf("previous kept = %v, want %v", !s.Previous.IsZero(), tt.wantPrev)
			}
			if !tt.confirm && len(term.hidden) != 1 {
				t.Error("the value was read before the human confirmed the replacement")
			}
			if !wiped(term.given) {
				t.Error("a buffer was not wiped")
			}
		})
	}
}

func TestSecretSetSameValue(t *testing.T) {
	testEnv(t)
	path := seedVault(t, map[string]string{"app/prod/TOKEN": setValue})
	term := &fakeTerminal{
		hidden:   [][]byte{[]byte(testPass), []byte(setValue)},
		confirms: []bool{true},
	}
	a, _, _ := newTestApp(term)

	if err := runSecretSet(a, []string{"app/prod/TOKEN"}); !errors.Is(err, secret.ErrSameValue) {
		t.Fatalf("err = %v, want ErrSameValue", err)
	}
	if _, s := storedValue(t, reopenVault(t, path), "app/prod/TOKEN", setValue); !s.Previous.IsZero() {
		t.Error("rotating to the same value left a previous one")
	}
}

func TestSecretSetBadValue(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  error
	}{
		{"empty", "", secret.ErrValueEmpty},
		{"too short", "abc1234", secret.ErrValueTooShort},
		{"not utf-8", "valid-prefix-\xff\xfe-suffix", secret.ErrValueInvalid},
		{"nul byte", "valid-prefix-\x00-suffix", secret.ErrValueInvalid},
		{"too long", strings.Repeat("a", secret.MaxValueLen+1), tty.ErrTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			path := seedVault(t, nil)
			term := &fakeTerminal{hidden: [][]byte{[]byte(testPass), []byte(tt.value)}}
			a, stdout, stderr := newTestApp(term)

			err := runSecretSet(a, []string{"app/prod/TOKEN"})
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			// The error can name a reference but never the value.
			if tt.value != "" {
				for name, out := range map[string]string{"error": message(err), "stdout": stdout.String(), "stderr": stderr.String()} {
					if strings.Contains(out, tt.value) {
						t.Errorf("%s shows the value", name)
					}
				}
			}
			v := reopenVault(t, path)
			if _, err := v.Get(secret.Ref{Project: "app", Env: "prod", Name: "TOKEN"}); !errors.Is(err, vault.ErrNotFound) {
				t.Errorf("Get after a refused value: %v, want ErrNotFound", err)
			}
		})
	}
}

// A reference goes unredacted to the vault, the audit log and the terminal:
// one that holds the value it is given is refused, in any form the proxy
// hides.
func TestSecretSetRefHoldsValue(t *testing.T) {
	const held = "hunter2hunter2"
	tests := []struct {
		name  string
		seed  map[string]string
		ref   string
		value string
	}{
		{"name holds the value", nil, "app/prod/POSTGRES_USER", "postgres"},
		{"name is the value", nil, "app/prod/HUNTER2HUNTER2", held},
		{"in hex", nil, "app/prod/X_706f7374677265735f", "postgres_"},
		{"in base64", nil, "app/prod/X_aHVudGVyMmh1bnRlcjI", held},
		{"project is the value", nil, "postgres/prod/USER", "postgres"},
		{"across environment and name", nil, "app/prod/USER", "prod/user"},
		{"name holds another secret's value", map[string]string{"other/prod/DB_PASS": held}, "app/prod/HUNTER2HUNTER2", importA},
		{"value is in another secret's name", map[string]string{"other/prod/HUNTER2HUNTER2": oldValue}, "app/prod/DB_PASS", held},
		{"replacing an existing one",
			map[string]string{"other/prod/HUNTER2HUNTER2": importA, "app/prod/DB_PASS": oldValue}, "app/prod/DB_PASS", held},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			path := seedVault(t, tt.seed)
			_, exists := tt.seed[tt.ref]
			confirms := []bool{}
			if exists {
				confirms = []bool{true}
			}
			term := &fakeTerminal{hidden: [][]byte{[]byte(testPass), []byte(tt.value)}, confirms: confirms}
			a, stdout, _ := newTestApp(term)

			err := runSecretSet(a, []string{tt.ref})
			if !errors.Is(err, vault.ErrRefHoldsValue) {
				t.Fatalf("err = %v, want vault.ErrRefHoldsValue", err)
			}
			// The ref holds a value: naming it would show it.
			for _, out := range []string{err.Error(), message(err)} {
				if low := strings.ToLower(out); strings.Contains(low, strings.ToLower(tt.value)) || strings.Contains(low, strings.ToLower(tt.ref)) {
					t.Errorf("%q shows the value or the ref", out)
				}
			}
			// The way out when the value is no secret, or an old ref holds it.
			for _, want := range []string{"--except", "secret rm"} {
				if !strings.Contains(message(err), want) {
					t.Errorf("message does not say %q", want)
				}
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want nothing", stdout)
			}
			if !wiped(term.given) {
				t.Error("the value buffer was not wiped")
			}
			v := reopenVault(t, path)
			if exists {
				if ok, _ := storedValue(t, v, tt.ref, oldValue); !ok {
					t.Error("the old value was replaced")
				}
				return
			}
			r, _ := secret.ParseRef(tt.ref)
			if _, err := v.Get(r); !errors.Is(err, vault.ErrNotFound) {
				t.Errorf("Get after a refused value: %v, want ErrNotFound", err)
			}
		})
	}
}

func TestSecretSetErrors(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		pass      string
		seed      bool
		want      error
		wantAsked int
	}{
		{"no argument", nil, testPass, true, ErrUsage, 0},
		{"two arguments", []string{"app/prod/A", "app/prod/B"}, testPass, true, ErrUsage, 0},
		{"value as argument", []string{"app/prod/TOKEN", "hunter2hunter2"}, testPass, true, ErrUsage, 0},
		{"bad reference", []string{"nope"}, testPass, true, secret.ErrInvalidRef, 0},
		{"wrong passphrase", []string{"app/prod/TOKEN"}, "not-the-passphrase", true, vault.ErrWrongPassphrase, 1},
		{"no vault", []string{"app/prod/TOKEN"}, testPass, false, vault.ErrNoVault, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			if tt.seed {
				seedVault(t, nil)
			}
			term := &fakeTerminal{hidden: [][]byte{[]byte(tt.pass), []byte(setValue)}}
			a, _, _ := newTestApp(term)

			if err := runSecretSet(a, tt.args); !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if len(term.asked) != tt.wantAsked {
				t.Errorf("asked %q, want %d question(s): the value is only read after unlocking", term.asked, tt.wantAsked)
			}
		})
	}
}

func TestSecretSetTerminalError(t *testing.T) {
	testEnv(t)
	seedVault(t, nil)
	// The passphrase is fine; the human hits ^C when asked for the value.
	term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}}
	a, _, _ := newTestApp(term)

	if err := runSecretSet(a, []string{"app/prod/TOKEN"}); !errors.Is(err, tty.ErrCanceled) {
		t.Fatalf("err = %v, want ErrCanceled", err)
	}
}

// The count is of characters: "ñ" is one, though it takes two bytes.
func TestSecretSetCountsCharacters(t *testing.T) {
	testEnv(t)
	seedVault(t, nil)
	term := &fakeTerminal{hidden: [][]byte{[]byte(testPass), []byte("ñandú-token-0123456789")}}
	a, _, _ := newTestApp(term)
	if err := runSecretSet(a, []string{"app/prod/TOKEN"}); err != nil {
		t.Fatalf("runSecretSet: %v", err)
	}
	if want := "✓ 22 caracteres recibidos\n"; term.out.String() != want {
		t.Errorf("terminal = %q, want %q", term.out.String(), want)
	}
}
