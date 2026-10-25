package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/secret"
	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

func TestSecretLs(t *testing.T) {
	const (
		valA = "valor-secreto-AAAA"
		valB = "valor-secreto-BBBB"
		valC = "valor-secreto-CCCC"
	)
	secrets := map[string]string{
		"app/prod/API_URL": valA,
		"app/dev/TOKEN":    valB,
		"otro/prod/DB":     valC,
	}
	tests := []struct {
		name string
		args []string
		want []string
		not  []string
	}{
		{
			name: "all",
			want: []string{"REFERENCIA", "ORIGEN", "CREADO", "ACTUALIZADO", "ANTERIOR",
				"app/dev/TOKEN", "app/prod/API_URL", "otro/prod/DB", "set", "2026-01-02 03:04", "no"},
		},
		{
			name: "project",
			args: []string{"app"},
			want: []string{"app/dev/TOKEN", "app/prod/API_URL"},
			not:  []string{"otro/prod/DB"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			seedVault(t, secrets)
			term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}}
			a, stdout, stderr := newTestApp(term)
			if err := runSecretLs(a, tt.args); err != nil {
				t.Fatalf("runSecretLs: %v", err)
			}
			out := stdout.String()
			for _, w := range tt.want {
				if !strings.Contains(out, w) {
					t.Errorf("stdout lacks %q:\n%s", w, out)
				}
			}
			for _, n := range tt.not {
				if strings.Contains(out, n) {
					t.Errorf("stdout has %q:\n%s", n, out)
				}
			}
			for _, v := range []string{valA, valB, valC} {
				if strings.Contains(out, v) || strings.Contains(stderr.String(), v) {
					t.Errorf("output leaks a value (%q)", v)
				}
			}
			if lines := strings.Count(out, "\n"); lines != 1+strings.Count(strings.Join(tt.want, " "), "app/")+strings.Count(strings.Join(tt.want, " "), "otro/") {
				t.Errorf("unexpected number of lines (%d):\n%s", lines, out)
			}
			if !wiped(term.given) {
				t.Error("passphrase buffer not wiped")
			}
		})
	}
}

func TestSecretLsPrevious(t *testing.T) {
	testEnv(t)
	seedVault(t, map[string]string{"app/prod/TOKEN": "valor-viejo-reconocible"})
	term := &fakeTerminal{hidden: [][]byte{[]byte(testPass), []byte(testPass)}, confirms: []bool{true}}
	a, stdout, _ := newTestApp(term)
	if err := runSecretGen(a, []string{"app/prod/TOKEN"}); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := runSecretLs(a, nil); err != nil {
		t.Fatalf("runSecretLs: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[1], "generated") || !strings.HasSuffix(lines[1], "sí") {
		t.Errorf("stdout:\n%s", stdout)
	}
}

func TestSecretLsEmpty(t *testing.T) {
	tests := []struct {
		args []string
		want string
	}{
		{nil, "No hay secretos.\n"},
		{[]string{"app"}, "No hay secretos en app.\n"},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, ""), func(t *testing.T) {
			testEnv(t)
			seedVault(t, nil)
			a, stdout, _ := newTestApp(&fakeTerminal{hidden: [][]byte{[]byte(testPass)}})
			if err := runSecretLs(a, tt.args); err != nil {
				t.Fatal(err)
			}
			if stdout.String() != tt.want {
				t.Errorf("stdout = %q, want %q", stdout, tt.want)
			}
		})
	}
}

func TestSecretLsErrors(t *testing.T) {
	tests := []struct {
		name  string
		args  []string
		setup func(t *testing.T)
		pass  string
		want  error
		asked int
	}{
		{"too many args", []string{"a", "b"}, nil, testPass, ErrUsage, 0},
		{"flag", []string{"--all"}, nil, testPass, ErrUsage, 0},
		{"invalid project", []string{"App/Prod"}, func(t *testing.T) { seedVault(t, nil) }, testPass, secret.ErrInvalidRef, 0},
		{"no vault", nil, nil, testPass, vault.ErrNoVault, 1},
		{"wrong passphrase", nil, func(t *testing.T) { seedVault(t, nil) }, "otra passphrase larga", vault.ErrWrongPassphrase, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			if tt.setup != nil {
				tt.setup(t)
			}
			term := &fakeTerminal{hidden: [][]byte{[]byte(tt.pass)}}
			a, stdout, _ := newTestApp(term)
			if err := runSecretLs(a, tt.args); !errors.Is(err, tt.want) {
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

func TestSecretLsNoTerminal(t *testing.T) {
	testEnv(t)
	a, _, _ := newTestApp(&fakeTerminal{})
	a.openTerminal = func() (terminal, error) { return nil, tty.ErrNoTerminal }
	if err := runSecretLs(a, nil); !errors.Is(err, tty.ErrNoTerminal) {
		t.Fatalf("error = %v, want ErrNoTerminal", err)
	}
}
