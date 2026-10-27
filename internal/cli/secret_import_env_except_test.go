package cli

import (
	"errors"
	"strings"
	"testing"
)

// --except keeps variables that are not secrets out of the vault, so the
// proxy doesn't hide them everywhere.
func TestSecretImportEnvExcept(t *testing.T) {
	testEnv(t)
	path := seedVault(t, nil)
	file := envFile(t, "A="+importA+"\nNODE_ENV=production\nB="+importB+"\nPORT="+importShort+"\n")
	term := importTerminal(true)
	a, stdout, stderr := newTestApp(term)

	if err := runImport(t, a, "--except", "NODE_ENV", "--except", "B", file, "app/prod"); err != nil {
		t.Fatalf("import-env: %v", err)
	}

	if ok, _ := storedValue(t, reopenVault(t, path), "app/prod/A", importA); !ok {
		t.Error("A was not saved")
	}
	checkNotStored(t, path, "NODE_ENV", "B", "PORT")
	if len(term.asked) != 2 {
		t.Fatalf("asked %q, want the passphrase and then the confirmation", term.asked)
	}
	for name, out := range map[string]string{"question": term.asked[1], "stdout": stdout.String()} {
		if !strings.Contains(out, "por pedido: NODE_ENV, B") {
			t.Errorf("%s %q does not name the variables kept out", name, out)
		}
		if strings.Contains(out, "A, B") || strings.Contains(out, "Guardé app/prod/A, app/prod/B") {
			t.Errorf("%s %q says B is imported", name, out)
		}
	}
	checkNoValues(t, map[string]string{"stdout": stdout.String(), "stderr": stderr.String(),
		"terminal": term.out.String(), "question": strings.Join(term.asked, "\n")})
	if strings.Contains(stdout.String()+strings.Join(term.asked, ""), "production") {
		t.Error("the value of a variable kept out is shown")
	}
}

// Every --except is checked before the passphrase: a typo would import the
// variable it meant to keep out.
func TestSecretImportEnvExceptRefuses(t *testing.T) {
	const good = "A=" + importA + "\nNODE_ENV=production\nC=$HOME/" + importB + "\n" + heldName + "=" + heldValue + "\n"
	tests := []struct {
		name string
		args []string
		want error
	}{
		{"name not in the file", []string{"--except", "NODE_EVN"}, ErrExceptNotInFile},
		{"name of a line left out", []string{"--except", "C"}, ErrExceptNotInFile},
		{"name of a line whose name holds a value", []string{"--except", heldName}, ErrExceptNotInFile},
		{"names are case sensitive", []string{"--except", "node_env"}, ErrExceptNotInFile},
		{"bad name", []string{"--except", "NODE-ENV"}, ErrUsage},
		{"same name twice", []string{"--except", "NODE_ENV", "--except", "NODE_ENV"}, ErrUsage},
		{"nothing left", []string{"--except", "A", "--except", "NODE_ENV"}, ErrNothingToImport},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			path := seedVault(t, nil)
			term := importTerminal(true)
			a, _, _ := newTestApp(term)

			err := runImport(t, a, append(tt.args, envFile(t, good), "app/prod")...)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if len(term.asked) != 0 {
				t.Errorf("asked %q, want nothing: it fails before the passphrase", term.asked)
			}
			checkNotStored(t, path, "A", "NODE_ENV")
			if got := notedEnvFiles(t); len(got) != 0 {
				t.Errorf("noted %q, want nothing", got)
			}
		})
	}
}

// A short value is not saved anyway, but --except still takes it: the
// human may not know how long it is.
func TestSecretImportEnvExceptShort(t *testing.T) {
	testEnv(t)
	path := seedVault(t, nil)
	file := envFile(t, "A="+importA+"\nPORT="+importShort+"\n")
	term := importTerminal(true)
	a, stdout, _ := newTestApp(term)

	if err := runImport(t, a, "--except", "PORT", file, "app/prod"); err != nil {
		t.Fatalf("import-env: %v", err)
	}
	if ok, _ := storedValue(t, reopenVault(t, path), "app/prod/A", importA); !ok {
		t.Error("A was not saved")
	}
	checkNotStored(t, path, "PORT")
	for name, out := range map[string]string{"question": term.asked[1], "stdout": stdout.String()} {
		if !strings.Contains(out, "por pedido: PORT") || strings.Contains(out, "cortas") {
			t.Errorf("%s %q does not say PORT is kept out by request only", name, out)
		}
	}
}
