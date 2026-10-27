package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/vault"
)

// The file only knows its own values: the vault refuses a name that holds
// one of the others, or a value another secret's name holds, and nothing
// is saved.
func TestSecretImportEnvRefHoldsVaultValue(t *testing.T) {
	tests := []struct {
		name string
		seed map[string]string
		file string
	}{
		{"name holds a value of the vault", map[string]string{"other/prod/DB_PASS": heldValue},
			"HELDVALUE12_URL=" + importA + "\nB=" + importB + "\n"},
		{"value is in a name of the vault", map[string]string{"other/prod/HELDVALUE12": oldValue},
			"DB_PASS=" + heldValue + "\nB=" + importB + "\n"},
		{"destination holds a value of the vault", map[string]string{"other/prod/DB_PASS": "app/prod/b"},
			"B=" + importB + "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			path := seedVault(t, tt.seed)
			term := importTerminal(true)
			a, stdout, stderr := newTestApp(term)

			err := runImport(t, a, envFile(t, tt.file), "app/prod")
			if !errors.Is(err, vault.ErrRefHoldsValue) {
				t.Fatalf("err = %v, want vault.ErrRefHoldsValue", err)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want nothing", stdout)
			}
			checkNotStored(t, path, "HELDVALUE12_URL", "DB_PASS", "B")
			// The question names the variables: it comes after the check,
			// or it would show the name the vault refuses.
			if len(term.asked) != 1 {
				t.Errorf("asked %q, want only the passphrase", term.asked)
			}
			checkNoValues(t, map[string]string{"error": err.Error(), "message": message(err), "stderr": stderr.String(),
				"terminal": strings.Join(term.asked, "\n") + term.out.String()})
		})
	}
}

// The question and the output also name what is not stored: short variables
// and those left out by --except are checked against the vault too, before
// asking.
func TestSecretImportEnvShownNameHoldsVaultValue(t *testing.T) {
	const name = "X_" + heldName
	tests := []struct {
		name string
		args []string
		file string
	}{
		{"short", nil, name + "=" + importShort + "\nB=" + importB + "\n"},
		{"left out by --except", []string{"--except", name}, name + "=" + importA + "\nB=" + importB + "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			path := seedVault(t, map[string]string{"other/prod/DB_PASS": heldValue})
			term := importTerminal(true)
			a, stdout, stderr := newTestApp(term)

			err := runImport(t, a, append(tt.args, envFile(t, tt.file), "app/prod")...)
			if !errors.Is(err, vault.ErrRefHoldsValue) {
				t.Fatalf("err = %v, want vault.ErrRefHoldsValue", err)
			}
			if len(term.asked) != 1 {
				t.Errorf("asked %q, want only the passphrase", term.asked)
			}
			checkNotStored(t, path, "B")
			outs := map[string]string{"error": err.Error(), "message": message(err), "stdout": stdout.String(),
				"stderr": stderr.String(), "terminal": strings.Join(term.asked, "\n") + term.out.String()}
			checkNoValues(t, outs)
			for where, out := range outs {
				if strings.Contains(strings.ToUpper(out), heldName) {
					t.Errorf("%s names %s: %q", where, name, out)
				}
			}
		})
	}
}

// A line left out for $ is told by its number only: with nothing to import
// the notice goes out before the vault is open, and couldn't be checked.
func TestSecretImportEnvLeftOutUnnamed(t *testing.T) {
	const name = "X_" + heldName
	for _, file := range []string{
		name + "=a$b\n",
		name + "=a$b\nB=" + importB + "\n",
	} {
		testEnv(t)
		seedVault(t, map[string]string{"other/prod/DB_PASS": heldValue})
		term := importTerminal(true)
		a, stdout, stderr := newTestApp(term)
		err := runImport(t, a, envFile(t, file), "app/prod")
		outs := map[string]string{"stdout": stdout.String(), "stderr": stderr.String(),
			"terminal": strings.Join(term.asked, "\n") + term.out.String()}
		if err != nil {
			outs["error"], outs["message"] = err.Error(), message(err)
		}
		for where, out := range outs {
			if strings.Contains(strings.ToUpper(out), heldName) {
				t.Errorf("%s names %s: %q", where, name, out)
			}
			if strings.Contains(out, "Quedan afuera") && !strings.Contains(out, "línea 1") {
				t.Errorf("%s doesn't give the line: %q", where, out)
			}
		}
	}
}
