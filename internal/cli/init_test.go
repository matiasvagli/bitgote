package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/secret"
	"github.com/matiasvagli/bitgote/internal/vault"
)

const initPass = "una passphrase larga"

func twoPass() [][]byte {
	return [][]byte{[]byte(initPass), []byte(initPass)}
}

func TestInitHappyPath(t *testing.T) {
	tests := []struct {
		name        string
		dir         string // base name of the working directory
		args        []string
		wantProject string
	}{
		{"flag", "work", []string{"--project", "zona"}, "zona"},
		{"from directory", "MiProyecto", nil, "miproyecto"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			dir := filepath.Join(t.TempDir(), tt.dir)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			t.Chdir(dir)

			term := &fakeTerminal{hidden: twoPass()}
			a, stdout, stderr := newTestApp(term)
			if code := a.run(append([]string{"init"}, tt.args...)); code != exitOK {
				t.Fatalf("exit = %d, stderr = %q", code, stderr.String())
			}

			path, err := vault.DefaultPath()
			if err != nil {
				t.Fatal(err)
			}
			v, err := vault.Open(path, []byte(initPass))
			if err != nil {
				t.Fatalf("open the new vault: %v", err)
			}
			v.Close()

			raw, err := os.ReadFile(policyFile)
			if err != nil {
				t.Fatal(err)
			}
			p, err := policy.Parse(raw)
			if err != nil {
				t.Fatalf("template does not parse: %v", err)
			}
			if p.Project() != tt.wantProject {
				t.Errorf("project = %q, want %q", p.Project(), tt.wantProject)
			}
			fi, err := os.Stat(policyFile)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o644 {
				t.Errorf("mode = %v, want 0644", fi.Mode().Perm())
			}
			if !wiped(term.given) {
				t.Error("passphrase buffers not wiped")
			}
			out := stdout.String()
			for _, want := range []string{"Bóveda creada en " + path, "Escribí bitgote.yaml", "bitgote policy approve"} {
				if !strings.Contains(out, want) {
					t.Errorf("stdout missing %q: %q", want, out)
				}
			}
			if strings.Contains(out+stderr.String(), initPass) {
				t.Error("output contains the passphrase")
			}
		})
	}
}

func TestInitFailsWithoutSideEffects(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		hidden    [][]byte
		preVault  bool
		wantErr   error
		wantAsked bool
	}{
		{"passphrases differ", []string{"--project", "zona"}, [][]byte{[]byte(initPass), []byte(initPass + "x")}, false, ErrMismatch, true},
		{"vault exists", []string{"--project", "zona"}, twoPass(), true, vault.ErrExists, false},
		{"invalid project", []string{"--project", "Mal Nombre"}, twoPass(), false, secret.ErrInvalidRef, false},
		{"positional argument", []string{"zona"}, twoPass(), false, ErrUsage, false},
		{"unknown flag", []string{"--yes"}, twoPass(), false, ErrUsage, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			t.Chdir(t.TempDir())
			path, err := vault.DefaultPath()
			if err != nil {
				t.Fatal(err)
			}
			if tt.preVault {
				v, err := vault.Create(path, []byte(initPass))
				if err != nil {
					t.Fatal(err)
				}
				v.Close()
			}
			before, _ := os.ReadFile(path)

			term := &fakeTerminal{hidden: tt.hidden}
			a, _, _ := newTestApp(term)
			err = runInit(a, tt.args)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
			if (len(term.asked) > 0) != tt.wantAsked {
				t.Errorf("terminal asked = %v, want asked = %v", term.asked, tt.wantAsked)
			}
			if _, err := os.Lstat(policyFile); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("bitgote.yaml was created (err = %v)", err)
			}
			after, aerr := os.ReadFile(path)
			if tt.preVault {
				if aerr != nil || string(before) != string(after) {
					t.Error("existing vault was modified")
				}
			} else if !errors.Is(aerr, os.ErrNotExist) {
				t.Errorf("a vault was left behind (err = %v)", aerr)
			}
			if !wiped(term.given) {
				t.Error("passphrase buffers not wiped")
			}
		})
	}
}

func TestInitKeepsExistingPolicy(t *testing.T) {
	testEnv(t)
	t.Chdir(t.TempDir())
	const mine = "# mine\n"
	if err := os.WriteFile(policyFile, []byte(mine), 0o600); err != nil {
		t.Fatal(err)
	}
	term := &fakeTerminal{hidden: twoPass()}
	a, stdout, stderr := newTestApp(term)
	if code := a.run([]string{"init", "--project", "zona"}); code != exitOK {
		t.Fatalf("exit = %d, stderr = %q", code, stderr.String())
	}
	got, err := os.ReadFile(policyFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != mine {
		t.Errorf("bitgote.yaml was modified: %q", got)
	}
	if !strings.Contains(stdout.String(), "ya existe; no lo toqué") {
		t.Errorf("stdout does not warn: %q", stdout.String())
	}
	path, _ := vault.DefaultPath()
	if _, err := os.Stat(path); err != nil {
		t.Errorf("vault not created: %v", err)
	}
}

func TestInitRefusesSymlinkedPolicy(t *testing.T) {
	tests := []struct {
		name   string
		target func(dir string) string // the link's target, created or not
		create bool
	}{
		{"existing target", func(dir string) string { return filepath.Join(dir, "elsewhere.yaml") }, true},
		{"dangling target", func(dir string) string { return filepath.Join(dir, "missing.yaml") }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			dir := t.TempDir()
			t.Chdir(dir)
			target := tt.target(dir)
			const original = "# original\n"
			if tt.create {
				if err := os.WriteFile(target, []byte(original), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(target, policyFile); err != nil {
				t.Fatal(err)
			}

			term := &fakeTerminal{hidden: twoPass()}
			a, _, _ := newTestApp(term)
			err := runInit(a, []string{"--project", "zona"})
			if !errors.Is(err, ErrPolicyFile) {
				t.Fatalf("error = %v, want ErrPolicyFile", err)
			}
			raw, rerr := os.ReadFile(target)
			if tt.create {
				if rerr != nil || string(raw) != original {
					t.Errorf("wrote through the link: %q (err = %v)", raw, rerr)
				}
			} else if !errors.Is(rerr, os.ErrNotExist) {
				t.Errorf("created the link's target (err = %v)", rerr)
			}
		})
	}
}
