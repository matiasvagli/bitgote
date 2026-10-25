package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

const policyBody = `version: 1
project: zona
secrets:
  zona/prod/API_KEY:
    allow:
      - host: api.example.com
        in: header:Authorization
network:
  default: deny
  allow:
    - host: github.com
`

// policyAt writes body in a temp dir and returns its path.
func policyAt(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bitgote.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// testVault creates a vault at the default path (testEnv already points it
// at a temp dir) and returns the path.
func testVault(t *testing.T) string {
	t.Helper()
	path, err := vault.DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.Create(path, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	return path
}

// sealOf reopens the vault and returns the project's seal.
func sealOf(t *testing.T, path, project string) string {
	t.Helper()
	v, err := vault.Open(path, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	s, err := v.Seal(project)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func setSeal(t *testing.T, path, project, fp string) {
	t.Helper()
	v, err := vault.Open(path, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if err := v.SetSeal(project, fp); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyCheckValid(t *testing.T) {
	testEnv(t)
	file := policyAt(t, policyBody)
	term := &fakeTerminal{}
	a, stdout, stderr := newTestApp(term)
	if err := runPolicyCheck(a, []string{file}); err != nil {
		t.Fatalf("check: %v", err)
	}
	want := file + " es válido: proyecto zona, 1 secretos, 1 reglas de red.\n"
	if stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout.String(), want)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q", stderr.String())
	}
	if len(term.asked) != 0 || term.out.Len() != 0 {
		t.Errorf("check without --seal used the terminal: %q", term.asked)
	}
}

func TestPolicyCheckDefaultFile(t *testing.T) {
	testEnv(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, policyFile), []byte(policyBody), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	a, stdout, _ := newTestApp(&fakeTerminal{})
	if err := runPolicyCheck(a, nil); err != nil {
		t.Fatalf("check: %v", err)
	}
	if !strings.HasPrefix(stdout.String(), policyFile+" es válido") {
		t.Errorf("stdout = %q", stdout.String())
	}
}

func TestPolicyCheckErrors(t *testing.T) {
	testEnv(t)
	dir := t.TempDir()
	real := policyAt(t, policyBody)
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		args []string
		want error
	}{
		{"invalid", []string{policyAt(t, "version: 1\nproject: zona\nbogus: 1\n")}, policy.ErrInvalidPolicy},
		{"symlink", []string{link}, ErrPolicyFile},
		{"missing", []string{filepath.Join(dir, "nope.yaml")}, os.ErrNotExist},
		{"too many args", []string{real, real}, ErrUsage},
		{"unknown flag", []string{"--yes", real}, ErrUsage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			term := &fakeTerminal{}
			a, stdout, _ := newTestApp(term)
			err := runPolicyCheck(a, tt.args)
			if !errors.Is(err, tt.want) {
				t.Fatalf("check error = %v, want %v", err, tt.want)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q on error", stdout.String())
			}
			if len(term.asked) != 0 {
				t.Error("terminal used")
			}
		})
	}
}

func TestPolicyCheckSeal(t *testing.T) {
	file := policyAt(t, policyBody)
	p, err := readPolicy(file)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		seal    string // "" leaves the vault without seal
		pass    string
		wantErr error
		wantOK  bool
	}{
		{"no seal", "", testPass, policy.ErrNotApproved, false},
		{"other seal", strings.Repeat("ab", 32), testPass, policy.ErrPolicyChanged, false},
		{"right seal", p.Fingerprint(), testPass, nil, true},
		{"wrong passphrase", p.Fingerprint(), "otra passphrase larga", vault.ErrWrongPassphrase, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			vpath := testVault(t)
			if tt.seal != "" {
				setSeal(t, vpath, "zona", tt.seal)
			}
			term := &fakeTerminal{hidden: [][]byte{[]byte(tt.pass)}}
			a, stdout, stderr := newTestApp(term)
			err := runPolicyCheck(a, []string{"--seal", file})
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("check error = %v, want %v", err, tt.wantErr)
			}
			if got := strings.Contains(stdout.String(), "La política está aprobada."); got != tt.wantOK {
				t.Errorf("approved message = %v, want %v (stdout %q)", got, tt.wantOK, stdout.String())
			}
			if !wiped(term.given) {
				t.Error("passphrase buffer not wiped")
			}
			if !term.closed {
				t.Error("terminal not closed")
			}
			if strings.Contains(stdout.String()+stderr.String(), testPass) {
				t.Error("passphrase in the output")
			}
		})
	}
}

func TestPolicyCheckSealNoVault(t *testing.T) {
	testEnv(t)
	file := policyAt(t, policyBody)
	term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}}
	a, _, _ := newTestApp(term)
	if err := runPolicyCheck(a, []string{"--seal", file}); !errors.Is(err, vault.ErrNoVault) {
		t.Fatalf("check error = %v, want ErrNoVault", err)
	}
}

func TestPolicyCheckSealTerminalError(t *testing.T) {
	testEnv(t)
	file := policyAt(t, policyBody)
	term := &fakeTerminal{err: tty.ErrCanceled}
	a, _, _ := newTestApp(term)
	if err := runPolicyCheck(a, []string{"--seal", file}); !errors.Is(err, tty.ErrCanceled) {
		t.Fatalf("check error = %v, want ErrCanceled", err)
	}
}
