package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

func TestPolicyApprove(t *testing.T) {
	testEnv(t)
	vpath := testVault(t)
	file := policyAt(t, policyBody)
	p, err := readPolicy(file)
	if err != nil {
		t.Fatal(err)
	}
	term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{true}}
	a, stdout, stderr := newTestApp(term)
	if err := runPolicyApprove(a, []string{file}); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if got := sealOf(t, vpath, "zona"); got != p.Fingerprint() {
		t.Errorf("seal = %q, want %q", got, p.Fingerprint())
	}
	if want := "Política aprobada: " + p.Fingerprint()[:12] + ".\n"; stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout.String(), want)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q", stderr.String())
	}
	// The summary is what the human approves: it goes to the terminal only.
	if term.out.String() != summary(p) {
		t.Errorf("terminal output = %q, want the summary", term.out.String())
	}
	if strings.Contains(stdout.String(), "api.example.com") || strings.Contains(stdout.String(), "Huella") {
		t.Error("summary in stdout")
	}
	if len(term.asked) != 2 || !strings.Contains(term.asked[1], "zona") {
		t.Errorf("asked = %q", term.asked)
	}
	if !wiped(term.given) {
		t.Error("passphrase buffer not wiped")
	}
}

func TestPolicyApproveRefusals(t *testing.T) {
	tests := []struct {
		name     string
		pass     string
		confirms []bool
		want     error
	}{
		{"human says no", testPass, []bool{false}, ErrNotConfirmed},
		{"no answer (^D)", testPass, nil, tty.ErrCanceled},
		{"wrong passphrase", "otra passphrase larga", []bool{true}, vault.ErrWrongPassphrase},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			vpath := testVault(t)
			before, err := os.ReadFile(vpath)
			if err != nil {
				t.Fatal(err)
			}
			term := &fakeTerminal{hidden: [][]byte{[]byte(tt.pass)}, confirms: tt.confirms}
			a, stdout, _ := newTestApp(term)
			err = runPolicyApprove(a, []string{policyAt(t, policyBody)})
			if !errors.Is(err, tt.want) {
				t.Fatalf("approve error = %v, want %v", err, tt.want)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q", stdout.String())
			}
			after, err := os.ReadFile(vpath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Error("vault file changed")
			}
			if s := sealOf(t, vpath, "zona"); s != "" {
				t.Errorf("seal = %q, want none", s)
			}
			if !wiped(term.given) {
				t.Error("passphrase buffer not wiped")
			}
		})
	}
}

func TestPolicyApproveNoVault(t *testing.T) {
	testEnv(t)
	term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{true}}
	a, _, _ := newTestApp(term)
	if err := runPolicyApprove(a, []string{policyAt(t, policyBody)}); !errors.Is(err, vault.ErrNoVault) {
		t.Fatalf("approve error = %v, want ErrNoVault", err)
	}
}

func TestPolicyApproveUsage(t *testing.T) {
	testEnv(t)
	file := policyAt(t, policyBody)
	for _, args := range [][]string{{file, file}, {"--yes", file}} {
		term := &fakeTerminal{}
		a, _, _ := newTestApp(term)
		if err := runPolicyApprove(a, args); !errors.Is(err, ErrUsage) {
			t.Errorf("approve %q error = %v, want ErrUsage", args, err)
		}
		if len(term.asked) != 0 {
			t.Error("terminal used")
		}
	}
}

func TestPolicyApproveInvalidPolicyDoesNotAsk(t *testing.T) {
	testEnv(t)
	testVault(t)
	term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{true}}
	a, _, _ := newTestApp(term)
	err := runPolicyApprove(a, []string{policyAt(t, "version: 1\nproject: zona\nbogus: 1\n")})
	if err == nil {
		t.Fatal("approved an invalid policy")
	}
	if len(term.asked) != 0 {
		t.Error("terminal used for an invalid policy")
	}
}

func TestPolicyApproveSymlink(t *testing.T) {
	testEnv(t)
	testVault(t)
	real := policyAt(t, policyBody)
	link := filepath.Join(t.TempDir(), "link.yaml")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{true}}
	a, _, _ := newTestApp(term)
	if err := runPolicyApprove(a, []string{link}); !errors.Is(err, ErrPolicyFile) {
		t.Fatalf("approve error = %v, want ErrPolicyFile", err)
	}
}

func TestPolicyApproveAlreadyApproved(t *testing.T) {
	testEnv(t)
	vpath := testVault(t)
	file := policyAt(t, policyBody)
	p, err := readPolicy(file)
	if err != nil {
		t.Fatal(err)
	}
	setSeal(t, vpath, "zona", p.Fingerprint())
	before, err := os.ReadFile(vpath)
	if err != nil {
		t.Fatal(err)
	}

	term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}}
	a, stdout, _ := newTestApp(term)
	if err := runPolicyApprove(a, []string{file}); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if want := "La política ya estaba aprobada; no cambió nada.\n"; stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout.String(), want)
	}
	if len(term.asked) != 1 {
		t.Errorf("asked = %q, want only the passphrase", term.asked)
	}
	if term.out.Len() != 0 {
		t.Error("summary shown for an approved policy")
	}
	after, err := os.ReadFile(vpath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("vault file rewritten")
	}
}

// A byte changes the fingerprint, a comment included: approve asks again and
// replaces the seal.
func TestPolicyApproveModified(t *testing.T) {
	testEnv(t)
	vpath := testVault(t)
	file := policyAt(t, policyBody)
	first, err := readPolicy(file)
	if err != nil {
		t.Fatal(err)
	}
	setSeal(t, vpath, "zona", first.Fingerprint())

	if err := os.WriteFile(file, []byte(policyBody+"# otro comentario\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := readPolicy(file)
	if err != nil {
		t.Fatal(err)
	}
	if first.Fingerprint() == second.Fingerprint() {
		t.Fatal("test setup: fingerprints equal")
	}

	term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{true}}
	a, stdout, _ := newTestApp(term)
	if err := runPolicyApprove(a, []string{file}); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if len(term.asked) != 2 {
		t.Errorf("asked = %q, want passphrase and confirmation", term.asked)
	}
	if got := sealOf(t, vpath, "zona"); got != second.Fingerprint() {
		t.Errorf("seal = %q, want the new fingerprint", got)
	}
	if !strings.Contains(stdout.String(), "Política aprobada: "+second.Fingerprint()[:12]) {
		t.Errorf("stdout = %q", stdout.String())
	}
}
