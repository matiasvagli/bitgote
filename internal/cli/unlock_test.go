package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

const testPass = "una passphrase larga"

func vaultAt(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bitgote", "vault.age")
	v, err := vault.Create(path, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	return path
}

func TestUnlock(t *testing.T) {
	path := vaultAt(t)
	term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}}
	v, err := unlock(term, path)
	if err != nil {
		t.Fatalf("unlock: %v", err)
	}
	v.Close()
	if !wiped(term.given) {
		t.Error("passphrase buffer not wiped")
	}
}

func TestUnlockWrongPassphrase(t *testing.T) {
	path := vaultAt(t)
	term := &fakeTerminal{hidden: [][]byte{[]byte("otra passphrase larga")}}
	if _, err := unlock(term, path); !errors.Is(err, vault.ErrWrongPassphrase) {
		t.Fatalf("unlock error = %v, want ErrWrongPassphrase", err)
	}
	if !wiped(term.given) {
		t.Error("passphrase buffer not wiped")
	}
}

func TestUnlockTerminalError(t *testing.T) {
	term := &fakeTerminal{err: tty.ErrInterrupted}
	if _, err := unlock(term, vaultAt(t)); !errors.Is(err, tty.ErrInterrupted) {
		t.Fatalf("unlock error = %v, want ErrInterrupted", err)
	}
}

func TestNewPassphrase(t *testing.T) {
	tests := []struct {
		name    string
		hidden  []string
		wantErr error
	}{
		{"match", []string{testPass, testPass}, nil},
		{"mismatch", []string{testPass, testPass + "x"}, ErrMismatch},
		{"no second", []string{testPass}, tty.ErrCanceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			term := &fakeTerminal{}
			for _, h := range tt.hidden {
				term.hidden = append(term.hidden, []byte(h))
			}
			pass, err := newPassphrase(term)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("newPassphrase error = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr != nil {
				if pass != nil {
					t.Error("returned a passphrase along with an error")
				}
				if !wiped(term.given) {
					t.Error("buffers not wiped after an error")
				}
				return
			}
			if string(pass) != testPass {
				t.Fatal("wrong passphrase returned")
			}
			// The repetition is wiped; the returned one is the caller's.
			if !wiped(term.given[1:]) {
				t.Error("repeated passphrase not wiped")
			}
		})
	}
}

const testPolicy = `version: 1
project: zona
network:
  default: deny
`

func TestReadPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bitgote.yaml")
	if err := os.WriteFile(path, []byte(testPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := readPolicy(path)
	if err != nil {
		t.Fatalf("readPolicy: %v", err)
	}
	want, err := policy.Parse([]byte(testPolicy))
	if err != nil {
		t.Fatal(err)
	}
	if p.Fingerprint() != want.Fingerprint() {
		t.Error("fingerprint differs from the file's")
	}
}

// The agent writes in the workspace: a link could point the seal at a file
// it controls elsewhere, and a fifo would hang the open.
func TestReadPolicyRejects(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.yaml")
	if err := os.WriteFile(real, []byte(testPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo.yaml")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(dir, "big.yaml")
	if err := os.WriteFile(big, append([]byte(testPolicy), bytes.Repeat([]byte("#"), policy.MaxSize)...), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		path string
		want error
	}{
		{"symlink", link, ErrPolicyFile},
		{"fifo", fifo, ErrPolicyFile},
		{"directory", dir, ErrPolicyFile},
		{"too large", big, policy.ErrInvalidPolicy},
		{"missing", filepath.Join(dir, "nope.yaml"), os.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := readPolicy(tt.path); !errors.Is(err, tt.want) {
				t.Fatalf("readPolicy error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestReadPolicyErrorNamesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bitgote.yaml")
	_, err := readPolicy(path)
	if err == nil || !strings.Contains(err.Error(), "bitgote.yaml") {
		t.Fatalf("readPolicy error = %v, want it to name the file", err)
	}
}
