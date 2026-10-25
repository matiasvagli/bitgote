package cli

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/vault"
)

// policyFile is the policy, in the directory the command runs from.
const policyFile = "bitgote.yaml"

// maxPassLen is the longest passphrase read from the terminal; the vault
// refuses longer ones too.
const maxPassLen = 1024

// unlock asks for the passphrase and opens the vault at path.
func unlock(t terminal, path string) (*vault.Vault, error) {
	pass, err := t.ReadHidden("Passphrase de la bóveda: ", maxPassLen)
	if err != nil {
		return nil, err
	}
	defer clear(pass)
	return vault.Open(path, pass)
}

// newPassphrase asks for a new passphrase twice. The caller wipes the one
// it gets back.
func newPassphrase(t terminal) ([]byte, error) {
	pass, err := t.ReadHidden("Passphrase nueva (mínimo 12 caracteres): ", maxPassLen)
	if err != nil {
		return nil, err
	}
	again, err := t.ReadHidden("Repetila: ", maxPassLen)
	defer clear(again)
	if err == nil && subtle.ConstantTimeCompare(pass, again) != 1 {
		err = ErrMismatch
	}
	if err != nil {
		clear(pass)
		return nil, err
	}
	return pass, nil
}

// readPolicy reads and parses the policy at path. The agent can write in
// the workspace, so the file must be a regular file and not a link.
func readPolicy(path string) (*policy.Policy, error) {
	// O_NONBLOCK keeps a fifo from blocking the open; it changes nothing for
	// a regular file.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("read %s: %w", path, ErrPolicyFile)
		}
		return nil, fmt.Errorf("read policy: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("read %s: %w", path, ErrPolicyFile)
	}
	// One byte over the limit is enough for Parse to refuse it.
	raw, err := io.ReadAll(io.LimitReader(f, policy.MaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read policy: %w", err)
	}
	p, err := policy.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}
