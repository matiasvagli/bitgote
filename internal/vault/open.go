package vault

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/matiasvagli/bitgote/internal/secret"
)

// DefaultPath is $XDG_CONFIG_HOME/bitgote/vault.age, usually
// ~/.config/bitgote/vault.age.
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("find config dir: %w", err)
	}
	return filepath.Join(dir, "bitgote", "vault.age"), nil
}

// Create makes an empty vault at path and never overwrites an existing
// one. The directory is created 0700 if missing. pass is copied; the caller
// should wipe its buffer.
func Create(path string, pass []byte) (*Vault, error) {
	if err := checkNewPassphrase(pass); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create vault: %w", err)
	}
	d, err := openDir(dir)
	if err != nil {
		return nil, fmt.Errorf("create vault: %w", err)
	}
	defer d.Close()
	// Fail before paying for scrypt; os.Link below is the real check.
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("create vault: %w", ErrExists)
	}

	v := newVault(path, pass, contents{
		secrets: map[secret.Ref]secret.Secret{},
		seals:   map[string]string{},
	})
	if err := v.create(d); err != nil {
		v.Close()
		return nil, fmt.Errorf("create vault: %w", err)
	}
	return v, nil
}

func (v *Vault) create(d *os.File) error {
	data, err := encode(contents{v.secrets, v.seals}, v.key.b)
	if err != nil {
		return err
	}
	tmp, err := writeTemp(d.Name(), data)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	// Unlike rename, link fails if path appeared in the meantime.
	if err := os.Link(tmp, v.path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrExists
		}
		return err
	}
	v.sum = sha256.Sum256(data)
	if err := os.Remove(tmp); err != nil {
		return err
	}
	return d.Sync()
}

// Open decrypts the vault at path. pass is copied; the caller should wipe
// its buffer.
func Open(path string, pass []byte) (*Vault, error) {
	if len(pass) == 0 || len(pass) > maxPassLen {
		return nil, fmt.Errorf("open vault: %w", ErrInvalidPassphrase)
	}
	d, err := openDir(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("open vault: %w", err)
	}
	d.Close()
	data, err := readFile(path)
	if err != nil {
		return nil, fmt.Errorf("open vault: %w", err)
	}
	c, err := decode(data, pass)
	if err != nil {
		return nil, fmt.Errorf("open vault: %w", err)
	}
	v := newVault(path, pass, c)
	v.sum = sha256.Sum256(data)
	return v, nil
}

// Save encrypts the vault and replaces the file atomically. It fails with
// ErrConflict if the file changed since this Vault read or wrote it, so two
// processes can't silently undo each other's changes.
func (v *Vault) Save() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return ErrClosed
	}
	if err := v.save(); err != nil {
		return fmt.Errorf("save vault: %w", err)
	}
	return nil
}

func (v *Vault) save() error {
	// Encrypt before taking the lock: scrypt takes about a second.
	data, err := encode(contents{v.secrets, v.seals}, v.key.b)
	if err != nil {
		return err
	}
	d, err := openDir(filepath.Dir(v.path))
	if err != nil {
		return err
	}
	defer d.Close()
	if err := lock(d); err != nil {
		return fmt.Errorf("lock vault dir: %w", err)
	}

	current, err := readFile(v.path)
	if errors.Is(err, ErrNoVault) {
		return fmt.Errorf("%w: the file was removed", ErrConflict)
	}
	if err != nil {
		return err
	}
	if sha256.Sum256(current) != v.sum {
		return ErrConflict
	}

	tmp, err := writeTemp(d.Name(), data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, v.path); err != nil {
		os.Remove(tmp)
		return err
	}
	v.sum = sha256.Sum256(data)
	return d.Sync()
}
