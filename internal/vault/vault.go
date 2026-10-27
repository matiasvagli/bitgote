// Package vault keeps the secrets in an age file encrypted with a
// passphrase. It is the repository for secret.Secret: it decides nothing
// about policy and never talks to the terminal.
package vault

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"fmt"
	"slices"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/matiasvagli/bitgote/internal/secret"
)

const (
	minPassRunes = 12
	maxPassLen   = 1024
)

// Vault is the decrypted vault in memory. Changes stay in memory until
// Save. It is safe for concurrent use.
type Vault struct {
	mu      sync.Mutex
	path    string
	key     *passphrase // nil once closed
	sum     [sha256.Size]byte
	secrets map[secret.Ref]secret.Secret
	seals   map[string]string
}

// passphrase sits behind a pointer for the same reason as secret.Value:
// fmt prints nested pointers as addresses instead of dumping the bytes.
type passphrase struct {
	b []byte
}

// Info describes a secret without its value.
type Info struct {
	Ref         secret.Ref
	Origin      secret.Origin
	CreatedAt   time.Time
	UpdatedAt   time.Time
	HasPrevious bool
}

func newVault(path string, pass []byte, c contents) *Vault {
	return &Vault{
		path:    path,
		key:     &passphrase{b: bytes.Clone(pass)},
		secrets: c.secrets,
		seals:   c.seals,
	}
}

func (v *Vault) Get(ref secret.Ref) (secret.Secret, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return secret.Secret{}, ErrClosed
	}
	if err := ref.Validate(); err != nil {
		return secret.Secret{}, err
	}
	s, ok := v.secrets[ref]
	if !ok {
		return secret.Secret{}, fmt.Errorf("%w: %s", ErrNotFound, ref)
	}
	return s, nil
}

// Put adds or replaces a secret. To rotate, Get it, call Rotate and Put it
// back.
func (v *Vault) Put(s secret.Secret) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return ErrClosed
	}
	if err := checkSecret(s); err != nil {
		return err
	}
	if err := v.checkRefs([]secret.Secret{s}); err != nil {
		return err
	}
	v.secrets[s.Ref] = s
	return nil
}

func (v *Vault) Delete(ref secret.Ref) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return ErrClosed
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	if _, ok := v.secrets[ref]; !ok {
		return fmt.Errorf("%w: %s", ErrNotFound, ref)
	}
	delete(v.secrets, ref)
	return nil
}

// List returns the secrets of a project, or of every project if it is
// empty, sorted by reference.
func (v *Vault) List(project string) ([]Info, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return nil, ErrClosed
	}
	if project != "" {
		if err := secret.ValidateProject(project); err != nil {
			return nil, err
		}
	}
	var out []Info
	for ref, s := range v.secrets {
		if project != "" && ref.Project != project {
			continue
		}
		out = append(out, Info{
			Ref:         ref,
			Origin:      s.Origin,
			CreatedAt:   s.CreatedAt,
			UpdatedAt:   s.UpdatedAt,
			HasPrevious: !s.Previous.IsZero(),
		})
	}
	slices.SortFunc(out, func(a, b Info) int {
		return cmp.Or(
			cmp.Compare(a.Ref.Project, b.Ref.Project),
			cmp.Compare(a.Ref.Env, b.Ref.Env),
			cmp.Compare(a.Ref.Name, b.Ref.Name),
		)
	})
	return out, nil
}

// Seal returns the approved policy fingerprint of a project, or "" if the
// project has none.
func (v *Vault) Seal(project string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return "", ErrClosed
	}
	if err := secret.ValidateProject(project); err != nil {
		return "", err
	}
	return v.seals[project], nil
}

// SetSeal records fp, a policy.Fingerprint, as the approved policy of a
// project.
func (v *Vault) SetSeal(project, fp string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return ErrClosed
	}
	if err := checkSeal(project, fp); err != nil {
		return err
	}
	v.seals[project] = fp
	return nil
}

// Close wipes this copy of the passphrase and drops the secrets. Unsaved
// changes are lost. Calling it again is a no-op.
func (v *Vault) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key != nil {
		clear(v.key.b)
		v.key = nil
	}
	v.secrets, v.seals = nil, nil
	return nil
}

// checkSecret is the rule for every entry, whether it comes from Put or
// from the file.
func checkSecret(s secret.Secret) error {
	if _, err := secret.New(s.Ref, s.Value, s.Origin, s.CreatedAt); err != nil {
		return err
	}
	switch {
	case s.CreatedAt.IsZero():
		return fmt.Errorf("%w: created_at is missing", ErrInvalidSecret)
	case s.UpdatedAt.Before(s.CreatedAt):
		return fmt.Errorf("%w: updated_at is before created_at", ErrInvalidSecret)
	}
	return nil
}

func checkSeal(project, fp string) error {
	if err := secret.ValidateProject(project); err != nil {
		return err
	}
	if !sealRe.MatchString(fp) {
		return fmt.Errorf("%w: want 64 lowercase hex characters", ErrInvalidSeal)
	}
	return nil
}

// checkNewPassphrase applies to Create only; Open takes whatever the file
// was made with.
func checkNewPassphrase(p []byte) error {
	switch {
	case len(p) > maxPassLen:
		return fmt.Errorf("%w: longer than %d bytes", ErrInvalidPassphrase, maxPassLen)
	case !utf8.Valid(p):
		return fmt.Errorf("%w: not valid utf-8", ErrInvalidPassphrase)
	case bytes.ContainsFunc(p, unicode.IsControl):
		return fmt.Errorf("%w: contains control characters", ErrInvalidPassphrase)
	case utf8.RuneCount(p) < minPassRunes:
		return fmt.Errorf("%w: minimum is %d characters", ErrWeakPassphrase, minPassRunes)
	}
	return nil
}
