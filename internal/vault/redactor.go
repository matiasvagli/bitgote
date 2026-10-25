package vault

import (
	"fmt"

	"github.com/matiasvagli/bitgote/internal/redact"
)

// Redactor returns a redact.Redactor that hides every value in the vault,
// previous values included, so the bytes never have to leave this package
// to build one. It is a snapshot: a later Put, Delete or rotation does not
// reach it, so whoever holds it must ask for a new one after the vault
// changes.
func (v *Vault) Redactor() (*redact.Redactor, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return nil, ErrClosed
	}
	var values [][]byte
	defer func() {
		for _, b := range values {
			clear(b)
		}
	}()
	for _, s := range v.secrets {
		values = append(values, s.Value.Reveal())
		if !s.Previous.IsZero() {
			values = append(values, s.Previous.Reveal())
		}
	}
	r, err := redact.New(values)
	if err != nil {
		return nil, fmt.Errorf("build redactor: %w", err)
	}
	return r, nil
}
