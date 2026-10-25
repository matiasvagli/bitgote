package vault

import (
	"github.com/matiasvagli/bitgote/internal/redact"
)

// Redactor returns a redact.Redactor that hides every value in the vault,
// previous values included, so the bytes never have to leave this package
// to build one.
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
	return redact.New(values)
}
