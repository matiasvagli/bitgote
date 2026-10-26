package vault

import (
	"fmt"

	"github.com/matiasvagli/bitgote/internal/secret"
)

// AddNew adds the secrets the vault does not hold yet and saves, all or
// nothing: if one is invalid or the save fails, the vault is left as it
// was. A secret already in the vault is never replaced; its ref comes back
// in kept, in the order given.
func (v *Vault) AddNew(ss []secret.Secret) (kept []secret.Ref, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return nil, ErrClosed
	}
	seen := make(map[secret.Ref]bool, len(ss))
	for _, s := range ss {
		if err := checkSecret(s); err != nil {
			return nil, err
		}
		if seen[s.Ref] {
			return nil, fmt.Errorf("%w: %s given twice", ErrInvalidSecret, s.Ref)
		}
		seen[s.Ref] = true
	}
	var added []secret.Ref
	for _, s := range ss {
		if _, ok := v.secrets[s.Ref]; ok {
			kept = append(kept, s.Ref)
			continue
		}
		v.secrets[s.Ref] = s
		added = append(added, s.Ref)
	}
	if len(added) == 0 {
		return kept, nil
	}
	if err := v.save(); err != nil {
		for _, ref := range added {
			delete(v.secrets, ref)
		}
		return nil, fmt.Errorf("save vault: %w", err)
	}
	return kept, nil
}
