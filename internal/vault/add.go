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
	kept, news, err := v.checkNew(ss)
	if err != nil || len(news) == 0 {
		return kept, err
	}
	var added []secret.Ref
	for _, s := range news {
		v.secrets[s.Ref] = s
		added = append(added, s.Ref)
	}
	if err := v.save(); err != nil {
		for _, ref := range added {
			delete(v.secrets, ref)
		}
		return nil, fmt.Errorf("save vault: %w", err)
	}
	return kept, nil
}

// CheckNew says whether AddNew would take ss, without storing anything: a
// caller checks before asking the human, so a question never shows a
// reference that holds a value. AddNew checks again. shown are other names
// the caller shows and doesn't store, as a .env's short variables: one that
// holds a value the vault or ss holds is refused the same way.
func (v *Vault) CheckNew(ss []secret.Secret, shown ...string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, _, err := v.checkNew(ss); err != nil {
		return err
	}
	return v.checkShown(ss, shown)
}

// checkNew splits ss into the refs the vault already holds and the secrets
// it would add, and checks them; the caller holds v.mu.
func (v *Vault) checkNew(ss []secret.Secret) (kept []secret.Ref, news []secret.Secret, err error) {
	if v.key == nil {
		return nil, nil, ErrClosed
	}
	seen := make(map[secret.Ref]bool, len(ss))
	for _, s := range ss {
		if err := checkSecret(s); err != nil {
			return nil, nil, err
		}
		if seen[s.Ref] {
			return nil, nil, fmt.Errorf("%w: %s given twice", ErrInvalidSecret, s.Ref)
		}
		seen[s.Ref] = true
	}
	for _, s := range ss {
		if _, ok := v.secrets[s.Ref]; ok {
			kept = append(kept, s.Ref)
			continue
		}
		news = append(news, s)
	}
	if len(news) == 0 {
		return kept, nil, nil
	}
	if err := v.checkRefs(news); err != nil {
		return nil, nil, err
	}
	return kept, news, nil
}
