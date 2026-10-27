package vault

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/matiasvagli/bitgote/internal/redact"
	"github.com/matiasvagli/bitgote/internal/secret"
)

// checkRefs refuses news if a reference would hold a value in any form the
// proxy hides, ignoring case: references are shown uncovered, in ls, errors
// and the audit log. A new reference is checked against every value the
// vault would hold, previous ones included, and a new value against every
// other reference. Pairs without a new secret are not checked, so one let
// in before blocks only the secrets it involves. The error names neither:
// the caller holds v.mu.
func (v *Vault) checkRefs(news []secret.Secret) error {
	replaced := make(map[secret.Ref]bool, len(news))
	var newRefs, oldRefs []string
	var all, fresh [][]byte
	defer func() {
		for _, b := range all {
			clear(b)
		}
	}()
	for _, s := range news {
		replaced[s.Ref] = true
		newRefs = append(newRefs, s.Ref.String())
		b := s.Value.Reveal()
		fresh = append(fresh, b)
		all = append(all, b)
		if !s.Previous.IsZero() {
			all = append(all, s.Previous.Reveal())
		}
	}
	for ref, s := range v.secrets {
		if replaced[ref] {
			continue
		}
		oldRefs = append(oldRefs, ref.String())
		all = append(all, s.Value.Reveal())
		if !s.Previous.IsZero() {
			all = append(all, s.Previous.Reveal())
		}
	}
	held, err := holds(all, newRefs)
	if err == nil && !held {
		held, err = holds(fresh, oldRefs)
	}
	switch {
	case err != nil:
		return fmt.Errorf("check references: %w", err)
	case held:
		return ErrRefHoldsValue
	}
	return nil
}

// checkShown refuses shown if a name holds one of the values the vault or
// ss holds, previous ones included; ss is checked already. The error names
// neither: the caller holds v.mu.
func (v *Vault) checkShown(ss []secret.Secret, shown []string) error {
	if len(shown) == 0 {
		return nil
	}
	var all [][]byte
	defer func() {
		for _, b := range all {
			clear(b)
		}
	}()
	for _, s := range slices.Concat(slices.Collect(maps.Values(v.secrets)), ss) {
		all = append(all, s.Value.Reveal())
		if !s.Previous.IsZero() {
			all = append(all, s.Previous.Reveal())
		}
	}
	held, err := holds(all, shown)
	switch {
	case err != nil:
		return fmt.Errorf("check names: %w", err)
	case held:
		return ErrRefHoldsValue
	}
	return nil
}

// holds reports whether one of refs holds one of values. A NUL is in no
// reference and no pattern, so a match never spans two of them.
func holds(values [][]byte, refs []string) (bool, error) {
	red, err := redact.New(values)
	if err != nil {
		return false, err
	}
	return red.ContainsFold([]byte(strings.Join(refs, "\x00"))), nil
}
