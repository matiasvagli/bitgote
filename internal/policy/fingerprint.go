package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// fingerprint hashes the raw file. Any byte that changes, comments
// included, changes the result.
func fingerprint(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Fingerprint is the sha256 of the file, in hex. "bitgote policy approve"
// stores it in the vault as the project's seal.
func (p *Policy) Fingerprint() string { return p.fingerprint }

// CheckSeal compares the stored seal with this file. The proxy refuses to
// start unless it returns nil.
func (p *Policy) CheckSeal(seal string) error {
	switch seal {
	case "":
		return fmt.Errorf("%w: project %s", ErrNotApproved, p.project)
	case p.fingerprint:
		return nil
	default:
		return fmt.Errorf("%w: project %s", ErrPolicyChanged, p.project)
	}
}
