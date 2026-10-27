package dotenv

import (
	"github.com/matiasvagli/bitgote/internal/redact"
	"github.com/matiasvagli/bitgote/internal/secret"
)

// checkNames marks the names that hold a value, in any form the proxy's
// redaction finds: names go to the vault, the audit log and the terminal,
// where nothing redacts them. Every value counts, also those of lines left
// out. held[i] is for raws[i].
func checkNames(raws []raw) ([]bool, error) {
	var values [][]byte
	for _, r := range raws {
		if len(r.value) >= secret.MinValueLen {
			values = append(values, r.value)
		}
	}
	red, err := redact.New(values)
	if err != nil {
		return nil, err
	}
	held := make([]bool, len(raws))
	if _, err := markHolders(red, raws, held); err != nil {
		return nil, err
	}
	return held, nil
}

// folder is what markHolders uses of redact.Redactor.
type folder interface {
	ContainsFold(in []byte) bool
}

// markHolders sets held[i] if raws[i].name holds a value, and says if any
// does. Each ContainsFold costs every pattern, whatever the input, so the
// names are checked together, joined by NUL, and a group is halved only if
// it holds a value. No match spans two names: neither names nor values have
// a NUL, and names have nothing the JSON and URL views decode.
func markHolders(f folder, raws []raw, held []bool) (bool, error) {
	var joined []byte
	for _, r := range raws {
		joined = append(append(joined, r.name...), 0)
	}
	if !f.ContainsFold(joined) {
		return false, nil
	}
	if len(raws) == 1 {
		held[0] = true
		return true, nil
	}
	half := len(raws) / 2
	first, err := markHolders(f, raws[:half], held[:half])
	if err != nil {
		return false, err
	}
	second, err := markHolders(f, raws[half:], held[half:])
	if err != nil {
		return false, err
	}
	if !first && !second {
		// The group holds a value that no name holds alone: no line can be
		// left out for it, so the file is refused.
		return false, lineErr(raws[0].line, ErrNameHoldsValue)
	}
	return true, nil
}
