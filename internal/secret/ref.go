// Package secret is the core domain: references, values that refuse to be
// printed, and vault entries with one level of rollback.
package secret

import (
	"fmt"
	"regexp"
	"strings"
)

// Ref identifies a secret as project/env/NAME, the text the agent writes
// inside {{bitgote:...}}. It holds no secret material.
type Ref struct {
	Project string
	Env     string
	Name    string
}

const maxRefLen = 63 + 1 + 63 + 1 + 128

var (
	segmentRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	nameRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// ParseRef parses "project/env/NAME".
func ParseRef(s string) (Ref, error) {
	if len(s) > maxRefLen {
		return Ref{}, fmt.Errorf("%w: longer than %d bytes", ErrInvalidRef, maxRefLen)
	}
	parts := strings.Split(s, "/")
	if len(parts) != 3 {
		return Ref{}, fmt.Errorf("%w %q: want project/env/NAME", ErrInvalidRef, s)
	}
	r := Ref{Project: parts[0], Env: parts[1], Name: parts[2]}
	if err := r.Validate(); err != nil {
		return Ref{}, fmt.Errorf("%w %q", err, s)
	}
	return r, nil
}

// Validate checks each part. It does not echo the parts back: a Ref built
// by hand could carry anything.
func (r Ref) Validate() error {
	if err := ValidateProject(r.Project); err != nil {
		return err
	}
	switch {
	case !segmentRe.MatchString(r.Env):
		return fmt.Errorf("%w: env must match [a-z0-9][a-z0-9_-]*, up to 63 chars", ErrInvalidRef)
	}
	return ValidateName(r.Name)
}

func (r Ref) String() string {
	return r.Project + "/" + r.Env + "/" + r.Name
}

// ValidateProject checks a project name alone, with the same rule as
// Ref.Project. Like Validate, it does not echo the input.
func ValidateProject(p string) error {
	if !segmentRe.MatchString(p) {
		return fmt.Errorf("%w: project must match [a-z0-9][a-z0-9_-]*, up to 63 chars", ErrInvalidRef)
	}
	return nil
}

// ValidateName checks a NAME alone, with the same rule as Ref.Name. Like
// Validate, it does not echo the input.
func ValidateName(n string) error {
	if !nameRe.MatchString(n) {
		return fmt.Errorf("%w: name must look like an env var, up to 128 chars", ErrInvalidRef)
	}
	return nil
}
