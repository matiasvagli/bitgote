package secret

import (
	"fmt"
	"time"
)

// Origin says how a value got into the vault.
type Origin string

const (
	OriginSet       Origin = "set"       // typed by the human through /dev/tty
	OriginGenerated Origin = "generated" // created by Generate
	OriginImported  Origin = "imported"  // read from a provider by the proxy
	OriginFile      Origin = "file"      // read from a .env file by the human's bitgote
)

func (o Origin) valid() bool {
	return o == OriginSet || o == OriginGenerated || o == OriginImported || o == OriginFile
}

// Secret is a vault entry: the current value plus the previous one, so a
// bad rotation can be rolled back.
type Secret struct {
	Ref       Ref
	Value     Value
	Previous  Value // zero until the first rotation
	Origin    Origin
	CreatedAt time.Time
	UpdatedAt time.Time
}

func New(ref Ref, v Value, origin Origin, now time.Time) (Secret, error) {
	if err := ref.Validate(); err != nil {
		return Secret{}, err
	}
	if v.IsZero() {
		return Secret{}, ErrValueEmpty
	}
	if !origin.valid() {
		return Secret{}, fmt.Errorf("%w %q", ErrInvalidOrigin, origin)
	}
	return Secret{Ref: ref, Value: v, Origin: origin, CreatedAt: now, UpdatedAt: now}, nil
}

// Rotate replaces the value and keeps the old one as Previous. On error the
// secret is left untouched.
func (s *Secret) Rotate(v Value, origin Origin, now time.Time) error {
	switch {
	case v.IsZero():
		return ErrValueEmpty
	case !origin.valid():
		return fmt.Errorf("%w %q", ErrInvalidOrigin, origin)
	case v.Equal(s.Value):
		return ErrSameValue
	}
	s.Previous, s.Value = s.Value, v
	s.Origin = origin
	s.UpdatedAt = now
	return nil
}
