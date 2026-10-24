package secret

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"io"
	"log/slog"
	"unicode/utf8"
)

const (
	// MinValueLen keeps redaction meaningful: tapping every "true" or "1234"
	// in a response would mangle it, and values that short are not secrets.
	MinValueLen = 8
	MaxValueLen = 64 << 10

	Placeholder = "[BITGOTE:REDACTED]"
)

// Value holds secret material and never prints it: fmt verbs, slog and
// String show Placeholder; json and text encoders fail. The bytes only come
// out through Reveal.
//
// The bytes live behind a pointer on purpose. fmt can't call methods on
// unexported struct fields and dumps them by reflection, but it prints
// nested pointers as addresses, so a Value inside a private field still
// doesn't leak.
type Value struct {
	m *material
}

type material struct {
	b []byte
}

// NewValue copies b; the caller keeps ownership of its buffer.
func NewValue(b []byte) (Value, error) {
	switch {
	case len(b) == 0:
		return Value{}, ErrValueEmpty
	case len(b) < MinValueLen:
		return Value{}, fmt.Errorf("%w: minimum is %d bytes", ErrValueTooShort, MinValueLen)
	case len(b) > MaxValueLen:
		return Value{}, fmt.Errorf("%w: maximum is %d bytes", ErrValueTooLong, MaxValueLen)
	case !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0:
		return Value{}, ErrValueInvalid
	}
	return Value{m: &material{b: bytes.Clone(b)}}, nil
}

// Reveal returns a copy of the secret bytes. Only vault and proxy call it.
func (v Value) Reveal() []byte {
	if v.m == nil {
		return nil
	}
	return bytes.Clone(v.m.b)
}

func (v Value) IsZero() bool {
	return v.m == nil
}

// Equal compares in constant time.
func (v Value) Equal(o Value) bool {
	if v.m == nil || o.m == nil {
		return v.m == o.m
	}
	return subtle.ConstantTimeCompare(v.m.b, o.m.b) == 1
}

func (v Value) String() string {
	return Placeholder
}

// Format takes precedence over String and GoString for every verb.
func (v Value) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, Placeholder)
}

func (v Value) LogValue() slog.Value {
	return slog.StringValue(Placeholder)
}

// MarshalJSON fails instead of writing a placeholder: silently storing
// "[BITGOTE:REDACTED]" in the vault would destroy the real value.
func (v Value) MarshalJSON() ([]byte, error) {
	return nil, ErrNotSerializable
}

func (v Value) MarshalText() ([]byte, error) {
	return nil, ErrNotSerializable
}
