package secret

import "errors"

var (
	ErrInvalidRef      = errors.New("invalid secret reference")
	ErrValueEmpty      = errors.New("secret value is empty")
	ErrValueTooShort   = errors.New("secret value is too short")
	ErrValueTooLong    = errors.New("secret value is too long")
	ErrValueInvalid    = errors.New("secret value must be valid utf-8 without nul bytes")
	ErrNotSerializable = errors.New("secret value cannot be serialized")
	ErrInvalidLength   = errors.New("invalid length for a generated secret")
	ErrInvalidOrigin   = errors.New("invalid secret origin")
	ErrSameValue       = errors.New("new value is the same as the current one")
)
