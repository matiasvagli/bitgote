package secret

import (
	"crypto/rand"
	"fmt"
)

const (
	DefaultGenLength = 48
	MinGenLength     = 16
	MaxGenLength     = 256

	// Alphanumeric so a generated value survives JSON, forms, headers and
	// shells without escaping.
	genAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

// Generate returns a random alphanumeric value of the given length
// (48 chars ≈ 285 bits).
func Generate(length int) (Value, error) {
	if length < MinGenLength || length > MaxGenLength {
		return Value{}, fmt.Errorf("%w: %d, allowed %d to %d", ErrInvalidLength, length, MinGenLength, MaxGenLength)
	}
	// Bytes at or above limit are discarded so every symbol is equally likely
	// (plain modulo would favor the first 8).
	const limit = 256 - 256%len(genAlphabet)
	out := make([]byte, 0, length)
	buf := make([]byte, 64)
	for len(out) < length {
		if _, err := rand.Read(buf); err != nil {
			return Value{}, fmt.Errorf("read random bytes: %w", err)
		}
		for _, c := range buf {
			if int(c) >= limit {
				continue
			}
			out = append(out, genAlphabet[int(c)%len(genAlphabet)])
			if len(out) == length {
				break
			}
		}
	}
	v, err := NewValue(out)
	clear(out)
	clear(buf)
	return v, err
}
