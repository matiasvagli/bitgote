package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
)

var base64Alphabets = []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding}

// patterns returns how v can show up in a response besides as is: in hex
// and in base64. Inside a longer base64 string, as in Basic auth's
// user:password, v can start at any of the three positions of a 3-byte
// group, and each one encodes it differently. Only the characters made of
// v's bits alone are kept; the ones at the edges also carry bits of its
// neighbors.
func patterns(v []byte) [][]byte {
	h := make([]byte, hex.EncodedLen(len(v)))
	hex.Encode(h, v)
	ps := [][]byte{bytes.Clone(v), h, bytes.ToUpper(h)}

	zeros := make([]byte, 2+len(v)) // up to two zero bytes, then v
	copy(zeros[2:], v)
	defer clear(zeros)
	for off := range 3 {
		src := zeros[2-off:]
		first, end := (8*off+5)/6, 8*(off+len(v))/6
		for _, enc := range base64Alphabets {
			b := make([]byte, enc.EncodedLen(len(src)))
			enc.Encode(b, src)
			ps = append(ps, bytes.Clone(b[first:end]))
			clear(b)
		}
	}
	return ps
}
