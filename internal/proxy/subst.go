package proxy

import (
	"bytes"
	"fmt"
	"mime"
	"strings"

	"github.com/matiasvagli/bitgote/internal/secret"
)

// Format is how a value has to be written where its reference is.
type Format int

const (
	FormatHeader Format = iota + 1 // a header value: as is, without control characters
	FormatJSON                     // inside a json string: escaped
	FormatForm                     // an x-www-form-urlencoded body: percent-encoded
)

var (
	refOpen  = []byte("{{bitgote:")
	refClose = []byte("}}")
)

// occurrence is where a reference is written, end excluded.
type occurrence struct {
	ref        secret.Ref
	start, end int
}

// scan finds every {{bitgote:project/env/NAME}} in b. Any reference that
// doesn't close or doesn't parse fails the whole text: what can't be read
// doesn't get sent.
func scan(b []byte) ([]occurrence, error) {
	var occs []occurrence
	for i := 0; ; {
		j := bytes.Index(b[i:], refOpen)
		if j < 0 {
			return occs, nil
		}
		start := i + j
		inner := start + len(refOpen)
		k := bytes.Index(b[inner:], refClose)
		if k < 0 {
			return nil, fmt.Errorf("%w at byte %d", ErrUnclosedRef, start)
		}
		r, err := secret.ParseRef(string(b[inner : inner+k]))
		if err != nil {
			return nil, err
		}
		i = inner + k + len(refClose)
		occs = append(occs, occurrence{r, start, i})
	}
}

// FindRefs returns the references in b, each once, in the order they first
// show up.
func FindRefs(b []byte) ([]secret.Ref, error) {
	occs, err := scan(b)
	if err != nil {
		return nil, err
	}
	var refs []secret.Ref
	seen := make(map[secret.Ref]bool)
	for _, o := range occs {
		if !seen[o.ref] {
			seen[o.ref] = true
			refs = append(refs, o.ref)
		}
	}
	return refs, nil
}

// Substitute returns b with each reference replaced by its value, written
// as f needs it. It checks everything before writing anything, and the
// output is allocated once, so no stray copies of the values are left
// behind; the caller wipes the output once it is sent. With no references,
// it returns b as is.
func Substitute(b []byte, f Format, values map[secret.Ref][]byte) ([]byte, error) {
	if f < FormatHeader || f > FormatForm {
		return nil, fmt.Errorf("%w: %d", ErrUnknownFormat, f)
	}
	occs, err := scan(b)
	switch {
	case err != nil:
		return nil, err
	case len(occs) == 0:
		return b, nil
	case f == FormatJSON:
		if err := checkJSONStrings(b, occs); err != nil {
			return nil, err
		}
	}
	n := len(b)
	for _, o := range occs {
		v, ok := values[o.ref]
		switch {
		case !ok:
			return nil, fmt.Errorf("%w: %s", ErrNoValue, o.ref)
		case f == FormatHeader && !headerSafe(v):
			return nil, fmt.Errorf("%w: %s", ErrHeaderUnsafe, o.ref)
		}
		n += encodedLen(f, v) - (o.end - o.start)
	}
	out := make([]byte, 0, n)
	last := 0
	for _, o := range occs {
		out = appendEncoded(append(out, b[last:o.start]...), f, values[o.ref])
		last = o.end
	}
	return append(out, b[last:]...), nil
}

// checkJSONStrings fails unless each reference is inside a json string and
// not right after a backslash. Anywhere else, the value would become part
// of the json structure instead of a string.
func checkJSONStrings(b []byte, occs []occurrence) error {
	inString, escaped, i := false, false, 0
	for _, o := range occs {
		for ; i < o.start; i++ {
			switch {
			case escaped:
				escaped = false
			case b[i] == '\\':
				escaped = true
			case b[i] == '"':
				inString = !inString
			}
		}
		if !inString || escaped {
			return fmt.Errorf("%w: %s", ErrJSONPosition, o.ref)
		}
	}
	return nil
}

// headerSafe reports whether v has no control characters but tab, so no CR
// or LF that would end the header early.
func headerSafe(v []byte) bool {
	for _, c := range v {
		if c < 0x20 && c != '\t' || c == 0x7f {
			return false
		}
	}
	return true
}

const upperHex = "0123456789ABCDEF"

// escape writes c into buf as f needs it and returns how many bytes it
// took. JSON escapes quotes, backslashes and control characters; a form
// percent-encodes all but the RFC 3986 unreserved characters.
func escape(f Format, c byte, buf *[6]byte) int {
	switch {
	case f == FormatJSON && (c == '"' || c == '\\'):
		buf[0], buf[1] = '\\', c
		return 2
	case f == FormatJSON && c < 0x20:
		copy(buf[:], `\u00`)
		buf[4], buf[5] = upperHex[c>>4], upperHex[c&0xf]
		return 6
	case f == FormatForm && !unreserved(c):
		buf[0], buf[1], buf[2] = '%', upperHex[c>>4], upperHex[c&0xf]
		return 3
	}
	buf[0] = c
	return 1
}

func unreserved(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		strings.IndexByte("-._~", c) >= 0
}

func encodedLen(f Format, v []byte) int {
	var buf [6]byte
	defer clear(buf[:])
	n := 0
	for _, c := range v {
		n += escape(f, c, &buf)
	}
	return n
}

func appendEncoded(dst []byte, f Format, v []byte) []byte {
	var buf [6]byte
	defer clear(buf[:])
	for _, c := range v {
		dst = append(dst, buf[:escape(f, c, &buf)]...)
	}
	return dst
}

// BodyFormat picks how values go into a body of the given Content-Type.
// Only json and forms are supported: in any other body a reference fails
// the request instead of going out with a value written the wrong way.
func BodyFormat(contentType string) (Format, error) {
	mt, _, err := mime.ParseMediaType(contentType)
	switch {
	case err != nil:
	case mt == "application/json", strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json"):
		return FormatJSON, nil
	case mt == "application/x-www-form-urlencoded":
		return FormatForm, nil
	}
	return 0, fmt.Errorf("%w: %q", ErrBodyFormat, contentType)
}
