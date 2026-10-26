// Package redact hides known secret values in what servers send back: as
// they are, in hex, in base64, and inside one layer of JSON or URL escaping.
//
// It can't see a value the server transformed some other way (hashed,
// compressed, split, escaped twice). Bodies have to be decompressed before
// they get here.
package redact

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"slices"
	"sync"

	"github.com/matiasvagli/bitgote/internal/secret"
)

// MaxInput is the longest input Redact checks. A longer one comes back as
// secret.Placeholder alone: what can't be checked doesn't get through.
const MaxInput = 16 << 20

// Redactor holds every form of the values it hides, which gives the values
// away as much as the values themselves. It never prints them. It is safe
// for concurrent use.
type Redactor struct {
	// Behind a pointer so Format can keep its value receiver without
	// copying the lock.
	s *state
}

type state struct {
	mu       sync.RWMutex
	patterns [][]byte
}

// New copies values; the caller can wipe its buffers right after.
func New(values [][]byte) (*Redactor, error) {
	r := &Redactor{s: new(state)}
	if err := r.Add(values); err != nil {
		return nil, err
	}
	return r, nil
}

// Add starts hiding more values, as New does. If one is too short, none is
// added.
func (r *Redactor) Add(values [][]byte) error {
	var ps [][]byte
	for _, v := range values {
		if len(v) < secret.MinValueLen {
			return fmt.Errorf("%w: minimum is %d bytes", ErrValueTooShort, secret.MinValueLen)
		}
		ps = append(ps, patterns(v)...)
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	ps = append(ps, r.s.patterns...)
	slices.SortFunc(ps, bytes.Compare)
	r.s.patterns = slices.CompactFunc(ps, bytes.Equal)
	return nil
}

// Format takes precedence over String and GoString for every verb.
func (Redactor) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "redact.Redactor{"+secret.Placeholder+"}")
}

// Redact returns in with each value it finds replaced by
// secret.Placeholder. It doesn't change in, and returns it as is when there
// is nothing to hide.
func (r *Redactor) Redact(in []byte) []byte {
	if len(in) > MaxInput {
		return []byte(secret.Placeholder)
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()
	spans := r.find(identity(in), nil)
	if bytes.IndexByte(in, '\\') >= 0 {
		spans = r.find(decodeJSON(in), spans)
	}
	if bytes.IndexByte(in, '%') >= 0 {
		spans = r.find(decodeURL(in, false), spans)
	}
	if bytes.IndexByte(in, '+') >= 0 {
		spans = r.find(decodeURL(in, true), spans)
	}
	if len(spans) == 0 {
		return in
	}
	return replace(in, spans)
}

// ContainsFold reports whether in holds a value in any form Redact finds,
// ignoring case. It is for text something may have re-cased, like header
// names, which can only be dropped, not redacted. An input too long to
// check counts as found.
func (r *Redactor) ContainsFold(in []byte) bool {
	if len(in) > MaxInput {
		return true
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()
	views := []view{identity(in), decodeJSON(in), decodeURL(in, false), decodeURL(in, true)}
	for _, v := range views {
		text := bytes.ToLower(v.text)
		for _, p := range r.s.patterns {
			if bytes.Contains(text, bytes.ToLower(p)) {
				return true
			}
		}
	}
	return false
}

// find adds where each pattern shows up in v, overlaps included. The
// caller holds the read lock.
func (r *Redactor) find(v view, spans []span) []span {
	for _, p := range r.s.patterns {
		for i := 0; ; i++ {
			j := bytes.Index(v.text[i:], p)
			if j < 0 {
				break
			}
			i += j
			spans = append(spans, v.span(i, i+len(p)))
		}
	}
	return spans
}

// replace puts one placeholder over each run of overlapping spans. Spans
// that only touch get one each, so a value written twice reads as two.
func replace(in []byte, spans []span) []byte {
	slices.SortFunc(spans, func(a, b span) int { return cmp.Compare(a.start, b.start) })
	out := make([]byte, 0, len(in))
	last, cur := 0, spans[0]
	for _, s := range spans[1:] {
		if s.start < cur.end {
			cur.end = max(cur.end, s.end)
			continue
		}
		out = append(append(out, in[last:cur.start]...), secret.Placeholder...)
		last, cur = cur.end, s
	}
	out = append(append(out, in[last:cur.start]...), secret.Placeholder...)
	return append(out, in[cur.end:]...)
}
