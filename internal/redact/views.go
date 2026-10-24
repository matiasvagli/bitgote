package redact

import (
	"unicode/utf16"
	"unicode/utf8"
)

// A view is the input with one layer of escaping undone, so values can be
// searched for as servers write them in JSON or in URLs.
type view struct {
	text []byte
	from []int32 // where in the input the escape that gave text[i] starts; nil if text is the input
	n    int     // input length
}

// span is a range of the input, end excluded.
type span struct{ start, end int }

func identity(in []byte) view {
	return view{text: in, n: len(in)}
}

// span maps text[start:end] back to the input. A match that starts or ends
// inside an escape covers the whole escape.
func (v view) span(start, end int) span {
	if v.from == nil {
		return span{start, end}
	}
	last, e := v.from[end-1], v.n
	for j := end; j < len(v.from); j++ {
		if v.from[j] != last {
			e = int(v.from[j])
			break
		}
	}
	return span{int(v.from[start]), e}
}

func newView(n int) view {
	return view{text: make([]byte, 0, n), from: make([]int32, 0, n), n: n}
}

func (v *view) add(c byte, from int) {
	v.text = append(v.text, c)
	v.from = append(v.from, int32(from))
}

// decodeURL undoes percent-encoding and, with plus, the + that query
// strings use for a space. Broken escapes stay as they are.
func decodeURL(in []byte, plus bool) view {
	v := newView(len(in))
	for i := 0; i < len(in); {
		c, w := in[i], 1
		switch {
		case c == '%' && i+2 < len(in) && isHex(in[i+1]) && isHex(in[i+2]):
			c, w = unhex(in[i+1])<<4|unhex(in[i+2]), 3
		case c == '+' && plus:
			c = ' '
		}
		v.add(c, i)
		i += w
	}
	return v
}

// shortEscapes maps the byte after a backslash to the one it stands for.
var shortEscapes = map[byte]byte{
	'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t',
}

// decodeJSON undoes JSON string escapes, \u and surrogate pairs included,
// wherever they are. Broken escapes and lone surrogates stay as they are.
func decodeJSON(in []byte) view {
	v := newView(len(in))
	for i := 0; i < len(in); {
		if in[i] != '\\' || i+1 == len(in) {
			v.add(in[i], i)
			i++
			continue
		}
		if c, ok := shortEscapes[in[i+1]]; ok {
			v.add(c, i)
			i += 2
			continue
		}
		r, w := decodeU(in[i:])
		if w == 0 {
			v.add('\\', i)
			i++
			continue
		}
		var buf [utf8.UTFMax]byte
		for _, c := range buf[:utf8.EncodeRune(buf[:], r)] {
			v.add(c, i)
		}
		i += w
	}
	return v
}

// decodeU decodes the \uXXXX at the start of b, and the one after it when
// they make a surrogate pair. It returns w == 0 if they don't make a rune.
func decodeU(b []byte) (r rune, w int) {
	r, ok := hex4(b)
	switch {
	case !ok:
		return 0, 0
	case !utf16.IsSurrogate(r):
		return r, 6
	}
	// Without a second \uXXXX, low is 0 and DecodeRune gives RuneError.
	low, _ := hex4(b[6:])
	if r = utf16.DecodeRune(r, low); r == utf8.RuneError {
		return 0, 0
	}
	return r, 12
}

// hex4 reads the four hex digits of a \uXXXX at the start of b.
func hex4(b []byte) (rune, bool) {
	if len(b) < 6 || b[0] != '\\' || b[1] != 'u' {
		return 0, false
	}
	var r rune
	for _, c := range b[2:6] {
		if !isHex(c) {
			return 0, false
		}
		r = r<<4 | rune(unhex(c))
	}
	return r, true
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c <= 'F':
		return c - 'A' + 10
	}
	return c - 'a' + 10
}
