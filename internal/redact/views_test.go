package redact

import "testing"

func TestDecodeURL(t *testing.T) {
	tests := []struct {
		in         string
		plus       bool
		want, from string // from: index into in for each byte of want, as digits
	}{
		{in: "a%41b", want: "aAb", from: "014"},
		{in: "%4a%4A", want: "JJ", from: "03"},
		{in: "a+b", plus: true, want: "a b", from: "012"},
		{in: "a+b", want: "a+b", from: "012"},
		{in: "%zz%4", want: "%zz%4", from: "01234"},
		{in: "%4z%z4", want: "%4z%z4", from: "012345"},
		{in: "%4G%:1", want: "%4G%:1", from: "012345"},
		{in: "%2541", want: "%41", from: "034"},
	}
	for _, tt := range tests {
		v := decodeURL([]byte(tt.in), tt.plus)
		if string(v.text) != tt.want || fromDigits(v.from) != tt.from {
			t.Errorf("decodeURL(%q, %v) = %q from %s, want %q from %s", tt.in, tt.plus, v.text, fromDigits(v.from), tt.want, tt.from)
		}
	}
}

func TestDecodeJSON(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{`a\"b\\c\/d`, `a"b\c/d`},
		{`\b\f\n\r\t`, "\b\f\n\r\t"},
		{u("00f1") + u("00F1"), "ññ"},
		{u("d83d") + u("dd11"), "🔑"},
		{u("d83d") + "x", u("d83d") + "x"},             // lone high surrogate
		{u("dd11") + u("d83d"), u("dd11") + u("d83d")}, // pair in the wrong order
		{u("d83d") + "xudd11", u("d83d") + "xudd11"},   // second escape without its backslash
		{u("d83d") + `\xdd11`, u("d83d") + `\xdd11`},   // second escape without its u
		{u("E000") + "x", "\uE000x"},                   // past the surrogates
		{`\x0041`, `\x0041`},
		{u("00g1") + `\x\`, u("00g1") + `\x\`},
		{`\\` + "u0041", `\` + "u0041"}, // an escaped backslash, then text
	}
	for _, tt := range tests {
		if v := decodeJSON([]byte(tt.in)); string(v.text) != tt.want {
			t.Errorf("decodeJSON(%q) = %q, want %q", tt.in, v.text, tt.want)
		}
	}
}

// A match that ends inside a decoded rune covers the whole escape.
func TestViewSpanCoversWholeEscapes(t *testing.T) {
	in := "x" + u("00f1") + "y"
	v := decodeJSON([]byte(in)) // "xñy": ñ is two bytes from one escape
	tests := []struct{ start, end, wantStart, wantEnd int }{
		{0, 1, 0, 1},
		{1, 3, 1, 7},
		{1, 2, 1, 7}, // only the first byte of ñ
		{2, 4, 1, 8}, // from the middle of ñ to the end
		{3, 4, 7, 8},
	}
	for _, tt := range tests {
		if s := v.span(tt.start, tt.end); s != (span{tt.wantStart, tt.wantEnd}) {
			t.Errorf("span(%d, %d) = %v, want {%d %d}", tt.start, tt.end, s, tt.wantStart, tt.wantEnd)
		}
	}
}

func fromDigits(from []int32) string {
	b := make([]byte, len(from))
	for i, f := range from {
		b[i] = byte('0' + f)
	}
	return string(b)
}
