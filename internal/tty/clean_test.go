package tty

import "testing"

func TestClean(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"plain text ñandú 日本 👍", "plain text ñandú 日本 👍"},
		{"api.github.com/repos", "api.github.com/repos"},
		{"\ufffd", "\ufffd"}, // a real U+FFFD is printable

		{"a\nb", `a\x0ab`},
		{"a\tb", `a\x09b`},
		{"a\rb", `a\x0db`},
		{"\x1b[31mred", `\x1b[31mred`},
		{"\x1b]52;c;ZXZpbA==\x07", `\x1b]52;c;ZXZpbA==\x07`},
		{"\x00\x7f", `\x00\x7f`},
		{"\u009b31m", `\u009b31m`}, // 8-bit CSI
		{"\u202eabc", `\u202eabc`}, // right-to-left override
		{"\u2066a\u2069", `\u2066a\u2069`},
		{"a\u200bb", `a\u200bb`},
		{"a\u2028b", `a\u2028b`},
		{"\U000e0001", `\U000e0001`},
		{"\xff", `\xff`},
		{"ab\xc3", `ab\xc3`}, // truncated rune
	}
	for _, tt := range tests {
		if got := Clean(tt.in); got != tt.want {
			t.Errorf("Clean(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestCleanText(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"línea 1\n\tlínea 2\n", "línea 1\n\tlínea 2\n"},
		{"ok\rFAKE", `ok\x0dFAKE`},
		{"a\x1b[2Jb\n", "a\\x1b[2Jb\n"},
		{"a\u2028b", `a\u2028b`},
	}
	for _, tt := range tests {
		if got := cleanText(tt.in); got != tt.want {
			t.Errorf("cleanText(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
