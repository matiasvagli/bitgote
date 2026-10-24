package tty

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Clean escapes everything in s that a terminal could act on instead of
// showing: control characters (newlines included) and so escape sequences,
// format characters such as bidi overrides and zero-width spaces, line and
// paragraph separators, and invalid UTF-8. Text that came from an agent or a
// server goes through Clean before the human sees it.
func Clean(s string) string { return clean(s, false) }

// cleanText is Clean for multi-line messages: it keeps newlines and tabs.
func cleanText(s string) string { return clean(s, true) }

func clean(s string, keepLines bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, "\\x%02x", s[i])
		case keepLines && (r == '\n' || r == '\t'):
			b.WriteRune(r)
		case unicode.IsControl(r), unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp):
			escape(&b, r)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

func escape(b *strings.Builder, r rune) {
	switch {
	case r < utf8.RuneSelf:
		fmt.Fprintf(b, "\\x%02x", r)
	case r <= 0xffff:
		fmt.Fprintf(b, "\\u%04x", r)
	default:
		fmt.Fprintf(b, "\\U%08x", r)
	}
}
