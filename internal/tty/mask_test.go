package tty

import (
	"strings"
	"testing"
)

func TestMask(t *testing.T) {
	long := strings.Repeat("a", 70)
	tests := []struct {
		name, in, shown string
		limit           int
	}{
		{name: "one star per character", in: "abc\r", shown: "***", limit: 16},
		{name: "a rune is one star", in: "ñé\r", shown: "**", limit: 16},
		{name: "backspace", in: "ab\x7fc\r", shown: "**\b \b*", limit: 16},
		{name: "kill", in: "ab\x15c\r", shown: "**\b \b\b \b*", limit: 16},
		{name: "nothing to erase", in: "\x7f\r", shown: "", limit: 16},
		{name: "stops at the cap", in: long + "\r", shown: strings.Repeat("*", maxMask), limit: 128},
		// Erasing a character that was never shown must not eat a shown one.
		{name: "erase beyond the cap", in: long + "\x7f\x7f\r", shown: strings.Repeat("*", maxMask), limit: 128},
		{name: "erase at the cap", in: long + strings.Repeat("\x7f", len(long)-maxMask+1) + "\r", shown: strings.Repeat("*", maxMask) + strings.Repeat("\b \b", 1), limit: 128},
		{name: "erase after too long", in: "abcd\x7f\r", shown: "***\b \b", limit: 3},
		{name: "erase a multibyte rune", in: "ñ\x7f\r", shown: "*\b \b", limit: 16},
		{name: "too long shows what fits", in: "abcd\r", shown: "***", limit: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out strings.Builder
			m := &mask{w: &out}
			readLine(strings.NewReader(tt.in), m, tt.limit)
			if out.String() != tt.shown {
				t.Errorf("shown %q, want %q", out.String(), tt.shown)
			}
		})
	}
}

// Whatever is typed, only stars and erasures reach the screen.
func TestMaskNeverShowsInput(t *testing.T) {
	var out strings.Builder
	readLine(strings.NewReader("sk-live-ñ_NOTREAL\x7fX\r"), &mask{w: &out}, 64)
	if clean := strings.NewReplacer("*", "", "\b \b", "").Replace(out.String()); clean != "" {
		t.Errorf("screen got %q besides stars and erasures", clean)
	}
}

// An erasure with nothing shown is dropped and doesn't throw the count off.
func TestMaskEraseOnEmpty(t *testing.T) {
	var out strings.Builder
	m := &mask{w: &out}
	m.Write([]byte("\b \b"))
	for range maxMask + 1 {
		m.Write([]byte("a"))
	}
	if want := strings.Repeat("*", maxMask); out.String() != want {
		t.Errorf("shown %q, want %d stars", out.String(), maxMask)
	}
}
