package secret

import (
	"errors"
	"strings"
	"testing"
)

func TestGenerate(t *testing.T) {
	tests := []struct {
		name    string
		length  int
		wantErr bool
	}{
		{name: "default", length: DefaultGenLength},
		{name: "min", length: MinGenLength},
		{name: "max", length: MaxGenLength},
		{name: "below min", length: MinGenLength - 1, wantErr: true},
		{name: "above max", length: MaxGenLength + 1, wantErr: true},
		{name: "zero", length: 0, wantErr: true},
		{name: "negative", length: -5, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := Generate(tt.length)
			if tt.wantErr {
				if !errors.Is(err, ErrInvalidLength) {
					t.Fatalf("error = %v, want ErrInvalidLength", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			got := string(v.Reveal())
			if len(got) != tt.length {
				t.Fatalf("len = %d, want %d", len(got), tt.length)
			}
			// Alphanumeric only, so the value survives JSON, forms, headers and shells unchanged.
			if strings.Trim(got, genAlphabet) != "" {
				t.Fatalf("value has characters outside the alphabet")
			}
		})
	}
}

func TestGenerateIsRandom(t *testing.T) {
	a, _ := Generate(DefaultGenLength)
	b, _ := Generate(DefaultGenLength)
	if a.Equal(b) {
		t.Fatal("two generated values are equal")
	}
}

func TestGenerateUsesWholeAlphabet(t *testing.T) {
	// 64 KiB of output: every one of the 62 symbols must show up. Catches a broken mapping.
	seen := map[rune]bool{}
	for range 256 {
		v, err := Generate(MaxGenLength)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range string(v.Reveal()) {
			seen[r] = true
		}
	}
	if len(seen) != len(genAlphabet) {
		t.Fatalf("saw %d distinct symbols, want %d", len(seen), len(genAlphabet))
	}
}
