package tty

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestReadLine(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		max     int
		want    string
		wantErr error
		rest    string // what readLine must leave unread
	}{
		{name: "enter as cr", in: "hunter2\r", want: "hunter2"},
		{name: "enter as lf", in: "hunter2\n", want: "hunter2"},
		{name: "empty line", in: "\r", want: ""},
		{name: "stops at enter", in: "first\rsecond\r", want: "first", rest: "second\r"},
		{name: "exactly max", in: "abcde\r", max: 5, want: "abcde"},
		{name: "utf-8", in: "contraseña ñandú\r", want: "contraseña ñandú"},

		{name: "delete", in: "abcd\x7f\x7fx\r", want: "abx"},
		{name: "backspace", in: "ab\x08c\r", want: "ac"},
		{name: "delete on empty line", in: "\x7fab\r", want: "ab"},
		{name: "delete removes a whole rune", in: "ñandú\x7f\r", want: "ñand"},
		{name: "kill line", in: "garbage\x15real\r", want: "real"},

		{name: "ctrl-c", in: "ab\x03rest", wantErr: ErrInterrupted, rest: "rest"},
		{name: "ctrl-c on invalid line", in: "a\x1b\x03rest", wantErr: ErrInterrupted, rest: "rest"},
		{name: "ctrl-d on empty line", in: "\x04rest", wantErr: ErrCanceled, rest: "rest"},
		{name: "ctrl-d mid line", in: "ab\x04cd\r", wantErr: ErrInvalidInput},

		{name: "escape sequence", in: "ab\x1b[Acd\r", wantErr: ErrInvalidInput},
		{name: "invalid is reported on enter", in: "a\x1bb\rnext", wantErr: ErrInvalidInput, rest: "next"},
		{name: "kill line clears invalid", in: "ab\x1bcd\x15ok\r", want: "ok"},
		{name: "nul", in: "ab\x00c\r", wantErr: ErrInvalidInput},
		{name: "tab", in: "ab\tc\r", wantErr: ErrInvalidInput},
		{name: "invalid utf-8", in: "\xff\xfe\r", wantErr: ErrInvalidInput},
		{name: "c1 control", in: "a\u0085b\r", wantErr: ErrInvalidInput},
		{name: "rune cut short by enter", in: "\xc3\rnext", wantErr: ErrInvalidInput, rest: "next"},
		{name: "rune cut short by ctrl-c", in: "\xe2\x82\x03rest", wantErr: ErrInterrupted, rest: "rest"},

		{name: "too long", in: "abcdef\r", max: 5, wantErr: ErrTooLong},
		{name: "too long consumes the line", in: "abcdefgh\rnext", max: 3, wantErr: ErrTooLong, rest: "next"},
		{name: "too long is sticky", in: "abcdef\x7f\x7f\r", max: 5, wantErr: ErrTooLong},
		{name: "kill line clears too long", in: "abcdef\x15abc\r", max: 5, want: "abc"},

		{name: "eof before enter", in: "abc", wantErr: io.EOF},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			max := tt.max
			if max == 0 {
				max = 64
			}
			r := strings.NewReader(tt.in)
			got, err := readLine(r, nil, max)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("readLine(%q) error = %v, want %v", tt.in, err, tt.wantErr)
				}
				if got != nil {
					t.Fatalf("readLine(%q) returned %q along with an error", tt.in, got)
				}
			} else {
				if err != nil {
					t.Fatalf("readLine(%q) error = %v", tt.in, err)
				}
				if string(got) != tt.want {
					t.Fatalf("readLine(%q) = %q, want %q", tt.in, got, tt.want)
				}
				// The buffer never grows, so no stale copy of the line is
				// left behind by append.
				if cap(got) != max {
					t.Fatalf("cap = %d, want %d", cap(got), max)
				}
				// Deleted keys don't linger past the end of the line.
				if past := got[len(got):cap(got)]; strings.Trim(string(past), "\x00") != "" {
					t.Fatalf("buffer past the line holds %q", past)
				}
			}
			if rest := tt.in[len(tt.in)-r.Len():]; rest != tt.rest {
				t.Fatalf("left unread %q, want %q", rest, tt.rest)
			}
		})
	}
}

func TestReadLineEcho(t *testing.T) {
	tests := []struct {
		in, echo string
	}{
		{"si\r", "si"},
		{"ab\x7fc\r", "ab\b \bc"},
		{"ab\x15c\r", "ab\b \b\b \bc"},
		{"ñ\x7f\r", "ñ\b \b"},
		{"\x7f\r", ""},
		{"a\x1bb\r", "ab"},
		{"abcdef\r", "abc"},         // max 3: only what is in the buffer is shown
		{"abcd\x7fe\r", "abc\b \b"}, // nothing more is taken once over the limit
	}
	for _, tt := range tests {
		var echo strings.Builder
		readLine(strings.NewReader(tt.in), &echo, 3)
		if echo.String() != tt.echo {
			t.Errorf("readLine(%q) echoed %q, want %q", tt.in, echo.String(), tt.echo)
		}
	}
}

func TestIsYes(t *testing.T) {
	for _, s := range []string{"s", "S", "si", "Si", "SI", "sí", "SÍ", " sí "} {
		if !isYes([]byte(s)) {
			t.Errorf("isYes(%q) = false", s)
		}
	}
	for _, s := range []string{"", "n", "no", "y", "yes", "sip", "s s", "si\u0301", "ss"} {
		if isYes([]byte(s)) {
			t.Errorf("isYes(%q) = true", s)
		}
	}
}

func TestParseChoice(t *testing.T) {
	tests := []struct {
		in   string
		want Choice
	}{
		{"s", ChoiceOnce}, {"Sí", ChoiceOnce}, {" si ", ChoiceOnce},
		{"t", ChoiceSession}, {"T", ChoiceSession}, {"toda", ChoiceSession}, {" Toda ", ChoiceSession},
		{"", ChoiceNo}, {"n", ChoiceNo}, {"no", ChoiceNo}, {"ts", ChoiceNo}, {"todas", ChoiceNo}, {"y", ChoiceNo},
	}
	for _, tt := range tests {
		if got := parseChoice([]byte(tt.in)); got != tt.want {
			t.Errorf("parseChoice(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}
