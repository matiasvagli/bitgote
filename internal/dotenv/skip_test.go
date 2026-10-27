package dotenv

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

type wantSkip struct {
	line int
	name string // empty when the name holds a value
	err  error
}

// A line that every library ends in the same place, but may read
// differently, is left out and the rest of the file is read.
func TestParseSkips(t *testing.T) {
	held := "X_" + strings.ToUpper(leak) + "12"
	tests := []struct {
		name    string
		in      string
		want    []want
		skipped []wantSkip
	}{
		{"dollar", "A=abcdefgh1\nB=" + leak + "$OTHER\nC=abcdefgh3\n",
			[]want{{"A", "abcdefgh1", 1}, {"C", "abcdefgh3", 3}}, []wantSkip{{2, "B", ErrInterpolation}}},
		{"braces", "B=" + leak + "${OTHER}\n", nil, []wantSkip{{1, "B", ErrInterpolation}}},
		{"lone dollar", "B=" + leak + "pa$$word\n", nil, []wantSkip{{1, "B", ErrInterpolation}}},
		{"dollar first", "B=$" + leak + "\n", nil, []wantSkip{{1, "B", ErrInterpolation}}},
		{"backtick inside", "B=" + leak + "`id`\n", nil, []wantSkip{{1, "B", ErrInterpolation}}},
		{"short value", "B=$X\n", nil, []wantSkip{{1, "B", ErrInterpolation}}},
		{"dollar in double quotes", `B="` + leak + `$OTHER"` + "\n", nil, []wantSkip{{1, "B", ErrInterpolation}}},
		{"backtick in double quotes", `B="` + leak + "`id`\"\n", nil, []wantSkip{{1, "B", ErrInterpolation}}},
		{"dollar after a newline escape", `B="` + leak + `\n$X"` + "\n", nil, []wantSkip{{1, "B", ErrInterpolation}}},
		// Next.js and Vite expand $ even between single quotes.
		{"dollar in single quotes", "B='" + leak + "pa$word'\n", nil, []wantSkip{{1, "B", ErrInterpolation}}},
		{"backtick in single quotes", "B='" + leak + "`id`'\n", nil, []wantSkip{{1, "B", ErrInterpolation}}},
		{"dollar on a later line", "B='" + leak + "\nab$c'\nC=abcdefgh3\n",
			[]want{{"C", "abcdefgh3", 3}}, []wantSkip{{1, "B", ErrInterpolation}}},
		{"dollar on a later line, double quotes", "B=\"" + leak + "\n$X\"\nC=abcdefgh3\n",
			[]want{{"C", "abcdefgh3", 3}}, []wantSkip{{1, "B", ErrInterpolation}}},
		// Names go where nothing redacts them: the line is left out, and its
		// name is not given.
		{"name holds another value", "A=" + leak + "12\n" + held + "_Y=abc\n",
			[]want{{"A", leak + "12", 1}}, []wantSkip{{2, "", ErrNameHoldsValue}}},
		{"name holds its own value", strings.ToUpper(leak) + "12=" + leak + "12\nC=abcdefgh3\n",
			[]want{{"C", "abcdefgh3", 2}}, []wantSkip{{1, "", ErrNameHoldsValue}}},
		// The names are checked against what redact looks for, not only the value.
		{"name holds the hex of a value", "A=" + leak + "12\nX_" + fmt.Sprintf("%x", leak+"12") + "=y\n",
			[]want{{"A", leak + "12", 1}}, []wantSkip{{2, "", ErrNameHoldsValue}}},
		{"name holds a value, among others", "A=" + leak + "12\nB=x\nC=x\n" + held + "=y\nD=x\n",
			[]want{{"A", leak + "12", 1}, {"B", "", 2}, {"C", "", 3}, {"D", "", 5}}, []wantSkip{{4, "", ErrNameHoldsValue}}},
		{"two names hold values", "A=" + leak + "12\n" + held + "=y\nB=x\n" + held + "_Z=z\n",
			[]want{{"A", leak + "12", 1}, {"B", "", 3}}, []wantSkip{{2, "", ErrNameHoldsValue}, {4, "", ErrNameHoldsValue}}},
		// A line left out still has its value checked against every name.
		{"name holds the value of a line left out", "A=" + leak + "$1\nX_" + fmt.Sprintf("%x", leak+"$1") + "=y\n",
			nil, []wantSkip{{1, "A", ErrInterpolation}, {2, "", ErrNameHoldsValue}}},
		{"name holds a value and has a dollar", "A=" + leak + "12\n" + held + "=$y\n",
			[]want{{"A", leak + "12", 1}}, []wantSkip{{2, "", ErrNameHoldsValue}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, skipped, err := Parse([]byte(tt.in))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			checkEntries(t, got, tt.want)
			if len(skipped) != len(tt.skipped) {
				t.Fatalf("%d left out, want %d", len(skipped), len(tt.skipped))
			}
			for i, w := range tt.skipped {
				s := skipped[i]
				if s.Line != w.line || s.Name != w.name || !errors.Is(s.Err, w.err) {
					t.Errorf("left out %d = line %d, %q, %v; want line %d, %q, %v", i, s.Line, s.Name, s.Err, w.line, w.name, w.err)
				}
				if strings.Contains(strings.ToLower(s.Name+s.Err.Error()), leak) {
					t.Errorf("left out %d repeats the file", i)
				}
			}
		})
	}
}
