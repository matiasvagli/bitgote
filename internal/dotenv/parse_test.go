package dotenv

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/secret"
)

type want struct {
	name  string
	value string // shorter than secret.MinValueLen: the entry's value is zero
	line  int
}

func TestParse(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []want
	}{
		{"simple", "API_TOKEN=abcdefgh12345\n", []want{{"API_TOKEN", "abcdefgh12345", 1}}},
		{"no final newline", "API_TOKEN=abcdefgh12345", []want{{"API_TOKEN", "abcdefgh12345", 1}}},
		{"export", "export DATABASE_URL=postgres://u:p@h:5432/db?sslmode=require\n",
			[]want{{"DATABASE_URL", "postgres://u:p@h:5432/db?sslmode=require", 1}}},
		{"name starting with export", "exporter=abcdefgh1\nexport=abcdefgh2\n",
			[]want{{"exporter", "abcdefgh1", 1}, {"export", "abcdefgh2", 2}}},
		{"empty at the end", "A=abcdefgh1\nKEY=", []want{{"A", "abcdefgh1", 1}, {"KEY", "", 2}}},
		{"export with tabs", "export\t\tKEY=abcdefgh12\n", []want{{"KEY", "abcdefgh12", 1}}},
		{"leading spaces", "   KEY=abcdefgh12\n", []want{{"KEY", "abcdefgh12", 1}}},
		{"comments and blank lines", "# top\n\n  # indented\n\t\nKEY=value12345\n# end\n",
			[]want{{"KEY", "value12345", 5}}},
		{"equals in the value", "KEY=YWJjZGVmZ2g=\n", []want{{"KEY", "YWJjZGVmZ2g=", 1}}},
		{"single quotes are literal", `KEY='a "c" #d {e} 1'` + "\n",
			[]want{{"KEY", `a "c" #d {e} 1`, 1}}},
		{"double quotes with a newline escape", `KEY="a #b 'c'\nd 1234"` + "\n",
			[]want{{"KEY", "a #b 'c'\nd 1234", 1}}},
		{"value of the maximum length", "KEY=" + strings.Repeat("a", secret.MaxValueLen) + "\n",
			[]want{{"KEY", strings.Repeat("a", secret.MaxValueLen), 1}}},
		{"spaces after the closing quote", "KEY='abcdefgh12'  \t\nB=\"abcdefgh34\" \n",
			[]want{{"KEY", "abcdefgh12", 1}, {"B", "abcdefgh34", 2}}},
		{"multiline single quotes", "KEY='-----BEGIN-----\nAAAA\n-----END-----'\nNEXT=abcdefgh9\n",
			[]want{{"KEY", "-----BEGIN-----\nAAAA\n-----END-----", 1}, {"NEXT", "abcdefgh9", 4}}},
		{"multiline double quotes", "KEY=\"one\ntwo\\nthree\"\nNEXT=abcdefgh9\n",
			[]want{{"KEY", "one\ntwo\nthree", 1}, {"NEXT", "abcdefgh9", 3}}},
		{"short and empty", "DEBUG=true\nEMPTY=\nQUOTED=''\nPORT=\"8080\"\n",
			[]want{{"DEBUG", "", 1}, {"EMPTY", "", 2}, {"QUOTED", "", 3}, {"PORT", "", 4}}},
		{"shortest secret", "A=1234567\nB=12345678\n", []want{{"A", "", 1}, {"B", "12345678", 2}}},
		{"order kept", "Z_LAST=abcdefgh1\nA_FIRST=abcdefgh2\n",
			[]want{{"Z_LAST", "abcdefgh1", 1}, {"A_FIRST", "abcdefgh2", 2}}},
		{"non-ascii and tabs in quotes", "KEY='contraseña\t1'\n", []want{{"KEY", "contraseña\t1", 1}}},
		{"name holds a short value", "DEBUG_TRUE=abcdefgh1\nX=true\n",
			[]want{{"DEBUG_TRUE", "abcdefgh1", 1}, {"X", "", 2}}},
		{"value holds a name", "KEY=KEY_abcdefgh\n", []want{{"KEY", "KEY_abcdefgh", 1}}},
		{"empty file", "", nil},
		{"only comments", "# nothing\n\n", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := []byte(tt.in)
			got, skipped, err := Parse(in)
			if err != nil || skipped != nil {
				t.Fatalf("Parse: %v, %d left out", err, len(skipped))
			}
			// Parse wipes its own copies: wiping the input would wipe the
			// caller's file buffer.
			if string(in) != tt.in {
				t.Error("Parse changed its input")
			}
			checkEntries(t, got, tt.want)
		})
	}
}

func checkEntries(t *testing.T, got []Entry, want []want) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d entries, want %d", len(got), len(want))
	}
	for i, w := range want {
		g := got[i]
		if g.Name != w.name || g.Line != w.line {
			t.Errorf("entry %d = %s on line %d, want %s on line %d", i, g.Name, g.Line, w.name, w.line)
		}
		if len(w.value) < secret.MinValueLen {
			if !g.Value.IsZero() {
				t.Errorf("%s: short value was kept", w.name)
			}
			continue
		}
		v, err := secret.NewValue([]byte(w.value))
		if err != nil {
			t.Fatal(err)
		}
		if !g.Value.Equal(v) {
			t.Errorf("%s: wrong value", w.name)
		}
	}
}

// leak is in every rejected line: no error may repeat it.
const leak = "zzleak"

func TestParseRejects(t *testing.T) {
	tests := []struct {
		name     string
		in       string
		wantErr  error
		wantLine int
	}{
		{"no equals", "A=abcdefgh1\n" + leak + "abcdefgh\n", ErrSyntax, 2},
		{"export without a name", "export \n", ErrSyntax, 1},
		{"bad name", "1" + leak + "=abcdefgh\n", ErrBadName, 1},
		{"no name", "=" + leak + "abcdefgh\n", ErrBadName, 1},
		{"space before equals", "KEY =" + leak + "abcdefgh\n", ErrBadName, 1},
		{"byte order mark", "\xef\xbb\xbfKEY=" + leak + "abcdefgh\n", ErrBadName, 1},
		{"space after equals", "KEY= " + leak + "abcdefgh\n", ErrNeedsQuotes, 1},
		{"space in the value", "KEY=" + leak + " abcdefgh\n", ErrNeedsQuotes, 1},
		{"trailing space", "KEY=" + leak + "abcdefgh \n", ErrNeedsQuotes, 1},
		{"hash in the value", "KEY=" + leak + "#abcdefgh\n", ErrNeedsQuotes, 1},
		{"comment after the value", "KEY=" + leak + "abcdefgh # note\n", ErrNeedsQuotes, 1},
		{"quote inside", "KEY=" + leak + `"abcdefgh"` + "\n", ErrNeedsQuotes, 1},
		{"single quote inside", "KEY=" + leak + "'abc'\n", ErrNeedsQuotes, 1},
		{"backslash", "KEY=" + leak + `\abcdefgh` + "\n", ErrNeedsQuotes, 1},
		{"non-ascii", "KEY=" + leak + "contraseña\n", ErrNeedsQuotes, 1},
		{"no-break space", "KEY=" + leak + "abcdefgh\u00a0\n", ErrNeedsQuotes, 1},
		{"delete character", "KEY=" + leak + "\x7fabcdefgh\n", ErrNeedsQuotes, 1},
		{"control character", "KEY=" + leak + "\vabcdefgh\n", ErrNeedsQuotes, 1},
		// node's dotenv reads it up to the next backtick, lines below if need be.
		{"backtick first", "KEY=`" + leak + "`\n", ErrBacktickQuote, 1},
		{"backtick first, over lines", "KEY=`" + leak + "\nB=abcdefgh1\n`\n", ErrBacktickQuote, 1},
		// A line with $ is left out only when it ends where every library
		// ends it.
		{"dollar, then a space", "KEY=" + leak + "$X abc\n", ErrNeedsQuotes, 1},
		{"dollar, then a bad escape", `KEY="` + leak + `$X\tabc"` + "\n", ErrBadEscape, 1},
		{"dollar, then a backslash in single quotes", "KEY='" + leak + "$" + `\'` + "\n", ErrBadEscape, 1},
		{"dollar, then text after the quote", "KEY='" + leak + "$x' # note\n", ErrTextAfterQuote, 1},
		{"left out, then a broken line", "A=$" + leak + "\nB='abc\n", ErrUnclosedQuote, 2},
		{"bad escape", `KEY="` + leak + `\tabc"` + "\n", ErrBadEscape, 1},
		{"escaped dollar", `KEY="` + leak + `\$abc"` + "\n", ErrBadEscape, 1},
		// node's dotenv keeps the backslash in \" and \\; python's drops it.
		{"escaped quote", `KEY="` + leak + `\"abc"` + "\n", ErrBadEscape, 1},
		{"escaped backslash", `KEY="` + leak + `\\abc"` + "\n", ErrBadEscape, 1},
		{"escaped backslash before n", `KEY="` + leak + `\\nabc"` + "\n", ErrBadEscape, 1},
		{"bad escape on a later line", "KEY=\"" + leak + "\n\\tabc\"\n", ErrBadEscape, 2},
		// python's dotenv unescapes \\ and \' between single quotes.
		{"backslash in single quotes", "KEY='" + leak + `\abc'` + "\n", ErrBadEscape, 1},
		{"backslash before the closing quote", "KEY='" + leak + `abc\'` + "\n", ErrBadEscape, 1},
		{"backslash on a later line", "KEY='" + leak + "\n\\abc'\n", ErrBadEscape, 2},
		{"unclosed single quote", "A=abcdefgh1\nKEY='" + leak + "\nB=abcdefgh2\n", ErrUnclosedQuote, 2},
		{"unclosed double quote", "A=abcdefgh1\nKEY=\"" + leak + "\nB=abcdefgh2\n", ErrUnclosedQuote, 2},
		{"escape at the end", `KEY="` + leak + `\`, ErrUnclosedQuote, 1},
		{"text after the quote", "KEY='abcdefgh'" + leak + "\n", ErrTextAfterQuote, 1},
		{"comment after the quote", "KEY='" + leak + "abc' # note\n", ErrTextAfterQuote, 1},
		{"quote swallows a line", "KEY='" + leak + "\nB='abcdefgh2'\n", ErrTextAfterQuote, 2},
		{"repeated name", "A=" + leak + "1abcdef\nB=x\nA=" + leak + "2abcdef\n", ErrDuplicateName, 3},
		{"repeated with export", "A=" + leak + "1abcdef\nexport A=" + leak + "2abcdef\n", ErrDuplicateName, 2},
		// Which of the two the app reads is not the file's to say.
		{"repeated after a line left out", "A=" + leak + "$1\nA=" + leak + "2abcdef\n", ErrDuplicateName, 2},
		{"repeated name that holds a value", "A=" + leak + "12\nX_" + strings.ToUpper(leak) + "12=y\nX_" + strings.ToUpper(leak) + "12=z\n", ErrDuplicateName, 3},
		{"nul", "A=abcdefgh1\nB=" + leak + "\x00abcdefgh\n", ErrEncoding, 2},
		{"nul in a comment", "# " + leak + "\x00\nA=abcdefgh1\n", ErrEncoding, 1},
		{"invalid utf-8", "A=abcdefgh1\nB=" + leak + "\xff\xfe\n", ErrEncoding, 2},
		{"carriage return", "A=abcdefgh1\nB=" + leak + "abcdefgh\r\n", ErrCarriageReturn, 2},
		{"value too long", "A=" + leak + strings.Repeat("a", secret.MaxValueLen) + "\n", secret.ErrValueTooLong, 1},
		// Checked while reading, before any copy is made.
		{"value too long, then a broken line", "A=" + leak + strings.Repeat("a", secret.MaxValueLen+1-len(leak)) + "\nB='abc\n", secret.ErrValueTooLong, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, skipped, err := Parse([]byte(tt.in))
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
			if got != nil || skipped != nil {
				t.Errorf("got %d entries and %d left out with the error, want none", len(got), len(skipped))
			}
			var le *LineError
			if !errors.As(err, &le) || le.Line != tt.wantLine {
				t.Errorf("error %v is not on line %d", err, tt.wantLine)
			}
			if strings.Contains(strings.ToLower(err.Error()), leak) {
				t.Errorf("error repeats the file: %v", err)
			}
		})
	}
}

func TestParseTooLarge(t *testing.T) {
	in := bytes.Repeat([]byte("#"), MaxFileLen+1)
	if _, _, err := Parse(in); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want %v", err, ErrTooLarge)
	}
	in = append(bytes.Repeat([]byte("#"), MaxFileLen-len("\nA=abcdefgh1")), "\nA=abcdefgh1"...)
	if _, _, err := Parse(in); err != nil {
		t.Fatalf("a file of exactly %d bytes: %v", MaxFileLen, err)
	}
}

// Checking that no name holds a value grows with names times values: past
// MaxEntries the file is refused.
func TestParseTooManyEntries(t *testing.T) {
	var b strings.Builder
	b.WriteString("# comments and blank lines don't count\n\n")
	for i := range MaxEntries {
		fmt.Fprintf(&b, "V%d=%d\n", i, i)
	}
	if got, _, err := Parse([]byte(b.String())); err != nil || len(got) != MaxEntries {
		t.Fatalf("%d entries: got %d, %v", MaxEntries, len(got), err)
	}
	b.WriteString("LAST=x\n")
	_, _, err := Parse([]byte(b.String()))
	var le *LineError
	if !errors.Is(err, ErrTooManyEntries) || !errors.As(err, &le) || le.Line != MaxEntries+3 {
		t.Fatalf("error = %v, want %v on line %d", err, ErrTooManyEntries, MaxEntries+3)
	}
}

// The values are copies: wiping the file afterwards does not touch them.
func TestParseCopies(t *testing.T) {
	in := []byte("A=abcdefgh12\nB=\"abcdefgh\\n34\"\n")
	got, _, err := Parse(in)
	if err != nil {
		t.Fatal(err)
	}
	clear(in)
	for i, s := range []string{"abcdefgh12", "abcdefgh\n34"} {
		v, err := secret.NewValue([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		if !got[i].Value.Equal(v) {
			t.Errorf("%s changed when the file was wiped", got[i].Name)
		}
	}
}
