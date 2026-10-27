// Package dotenv reads .env files in a strict subset of the format: what it
// can't read the way the app would is a line left out or an error, never a
// guess. Both give the line, never the text.
package dotenv

import (
	"bytes"
	"fmt"
	"unicode/utf8"

	"github.com/matiasvagli/bitgote/internal/secret"
)

// MaxFileLen is the largest file Parse reads.
const MaxFileLen = 1 << 20

// MaxEntries is the most variables a file can have: checking that no name
// holds a value takes time that grows with names times values.
const MaxEntries = 1000

// Entry is one variable of the file. Value is zero when the value is
// shorter than secret.MinValueLen: too short to be a secret, so it isn't
// kept.
type Entry struct {
	Name  string
	Value secret.Value
	Line  int
}

// Skip is a line Parse left out, for Err: every library ends its value in
// the same place, but the app may read it otherwise (ErrInterpolation), or
// its name holds a value (ErrNameHoldsValue). Name is empty then: it would
// show the value.
type Skip struct {
	Line int
	Name string
	Err  error
}

type raw struct {
	name  string
	value []byte
	line  int
	skip  error // why the line is left out, if it is
}

// Parse reads the whole file, but for the lines it leaves out, or nothing.
// It doesn't change b, and the values it returns are copies.
func Parse(b []byte) ([]Entry, []Skip, error) {
	if len(b) > MaxFileLen {
		return nil, nil, fmt.Errorf("%w: maximum is %d bytes", ErrTooLarge, MaxFileLen)
	}
	if err := checkBytes(b); err != nil {
		return nil, nil, err
	}
	var raws []raw
	defer func() {
		for _, r := range raws {
			clear(r.value)
		}
	}()
	seen := make(map[string]bool)
	p := parser{in: b, line: 1}
	for !p.eof() {
		if t := bytes.TrimLeft(p.restOfLine(), " \t"); len(t) == 0 || t[0] == '#' {
			p.nextLine()
			continue
		}
		p.skipBlanks()
		r, err := p.assignment()
		if err != nil {
			return nil, nil, err
		}
		raws = append(raws, r)
		if len(raws) > MaxEntries {
			return nil, nil, lineErr(r.line, ErrTooManyEntries)
		}
		// Lines left out count: the app reads one of the two.
		if seen[r.name] {
			return nil, nil, lineErr(r.line, ErrDuplicateName)
		}
		seen[r.name] = true
		if len(r.value) > secret.MaxValueLen {
			return nil, nil, lineErr(r.line, fmt.Errorf("%w: maximum is %d bytes", secret.ErrValueTooLong, secret.MaxValueLen))
		}
		p.nextLine()
	}
	// Everything is checked before the first Value: a Value can't be wiped,
	// so a file that is refused leaves none behind. The patterns checkNames
	// builds are not wiped either: that is redact's to fix.
	held, err := checkNames(raws)
	if err != nil {
		return nil, nil, err
	}
	entries := make([]Entry, 0, len(raws))
	var skipped []Skip
	for i, r := range raws {
		switch {
		case held[i]:
			skipped = append(skipped, Skip{Line: r.line, Err: ErrNameHoldsValue})
			continue
		case r.skip != nil:
			skipped = append(skipped, Skip{Line: r.line, Name: r.name, Err: r.skip})
			continue
		}
		e := Entry{Name: r.name, Line: r.line}
		if len(r.value) >= secret.MinValueLen {
			// It can't fail: lengths and bytes were checked. If that changes,
			// the file is refused.
			v, err := secret.NewValue(r.value)
			if err != nil {
				return nil, nil, lineErr(r.line, err)
			}
			e.Value = v
		}
		entries = append(entries, e)
	}
	return entries, skipped, nil
}

// checkBytes finds the first line with a NUL, invalid UTF-8 or a carriage
// return. A '\n' is never part of a multi-byte rune, so checking line by
// line is the same as checking the whole file.
func checkBytes(b []byte) error {
	for n := 1; len(b) > 0; n++ {
		line, rest, _ := bytes.Cut(b, []byte{'\n'})
		switch {
		case bytes.IndexByte(line, 0) >= 0 || !utf8.Valid(line):
			return lineErr(n, ErrEncoding)
		case bytes.IndexByte(line, '\r') >= 0:
			return lineErr(n, ErrCarriageReturn)
		}
		b = rest
	}
	return nil
}

type parser struct {
	in   []byte
	i    int // next byte to read
	line int // line of in[i]
}

func (p *parser) eof() bool {
	return p.i >= len(p.in)
}

func (p *parser) restOfLine() []byte {
	rest := p.in[p.i:]
	if j := bytes.IndexByte(rest, '\n'); j >= 0 {
		return rest[:j]
	}
	return rest
}

// nextLine moves past the next '\n', or to the end of the file.
func (p *parser) nextLine() {
	p.i += len(p.restOfLine())
	if !p.eof() {
		p.i++
		p.line++
	}
}

func (p *parser) skipBlanks() {
	for !p.eof() && (p.in[p.i] == ' ' || p.in[p.i] == '\t') {
		p.i++
	}
}

// assignment reads [export ]NAME=value. It stops at the end of the value's
// last line.
func (p *parser) assignment() (raw, error) {
	r := raw{line: p.line}
	rest := p.restOfLine()
	if after, ok := bytes.CutPrefix(rest, []byte("export")); ok && len(after) > 0 && (after[0] == ' ' || after[0] == '\t') {
		p.i += len("export")
		p.skipBlanks()
		rest = p.restOfLine()
	}
	eq := bytes.IndexByte(rest, '=')
	if eq < 0 {
		return raw{}, lineErr(r.line, ErrSyntax)
	}
	r.name = string(rest[:eq])
	if secret.ValidateName(r.name) != nil {
		return raw{}, lineErr(r.line, ErrBadName)
	}
	p.i += eq + 1
	v, expands, err := p.value()
	if err != nil {
		return raw{}, err
	}
	r.value = v
	if expands {
		r.skip = ErrInterpolation
	}
	return r, nil
}

// value returns a fresh buffer the caller wipes, and whether it has $ or
// backticks, which Next.js and Vite expand even between single quotes. Such
// a value is read whole, so that a backslash or anything else that changes
// where a library ends it refuses the file: only then can the line be left
// out.
func (p *parser) value() ([]byte, bool, error) {
	if p.eof() {
		return nil, false, nil
	}
	var v []byte
	var expands bool
	var err error
	switch p.in[p.i] {
	case '\'':
		v, expands, err = p.singleQuoted()
	case '"':
		v, expands, err = p.doubleQuoted()
	case '`':
		// node's dotenv reads it up to the next backtick, lines below if
		// need be.
		return nil, false, lineErr(p.line, ErrBacktickQuote)
	default:
		return p.bare()
	}
	if err == nil {
		err = p.endOfQuoted()
	}
	if err != nil {
		clear(v)
		return nil, false, err
	}
	return v, expands, nil
}

// bare takes the rest of the line. Anything a dotenv library could trim,
// cut at, unquote or unescape needs quotes instead.
func (p *parser) bare() ([]byte, bool, error) {
	rest := p.restOfLine()
	expands := false
	for _, c := range rest {
		switch {
		case c == '$' || c == '`':
			expands = true
		case c <= ' ' || c >= 0x7f || c == '#' || c == '\'' || c == '"' || c == '\\':
			return nil, false, lineErr(p.line, ErrNeedsQuotes)
		}
	}
	p.i += len(rest)
	return bytes.Clone(rest), expands, nil
}

// singleQuoted takes everything up to the next quote, newlines included.
// Single quotes don't make backslashes literal everywhere: python's dotenv
// unescapes \\ and \', and node's doesn't end the value at \'. Those values
// are refused, and checked before any copy is made.
func (p *parser) singleQuoted() ([]byte, bool, error) {
	start := p.line
	p.i++
	end := bytes.IndexByte(p.in[p.i:], '\'')
	if end < 0 {
		return nil, false, lineErr(start, ErrUnclosedQuote)
	}
	in := p.in[p.i : p.i+end]
	expands := false
	for _, c := range in {
		switch c {
		case '$', '`':
			expands = true
		case '\\':
			return nil, false, lineErr(p.line, ErrBadEscape)
		case '\n':
			p.line++
		}
	}
	p.i += end + 1
	return bytes.Clone(in), expands, nil
}

// doubleQuoted takes everything up to the next unescaped quote, newlines
// included, with \n as the only escape: node's dotenv keeps the backslash
// of \" and \\, python's drops it.
func (p *parser) doubleQuoted() ([]byte, bool, error) {
	start := p.line
	p.i++
	end := closingQuote(p.in[p.i:])
	if end < 0 {
		return nil, false, lineErr(start, ErrUnclosedQuote)
	}
	in := p.in[p.i : p.i+end]
	// Escapes only shrink the value: appending never reallocates and
	// leaves no copy behind.
	v := make([]byte, 0, len(in))
	expands := false
	for k := 0; k < len(in); k++ {
		c := in[k]
		switch c {
		case '$', '`':
			expands = true
		case '\n':
			p.line++
		case '\\':
			k++ // closingQuote saw the escaped byte
			if in[k] != 'n' {
				clear(v)
				return nil, false, lineErr(p.line, ErrBadEscape)
			}
			c = '\n'
		}
		v = append(v, c)
	}
	p.i += end + 1
	return v, expands, nil
}

// closingQuote returns the index of the first quote not escaped by a
// backslash, or -1.
func closingQuote(b []byte) int {
	for k := 0; k < len(b); k++ {
		switch b[k] {
		case '\\':
			k++
		case '"':
			return k
		}
	}
	return -1
}

// endOfQuoted accepts only blanks between a closing quote and the end of
// its line: no inline comments.
func (p *parser) endOfQuoted() error {
	p.skipBlanks()
	if !p.eof() && p.in[p.i] != '\n' {
		return lineErr(p.line, ErrTextAfterQuote)
	}
	return nil
}
