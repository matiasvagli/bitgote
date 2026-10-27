package provider

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/matiasvagli/bitgote/internal/redact"
	"github.com/matiasvagli/bitgote/internal/secret"
)

// field is one variable as an adapter read it. A problem with one variable
// goes in err rather than stopping the read: the error that names it is
// checked against every value of the response.
type field struct {
	name  string
	state State  // Readable, Unreadable or System
	value string // as the provider sent it, unchecked
	err   error
}

// named returns how an error names a provider's variable: quoted, unless
// the name holds a value of the response in a form the proxy hides. The
// proxy redacts its errors, but only with the values it had before the
// fetch. Values the fetch refuses count too.
func named(fields []field) func(string) string {
	return func(name string) string {
		var values [][]byte
		defer func() {
			for _, v := range values {
				clear(v)
			}
		}()
		for _, f := range fields {
			if f.state != System && len(f.value) >= secret.MinValueLen {
				values = append(values, []byte(f.value))
			}
		}
		red, err := redact.New(values)
		if err != nil || red.ContainsFold([]byte(name)) {
			return "a variable whose name holds a value"
		}
		return quote(name)
	}
}

// entry checks f's value. A NUL or invalid UTF-8 refuses the import even in
// a short value or a system variable's: the response is not what the
// adapter expects.
func (f field) entry() (Entry, error) {
	switch {
	case f.err != nil:
		return Entry{}, f.err
	case f.state == Unreadable:
		return Entry{Name: f.name, State: Unreadable}, nil
	case f.state != Readable && f.state != System:
		return Entry{}, fmt.Errorf("%w: state %v", ErrBadResponse, f.state)
	case !utf8.ValidString(f.value) || strings.IndexByte(f.value, 0) >= 0:
		return Entry{}, fmt.Errorf("%w: %w", ErrBadValue, secret.ErrValueInvalid)
	case len(f.value) < secret.MinValueLen && f.state == System:
		return Entry{Name: f.name, State: System}, nil
	case len(f.value) < secret.MinValueLen:
		return Entry{Name: f.name, State: Short}, nil
	}
	b := []byte(f.value)
	v, err := secret.NewValue(b)
	clear(b)
	if err != nil {
		return Entry{}, fmt.Errorf("%w: %w", ErrBadValue, err)
	}
	if f.state == System {
		return Entry{Name: f.name, State: System}, nil
	}
	return Entry{Name: f.name, State: Readable, Value: v}, nil
}
