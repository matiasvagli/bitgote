package dotenv

import (
	"errors"
	"fmt"
)

var (
	ErrTooLarge       = errors.New("env file is too large")
	ErrTooManyEntries = errors.New("env file has too many variables")
	ErrEncoding       = errors.New("env file must be valid utf-8 without nul bytes")
	ErrCarriageReturn = errors.New("env file has carriage returns")
	ErrSyntax         = errors.New("line is not a comment or NAME=value")
	ErrBadName        = errors.New("variable name must look like an env var, up to 128 chars")
	ErrNeedsQuotes    = errors.New("unquoted value with spaces, quotes, #, backslashes or non-ascii")
	ErrInterpolation  = errors.New("value uses $ or backticks")
	ErrBadEscape      = errors.New("backslash other than \\n between double quotes, or in single quotes")
	ErrBacktickQuote  = errors.New("unquoted value starts with a backtick")
	ErrUnclosedQuote  = errors.New("quote is not closed")
	ErrTextAfterQuote = errors.New("text after the closing quote")
	ErrDuplicateName  = errors.New("variable is defined twice")
	ErrNameHoldsValue = errors.New("variable name holds a value")
)

// LineError says which line of the file is wrong. It never carries the
// file's text: only the line number and a sentinel.
type LineError struct {
	Line int
	Err  error
}

func (e *LineError) Error() string {
	return fmt.Sprintf("line %d: %v", e.Line, e.Err)
}

func (e *LineError) Unwrap() error {
	return e.Err
}

func lineErr(line int, err error) error {
	return &LineError{Line: line, Err: err}
}
