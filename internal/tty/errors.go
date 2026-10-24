package tty

import "errors"

var (
	ErrNoTerminal   = errors.New("no terminal available")
	ErrInterrupted  = errors.New("interrupted")
	ErrCanceled     = errors.New("canceled")
	ErrInvalidInput = errors.New("input has control characters or invalid utf-8")
	ErrTooLong      = errors.New("input too long")
	ErrMultiline    = errors.New("input continued after enter")
)
