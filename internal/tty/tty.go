// Package tty talks to the human through the controlling terminal: the
// passphrase, secret values and approvals. It uses /dev/tty instead of stdin
// and stdout, so an agent that runs bitgote with its own pipes can't answer
// for the human.
//
// It can't stop a process running as the same user from typing into the
// terminal (TIOCSTI); that is why the proxy runs in a terminal of its own.
package tty

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"
)

// maxAnswer is the longest answer Confirm and Approve take.
const maxAnswer = 64

// settle is how long the terminal must stay quiet for its input queue to
// count as empty. Keys that arrive faster than this after Enter, as in a
// paste, count as more of the same input.
const settle = 50 * time.Millisecond

// Terminal is the controlling terminal. It is safe for concurrent use: a
// question and its answer are one unit, so the proxy's approvals don't mix.
type Terminal struct {
	mu sync.Mutex
	f  *os.File
}

// Open opens the controlling terminal. It fails with ErrNoTerminal if there
// is none, as for a daemon or a detached process.
func Open() (*Terminal, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoTerminal, err)
	}
	return &Terminal{f: f}, nil
}

// Close closes the terminal, after waiting for a pending question to be
// answered.
func (t *Terminal) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.f.Close()
}

// Print shows text to the human, with control characters escaped as in
// Clean except newlines and tabs.
func (t *Terminal) Print(text string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, err := io.WriteString(t.f, cleanText(text))
	return err
}

// ReadHidden shows prompt and reads a line of at most limit bytes, for the
// passphrase and secret values. The screen gets a star per character, never
// the line. The caller wipes the returned buffer up to its capacity. See
// readLine for the errors.
//
// Pasting more than one line fails with ErrMultiline and the rest of the
// paste is thrown away, so it doesn't reach the shell once bitgote exits.
func (t *Terminal) ReadHidden(prompt string, limit int) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ask(context.Background(), prompt, &mask{w: t.f}, limit)
}

// Confirm asks question and reports whether the human answered "s", "si" or
// "sí", in any case. Anything else is no, including an answer with control
// characters or more than one line. It fails with ErrInterrupted on ^C,
// ErrCanceled on ^D, or a terminal error.
func (t *Terminal) Confirm(question string) (bool, error) {
	answer, err := t.reply(context.Background(), question)
	if err != nil {
		return false, err
	}
	return isYes(answer), nil
}

// Choice is the human's answer to Approve. The zero value is no.
type Choice int

const (
	ChoiceNo      Choice = iota
	ChoiceOnce           // "s", "si" or "sí"
	ChoiceSession        // "t" or "toda"
)

// Approve asks question and reads one of three answers, in any case: "s",
// "si" or "sí" for once, "t" or "toda" for the whole session and anything
// else for no. Like Confirm, an answer that isn't clean is no, and it fails
// the same way on ^C and ^D.
//
// Once ctx is done Approve stops waiting for the answer and fails with
// ctx's error. If ctx is done before its turn comes, behind another
// question, the question is never shown.
func (t *Terminal) Approve(ctx context.Context, question string) (Choice, error) {
	answer, err := t.reply(ctx, question)
	if err != nil {
		return ChoiceNo, err
	}
	return parseChoice(answer), nil
}

// reply asks question and returns the answer, empty if it has control
// characters, is too long or goes on past Enter.
func (t *Terminal) reply(ctx context.Context, question string) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	answer, err := t.ask(ctx, question, t.f, maxAnswer)
	switch {
	case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrTooLong), errors.Is(err, ErrMultiline):
		return nil, nil
	}
	return answer, err
}

// ask shows prompt and reads the answer with the terminal in raw mode. In
// raw mode ^C arrives as a key, instead of killing the process and leaving
// echo off, and nothing typed before the prompt or after Enter is taken as
// the answer. Once ctx is done, it stops waiting and fails with ctx's error.
func (t *Terminal) ask(ctx context.Context, prompt string, echo io.Writer, limit int) (line []byte, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var old *term.State
	err = t.control(func(fd int) (err error) {
		old, err = term.MakeRaw(fd)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("set raw mode: %w", err)
	}
	defer func() {
		rerr := t.control(func(fd int) error { return term.Restore(fd, old) })
		if rerr != nil && err == nil {
			clear(line[:cap(line)])
			line, err = nil, fmt.Errorf("restore terminal mode: %w", rerr)
		}
	}()

	// Typed before the question was shown, so it can't be its answer.
	if _, err := t.discard(); err != nil {
		return nil, err
	}
	// After discard, which sets deadlines of its own.
	defer t.cancelRead(ctx)()
	if _, err := io.WriteString(t.f, toRaw(cleanText(prompt))); err != nil {
		return nil, err
	}
	line, err = readLine(&byteReader{f: t.f}, echo, limit)
	if err != nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	_, werr := io.WriteString(t.f, "\r\n")
	// The rest of a multi-line paste: left there, the shell would run it and
	// keep it in its history once bitgote exits.
	more, derr := t.discard()
	switch {
	case err != nil:
		return nil, err
	case more:
		err = ErrMultiline
	case werr != nil:
		err = werr
	case derr != nil:
		err = derr
	default:
		return line, nil
	}
	clear(line[:cap(line)])
	return nil, err
}

// discard throws away the terminal's queued input until no key arrives for
// settle, and reports whether there was any.
func (t *Terminal) discard() (bool, error) {
	var b [256]byte
	defer clear(b[:])
	defer t.f.SetReadDeadline(time.Time{})
	more := false
	for {
		if err := t.f.SetReadDeadline(time.Now().Add(settle)); err != nil {
			return more, err
		}
		n, err := t.f.Read(b[:])
		more = more || n > 0
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			return more, nil
		case err != nil:
			return more, err
		}
	}
}

// cancelRead makes the pending read fail once ctx is done, until the
// returned function is called. A ctx already done fails it at once.
func (t *Terminal) cancelRead(ctx context.Context) (stop func()) {
	fired := make(chan struct{})
	stopFunc := context.AfterFunc(ctx, func() {
		t.f.SetReadDeadline(time.Now())
		close(fired)
	})
	return func() {
		// A deadline set late would cut the next question short. The one
		// left here is cleared by the next discard.
		if !stopFunc() {
			<-fired
		}
	}
}

// control runs fn on the terminal's file descriptor. f.Fd would put the file
// in blocking mode and break the read deadlines discard relies on.
func (t *Terminal) control(fn func(fd int) error) error {
	rc, err := t.f.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = fn(int(fd)) }); err != nil {
		return err
	}
	return ferr
}

// toRaw turns newlines into \r\n: raw mode turns off the terminal's own
// conversion.
func toRaw(s string) string {
	return strings.ReplaceAll(s, "\n", "\r\n")
}

// byteReader reads the terminal a byte at a time, so nothing past Enter is
// taken out of its queue.
type byteReader struct {
	f *os.File
	b [1]byte
}

func (r *byteReader) ReadByte() (byte, error) {
	_, err := io.ReadFull(r.f, r.b[:])
	c := r.b[0]
	r.b[0] = 0
	return c, err
}
