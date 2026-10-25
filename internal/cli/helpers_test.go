package cli

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/matiasvagli/bitgote/internal/tty"
)

// testEnv points every directory bitgote uses at a temp dir, so no test
// can touch the real vault or audit log.
func testEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home+"/config")
	t.Setenv("XDG_STATE_HOME", home+"/state")
	t.Setenv("XDG_RUNTIME_DIR", home+"/run")
	return home
}

// fakeTerminal answers from scripted queues. Once a queue runs out it
// fails with tty.ErrCanceled, like ^D.
type fakeTerminal struct {
	hidden   [][]byte
	confirms []bool
	choices  []tty.Choice
	err      error // returned by every question when set

	asked  []string
	given  [][]byte // what ReadHidden handed out, to check it was wiped
	out    bytes.Buffer
	closed bool
}

func (f *fakeTerminal) Print(text string) error {
	f.out.WriteString(text)
	return nil
}

func (f *fakeTerminal) ReadHidden(prompt string, limit int) ([]byte, error) {
	f.asked = append(f.asked, prompt)
	if f.err != nil {
		return nil, f.err
	}
	if len(f.hidden) == 0 {
		return nil, tty.ErrCanceled
	}
	b := f.hidden[0]
	f.hidden = f.hidden[1:]
	if len(b) > limit {
		return nil, tty.ErrTooLong
	}
	f.given = append(f.given, b)
	return b, nil
}

func (f *fakeTerminal) Confirm(question string) (bool, error) {
	f.asked = append(f.asked, question)
	if f.err != nil {
		return false, f.err
	}
	if len(f.confirms) == 0 {
		return false, tty.ErrCanceled
	}
	c := f.confirms[0]
	f.confirms = f.confirms[1:]
	return c, nil
}

func (f *fakeTerminal) Approve(ctx context.Context, question string) (tty.Choice, error) {
	f.asked = append(f.asked, question)
	if f.err != nil {
		return tty.ChoiceNo, f.err
	}
	if err := ctx.Err(); err != nil {
		return tty.ChoiceNo, err
	}
	if len(f.choices) == 0 {
		return tty.ChoiceNo, tty.ErrCanceled
	}
	c := f.choices[0]
	f.choices = f.choices[1:]
	return c, nil
}

func (f *fakeTerminal) Close() error {
	f.closed = true
	return nil
}

// newTestApp is an app whose terminal is term and whose output goes to
// the returned buffers.
func newTestApp(term *fakeTerminal) (*app, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	a := newApp(&stdout, &stderr)
	a.openTerminal = func() (terminal, error) { return term, nil }
	a.now = func() time.Time { return time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC) }
	return a, &stdout, &stderr
}

// wiped reports whether every byte of every buffer is zero.
func wiped(bufs [][]byte) bool {
	for _, b := range bufs {
		for _, c := range b {
			if c != 0 {
				return false
			}
		}
	}
	return true
}
