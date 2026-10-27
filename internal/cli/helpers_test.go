package cli

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/matiasvagli/bitgote/internal/isolate"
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
	err      error  // returned by every question when set
	onAsk    func() // runs as each question is asked, when set
	// hold, when set, is closed by the first Approve, which then waits for
	// its ctx and takes a moment to answer, like a terminal restoring its mode.
	hold chan struct{}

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
	if f.onAsk != nil {
		f.onAsk()
	}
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
	if f.onAsk != nil {
		f.onAsk()
	}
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
	if f.hold != nil {
		close(f.hold)
		f.hold = nil
		<-ctx.Done()
		time.Sleep(100 * time.Millisecond)
		return tty.ChoiceSession, ctx.Err()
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

// fakeHost is a machine where bitgote-agent exists and the home is closed.
// Tests break one thing at a time: no test needs root or a real agent user.
type fakeHost struct {
	human, agent isolate.Account
	noAgent      bool
	files        map[string]isolate.FileInfo
}

func newFakeHost() *fakeHost {
	return &fakeHost{
		human: isolate.Account{Name: "human", UID: 1000, Home: "/home/human", Groups: []int{1000, 27}},
		agent: isolate.Account{Name: isolate.AgentUser, UID: 1001, Home: "/home/bitgote-agent", Groups: []int{1001}},
		files: map[string]isolate.FileInfo{
			"/home/human": {Mode: fs.ModeDir | 0o750, UID: 1000},
		},
	}
}

func (h *fakeHost) Current() (isolate.Account, error) { return h.human, nil }

func (h *fakeHost) Lookup(name string) (isolate.Account, error) {
	if h.noAgent || name != isolate.AgentUser {
		return isolate.Account{}, isolate.ErrUserMissing
	}
	return h.agent, nil
}

func (h *fakeHost) Stat(path string) (isolate.FileInfo, error) {
	fi, ok := h.files[path]
	if !ok {
		return isolate.FileInfo{}, &fs.PathError{Op: "stat", Path: path, Err: fs.ErrNotExist}
	}
	return fi, nil
}

func (h *fakeHost) Lstat(path string) (isolate.FileInfo, error) { return h.Stat(path) }

// directCmd starts the agent's command itself, with the environment sudo
// would have kept: the tests do not go through sudo. The fake machine has the
// firewall, so the probe is refused, and the agent can't read the human's
// files.
func directCmd(l isolate.Launch) *exec.Cmd {
	switch {
	case isProbe(l):
		return exec.Command("sh", "-c", fmt.Sprintf("exit %d", probeRefused))
	case isReadProbe(l):
		return exec.Command("sh", "-c", fmt.Sprintf("exit %d", readProbeDenied))
	}
	cmd := exec.Command(l.Command[0], l.Command[1:]...)
	cmd.Env = l.Env
	return cmd
}

// newTestApp is an app whose terminal is term and whose output goes to
// the returned buffers. Its machine is a fakeHost and it has no share dir, so
// run refuses to start until newRunApp gives it one.
func newTestApp(term *fakeTerminal) (*app, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	a := newApp(&stdout, &stderr)
	a.openTerminal = func() (terminal, error) { return term, nil }
	a.now = func() time.Time { return time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC) }
	a.host = newFakeHost()
	a.newCmd = directCmd
	a.shareDir = ""
	a.readFile = func(string) ([]byte, error) { return []byte("0\n"), nil }
	return a, &stdout, &stderr
}

// newRunApp is a newTestApp that can run commands: its share dir is a real
// temporary directory, owned by the human of the fake host.
func newRunApp(t *testing.T, term *fakeTerminal) (*app, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	a, stdout, stderr := newTestApp(term)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	a.shareDir = dir
	a.fakeHost().files[dir] = isolate.FileInfo{Mode: fs.ModeDir | 0o755, UID: 1000}
	return a, stdout, stderr
}

func (a *app) fakeHost() *fakeHost { return a.host.(*fakeHost) }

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
