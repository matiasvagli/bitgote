// Package cli is bitgote's command line. It parses the arguments, talks to
// the human in Spanish and wires the other packages together; the rules
// live in those packages, not here.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/matiasvagli/bitgote/internal/isolate"
	"github.com/matiasvagli/bitgote/internal/tty"
)

// Exit codes.
const (
	exitOK    = 0
	exitErr   = 1
	exitUsage = 2
)

// Run runs the command in args, without the program name, and returns the
// exit code.
func Run(args []string) int {
	return newApp(os.Stdout, os.Stderr).run(args)
}

// app is what every command gets. Tests replace the terminal, the machine
// and the way the agent is launched with fakes.
type app struct {
	stdout, stderr io.Writer
	openTerminal   func() (terminal, error)
	now            func() time.Time

	host     isolate.System                 // users and file modes of the machine
	newCmd   func(isolate.Launch) *exec.Cmd // how the agent's process is built
	shareDir string                         // public files run hands to the agent
	readFile func(path string) ([]byte, error)
}

// terminal is the human's terminal: *tty.Terminal outside tests. Passphrases
// and confirmations come only from here, never from stdin or argv.
type terminal interface {
	Print(text string) error
	ReadHidden(prompt string, limit int) ([]byte, error)
	Confirm(question string) (bool, error)
	Approve(ctx context.Context, question string) (tty.Choice, error)
	Close() error
}

func newApp(stdout, stderr io.Writer) *app {
	return &app{
		stdout: stdout,
		stderr: stderr,
		openTerminal: func() (terminal, error) {
			t, err := tty.Open()
			if err != nil {
				return nil, err
			}
			return t, nil
		},
		now:      time.Now,
		host:     isolate.OS{},
		newCmd:   sudoCmd,
		shareDir: isolate.ShareDir,
		readFile: os.ReadFile,
	}
}

// command is a subcommand. name has one or two words: "init", "secret set".
type command struct {
	name string
	args string // what goes after the name, for the usage line
	help string
	run  func(a *app, args []string) error
	// hidden commands are for bitgote itself, and help does not list them.
	hidden bool
}

// commands is every subcommand, in the order help shows them.
var commands = []command{}

func (a *app) run(args []string) int {
	if len(args) == 1 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		a.usage(a.stdout)
		return exitOK
	}
	cmd, rest, ok := find(args)
	if !ok {
		a.usage(a.stderr)
		return exitUsage
	}
	err := cmd.run(a, rest)
	var exit ExitError
	switch {
	case err == nil:
		return exitOK
	case errors.As(err, &exit):
		// The command run launched said how it ended; bitgote adds nothing.
		return exit.Code
	case errors.Is(err, ErrUsage):
		fmt.Fprintf(a.stderr, "bitgote: %s\nuso: bitgote %s %s\n", tty.Clean(err.Error()), cmd.name, cmd.args)
		return exitUsage
	}
	fmt.Fprintf(a.stderr, "bitgote: %s\n", tty.Clean(message(err)))
	return exitErr
}

// find picks the command whose name args start with, preferring two words
// over one.
func find(args []string) (command, []string, bool) {
	for _, n := range []int{2, 1} {
		if len(args) < n {
			continue
		}
		name := strings.Join(args[:n], " ")
		for _, c := range commands {
			if c.name == name {
				return c, args[n:], true
			}
		}
	}
	return command{}, nil, false
}

func (a *app) usage(w io.Writer) {
	fmt.Fprintln(w, "uso: bitgote <comando> [argumentos]")
	fmt.Fprintln(w)
	for _, c := range commands {
		if c.hidden {
			continue
		}
		fmt.Fprintf(w, "  %-36s %s\n", strings.TrimSpace(c.name+" "+c.args), c.help)
	}
}

// parseFlags parses args with the flags define adds and checks that what is
// left has between minArgs and maxArgs positional arguments. Flags go
// before the arguments.
func parseFlags(name string, args []string, minArgs, maxArgs int, define func(*flag.FlagSet)) ([]string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if define != nil {
		define(fs)
	}
	if err := fs.Parse(args); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUsage, err)
	}
	rest := fs.Args()
	if len(rest) < minArgs || len(rest) > maxArgs {
		return nil, fmt.Errorf("%w: wrong number of arguments", ErrUsage)
	}
	return rest, nil
}

// withTerminal opens the terminal, runs fn and closes it.
func (a *app) withTerminal(fn func(t terminal) error) error {
	t, err := a.openTerminal()
	if err != nil {
		return err
	}
	defer t.Close()
	return fn(t)
}
