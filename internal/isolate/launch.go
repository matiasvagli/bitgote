package isolate

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Launch is how to start the agent as another user.
type Launch struct {
	// Argv is what to exec: sudo, its options and then the command.
	Argv []string
	// Env is the environment of the sudo process. The values live here and
	// never in Argv, which every user can read in /proc/PID/cmdline.
	Env []string `json:"-"`
	// Command is the agent's own command, without sudo.
	Command []string
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// String shows the names of the environment and never the values: Env holds the
// proxy token, and a launch that is printed or logged by mistake must not leak it.
func (l Launch) String() string {
	names := make([]string, len(l.Env))
	for i, entry := range l.Env {
		names[i], _, _ = strings.Cut(entry, "=")
	}
	return fmt.Sprintf("launch{argv: %q, env: %q, command: %q}", l.Argv, names, l.Command)
}

// GoString covers %#v, which would otherwise print every field.
func (l Launch) GoString() string { return l.String() }

// assignment reports whether sudo may read word as VAR=value instead of as the
// command. With SETENV in sudoers, that would set a variable of the agent past
// the list of names in --preserve-env. A path such as ./a=b is a command.
func assignment(word string) bool {
	name, _, ok := strings.Cut(word, "=")
	return ok && !strings.Contains(name, "/")
}

// NewLaunch builds the sudo invocation. sudo resets the environment and keeps
// only the variables named in --preserve-env, so the agent gets exactly env.
// The command goes after --, so nothing in it is read as an option.
func NewLaunch(sudo, agentUser string, env, command []string) (Launch, error) {
	switch {
	case !filepath.IsAbs(sudo):
		return Launch{}, fmt.Errorf("%w: sudo path is not absolute", ErrBadLaunch)
	case !userName.MatchString(agentUser) || agentUser == "root":
		return Launch{}, fmt.Errorf("%w: bad agent user name", ErrBadLaunch)
	case len(command) == 0 || command[0] == "":
		return Launch{}, fmt.Errorf("%w: no command", ErrBadLaunch)
	case assignment(command[0]):
		return Launch{}, fmt.Errorf("%w: command looks like a variable assignment", ErrBadLaunch)
	case len(env) == 0:
		// An empty --preserve-env list would be -E: it would keep everything.
		return Launch{}, fmt.Errorf("%w: no environment to preserve", ErrBadLaunch)
	}
	var names []string
	for _, entry := range env {
		name, _, ok := strings.Cut(entry, "=")
		if !ok || !envName.MatchString(name) {
			return Launch{}, fmt.Errorf("%w: bad environment entry", ErrBadLaunch)
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	argv := []string{sudo, "-n", "-u", agentUser, "--preserve-env=" + strings.Join(names, ","), "--"}
	return Launch{
		Argv:    append(argv, command...),
		Env:     slices.Clone(env),
		Command: slices.Clone(command),
	}, nil
}
