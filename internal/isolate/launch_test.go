package isolate

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const testToken = "abcdefghijklmnopqrstuvwxyz"

func testEnv() []string {
	proxy := "http://bitgote:" + testToken + "@127.0.0.1:47474"
	return []string{
		"TERM=xterm", "HTTPS_PROXY=" + proxy, "https_proxy=" + proxy,
		"NODE_EXTRA_CA_CERTS=/var/lib/bitgote/ca-1.pem",
	}
}

func TestNewLaunch(t *testing.T) {
	command := []string{"claude", "--model", "x"}
	l, err := NewLaunch(SudoPath, AgentUser, testEnv(), command)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		SudoPath, "-n", "-u", AgentUser,
		"--preserve-env=TERM,HTTPS_PROXY,https_proxy,NODE_EXTRA_CA_CERTS",
		"--", "claude", "--model", "x",
	}
	if !reflect.DeepEqual(l.Argv, want) {
		t.Errorf("argv = %q\nwant   %q", l.Argv, want)
	}
	if !reflect.DeepEqual(l.Env, testEnv()) {
		t.Errorf("env = %q, want it as it was given", l.Env)
	}
	if !reflect.DeepEqual(l.Command, command) {
		t.Errorf("command = %q", l.Command)
	}
}

// The launch is a copy: the caller reusing its slices afterwards cannot change
// what sudo is going to receive.
func TestNewLaunchDoesNotShareItsInputs(t *testing.T) {
	env := testEnv()
	command := []string{"claude", "--model", "x"}
	l, err := NewLaunch(SudoPath, AgentUser, env, command)
	if err != nil {
		t.Fatal(err)
	}
	env[0] = "TERM=changed"
	command[0] = "changed"
	if l.Env[0] != "TERM=xterm" {
		t.Errorf("env[0] = %q: the launch shares the caller's environment", l.Env[0])
	}
	if l.Command[0] != "claude" {
		t.Errorf("command[0] = %q: the launch shares the caller's command", l.Command[0])
	}
	if l.Argv[len(l.Argv)-3] != "claude" {
		t.Errorf("argv holds %q: the launch shares the caller's command", l.Argv[len(l.Argv)-3])
	}
}

// argv is readable by every user through /proc/PID/cmdline: only names go in
// it, and the values travel in the environment of the sudo process.
func TestLaunchKeepsValuesOutOfArgv(t *testing.T) {
	l, err := NewLaunch(SudoPath, AgentUser, testEnv(), []string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	for _, arg := range l.Argv {
		if strings.Contains(arg, testToken) || strings.Contains(arg, "127.0.0.1") || strings.Contains(arg, "xterm") {
			t.Errorf("a value reached argv: %q", arg)
		}
	}
}

// Everything after -- is the command, whatever it looks like.
func TestLaunchCommandAfterTheOptions(t *testing.T) {
	command := []string{"-u", "root", "--preserve-env", "id"}
	l, err := NewLaunch(SudoPath, AgentUser, testEnv(), command)
	if err != nil {
		t.Fatal(err)
	}
	n := len(l.Argv) - len(command)
	if l.Argv[n-1] != "--" || !reflect.DeepEqual(l.Argv[n:], command) {
		t.Errorf("argv = %q: the command is not alone after --", l.Argv)
	}
}

func TestLaunchPreservesEachNameOnce(t *testing.T) {
	l, err := NewLaunch(SudoPath, AgentUser, []string{"A=1", "B=2", "A=3"}, []string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	if l.Argv[4] != "--preserve-env=A,B" {
		t.Errorf("preserve = %q, want each name once", l.Argv[4])
	}
}

// A path that has an = is still a command: only a bare word with an = is
// refused, because that is what sudo may read as an assignment.
func TestNewLaunchAcceptsEqualsInAPath(t *testing.T) {
	for _, name := range []string{"./a=b", "/srv/x=y/bin/tool", "../a=b", "tool"} {
		if _, err := NewLaunch(SudoPath, AgentUser, testEnv(), []string{name}); err != nil {
			t.Errorf("command %q: %v", name, err)
		}
	}
}

// The launch carries the proxy token in Env: printing it, whatever the verb,
// shows the names and not the values.
func TestLaunchDoesNotPrintTheEnvironment(t *testing.T) {
	l, err := NewLaunch(SudoPath, AgentUser, testEnv(), []string{"claude"})
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		fmt.Sprintf("%v", l), fmt.Sprintf("%+v", l), fmt.Sprintf("%#v", l), fmt.Sprintf("%s", l),
		fmt.Sprintf("%v", &l), fmt.Sprint(l),
	} {
		if strings.Contains(text, testToken) || strings.Contains(text, "xterm") || strings.Contains(text, "127.0.0.1") {
			t.Errorf("a value of the environment was printed: %s", text)
		}
		if !strings.Contains(text, "HTTPS_PROXY") || !strings.Contains(text, "claude") {
			t.Errorf("the print lacks the names or the command: %s", text)
		}
	}
	data, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), testToken) {
		t.Errorf("json holds the token: %s", data)
	}
}

func TestNewLaunchRejects(t *testing.T) {
	good := func() (sudo, user string, env, command []string) {
		return SudoPath, AgentUser, testEnv(), []string{"true"}
	}
	tests := []struct {
		name   string
		mutate func(sudo, user *string, env, command *[]string)
	}{
		{"relative sudo", func(s, _ *string, _, _ *[]string) { *s = "sudo" }},
		{"empty sudo", func(s, _ *string, _, _ *[]string) { *s = "" }},
		{"empty user", func(_, u *string, _, _ *[]string) { *u = "" }},
		{"user that is an option", func(_, u *string, _, _ *[]string) { *u = "-s" }},
		{"user with a space", func(_, u *string, _, _ *[]string) { *u = "a b" }},
		{"user with a comma", func(_, u *string, _, _ *[]string) { *u = "a,b" }},
		{"root", func(_, u *string, _, _ *[]string) { *u = "root" }},
		{"no command", func(_, _ *string, _, c *[]string) { *c = nil }},
		{"empty command name", func(_, _ *string, _, c *[]string) { *c = []string{""} }},
		// sudo reads VAR=value in front of the command as an assignment, and with
		// SETENV in sudoers it would reach the agent past the list of agentEnv.
		{"command that is an assignment", func(_, _ *string, _, c *[]string) { *c = []string{"FOO=1", "claude"} }},
		{"command that sets LD_PRELOAD", func(_, _ *string, _, c *[]string) { *c = []string{"LD_PRELOAD=/tmp/x.so", "id"} }},
		{"command that sets an empty variable", func(_, _ *string, _, c *[]string) { *c = []string{"A_1=", "id"} }},
		// Not a valid variable name, but not worth finding out what sudo does with it.
		{"command with a dash before the =", func(_, _ *string, _, c *[]string) { *c = []string{"a-b=c", "id"} }},
		{"command with a digit before the =", func(_, _ *string, _, c *[]string) { *c = []string{"1a=b", "id"} }},
		{"command with nothing before the =", func(_, _ *string, _, c *[]string) { *c = []string{"=x", "id"} }},
		// --preserve-env with an empty list is -E: it would pass everything.
		{"no env", func(_, _ *string, e, _ *[]string) { *e = nil }},
		{"entry without =", func(_, _ *string, e, _ *[]string) { *e = []string{"FOO"} }},
		{"empty name", func(_, _ *string, e, _ *[]string) { *e = []string{"=1"} }},
		{"name with a space", func(_, _ *string, e, _ *[]string) { *e = []string{"A B=1"} }},
		{"name with a comma", func(_, _ *string, e, _ *[]string) { *e = []string{"A,B=1"} }},
		{"name with a dash", func(_, _ *string, e, _ *[]string) { *e = []string{"A-B=1"} }},
		{"name starting with a digit", func(_, _ *string, e, _ *[]string) { *e = []string{"1A=x"} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sudo, user, env, command := good()
			tt.mutate(&sudo, &user, &env, &command)
			l, err := NewLaunch(sudo, user, env, command)
			if !errors.Is(err, ErrBadLaunch) {
				t.Errorf("err = %v, want ErrBadLaunch", err)
			}
			if l.Argv != nil || l.Env != nil || l.Command != nil {
				t.Errorf("NewLaunch returned a launch with its error: %+v", l)
			}
		})
	}
}
