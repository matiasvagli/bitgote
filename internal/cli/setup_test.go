package cli

import (
	"errors"
	"flag"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/isolate"
)

// setupApp is an app whose human lives in a real temporary home, so that the
// workspaces setup resolves exist. The vault and the state it protects are in
// temporary directories too, never the real ones.
func setupApp(t *testing.T) (*app, string, *strings.Builder) {
	t.Helper()
	testEnv(t)
	home := t.TempDir()
	a, _, _ := newTestApp(&fakeTerminal{})
	a.fakeHost().human.Home = home
	out := &strings.Builder{}
	a.stdout = out
	return a, home, out
}

func workspaceOutside(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSetupPrintsThePlan(t *testing.T) {
	a, _, out := setupApp(t)
	ws := workspaceOutside(t)
	if err := runSetup(a, []string{"--port", "50123", "--workspace", ws}); err != nil {
		t.Fatalf("setup: %v", err)
	}
	text := out.String()
	for _, want := range []string{
		"useradd", isolate.AgentUser, "chmod o-rwx", isolate.ShareDir,
		"tcp dport 50123 accept", `meta skuid "bitgote-agent" reject`,
		"visudo -cf", "/etc/sudoers.d/bitgote", "setfacl", ws,
		"bitgote proxy --port 50123", "bitgote run --",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("setup output lacks %q:\n%s", want, text)
		}
	}
}

func TestSetupDefaultPort(t *testing.T) {
	a, _, out := setupApp(t)
	if err := runSetup(a, nil); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if want := "tcp dport 47474 accept"; !strings.Contains(out.String(), want) {
		t.Errorf("setup output lacks %q", want)
	}
}

// setup only prints. It does not run a thing, so it cannot lock the human out
// of sudo or open a firewall by mistake. The code that builds the plan has no
// way to start a process: it does not import os/exec, and setup does not make
// raw system calls either.
func TestSetupExecutesNothing(t *testing.T) {
	files, err := filepath.Glob("../isolate/*.go")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, "setup.go")
	forbidden := map[string][]string{"setup.go": {"os/exec", "syscall"}}
	checked := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		banned := append([]string{"os/exec"}, forbidden[file]...)
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			for _, b := range banned {
				if path == b {
					t.Errorf("%s imports %s: setup could run what it should only print", file, b)
				}
			}
		}
	}
	if checked < 5 {
		t.Errorf("looked at %d files, want setup.go and the isolate package", checked)
	}

	// And it writes nothing into the workspace.
	a, _, _ := setupApp(t)
	ws := workspaceOutside(t)
	if err := runSetup(a, []string{"--workspace", ws}); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(ws); len(entries) != 0 {
		t.Errorf("setup wrote into the workspace: %v", entries)
	}
}

// The output is a script that sh runs: without set -e it goes on after an error,
// and the steps that need a user that was never created, or a sudoers file that
// visudo rejected, run anyway.
func TestSetupStopsAtTheFirstError(t *testing.T) {
	a, _, out := setupApp(t)
	if err := runSetup(a, []string{"--workspace", workspaceOutside(t)}); err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(out.String(), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if l != "set -e" {
			t.Errorf("the first command is %q, want set -e", l)
		}
		return
	}
	t.Error("setup printed no commands")
}

// The shell has to read the whole output: sh -n parses it and runs nothing, so
// a quote or a heredoc that does not close shows up here.
func TestSetupPrintsAScriptTheShellParses(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	a, _, out := setupApp(t)
	ws := filepath.Join(workspaceOutside(t), "it's here")
	if err := os.Mkdir(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := runSetup(a, []string{"--workspace", ws}); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, "-n")
	cmd.Stdin = strings.NewReader(out.String())
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("sh -n: %v\n%s\n%s", err, msg, out)
	}
}

// proxy and setup define --port through the same function: the firewall rule
// names one port, so the two cannot disagree on the default.
func TestPortFlag(t *testing.T) {
	tests := []struct {
		args []string
		want int
	}{
		{nil, isolate.DefaultPort},
		{[]string{"--port", "50123"}, 50123},
	}
	for _, tt := range tests {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		port := portFlag(fs)
		if err := fs.Parse(tt.args); err != nil {
			t.Fatal(err)
		}
		if *port != tt.want {
			t.Errorf("args %v: port = %d, want %d", tt.args, *port, tt.want)
		}
	}
}

// The notes say what the firewall does not cover and how to find out whether it
// works: run checks 127.0.0.1 only, and needs bitgote where the agent runs it.
func TestSetupNotes(t *testing.T) {
	a, _, out := setupApp(t)
	if err := runSetup(a, nil); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"sudo -u bitgote-agent curl", // the check that has to fail
		"bitgote run comprueba",      // run checks a port of 127.0.0.1
		"make install",               // as the agent, which cannot run a bitgote in the home
		"sockets Unix",               // what nftables does not see
		"log_format=json",            // the sudo log would hold the token
	} {
		if !strings.Contains(text, want) {
			t.Errorf("setup output lacks %q:\n%s", want, text)
		}
	}
	// DNS goes through systemd-resolved on many systems, over channels the
	// firewall does not see: it cannot be promised.
	if strings.Contains(text, "DNS incluido") {
		t.Errorf("setup promises that DNS is covered:\n%s", text)
	}
}

func TestSetupRefusesWhatIsNotAProject(t *testing.T) {
	a, home, _ := setupApp(t)
	tests := []struct {
		name string
		args []string
		want error
	}{
		{"the home itself", []string{"--workspace", home}, isolate.ErrBadConfig},
		{"above the home", []string{"--workspace", filepath.Dir(home)}, isolate.ErrBadConfig},
		{"port below 1024", []string{"--port", "80"}, ErrUsage},
		{"port above 65535", []string{"--port", "70000"}, ErrUsage},
		{"workspace that does not exist", []string{"--workspace", filepath.Join(home, "nope")}, os.ErrNotExist},
		{"positional arguments", []string{"extra"}, ErrUsage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := runSetup(a, tt.args); !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestSetupRefusesToRunAsRoot(t *testing.T) {
	a, _, _ := setupApp(t)
	a.fakeHost().human.UID = 0
	if err := runSetup(a, nil); !errors.Is(err, isolate.ErrRunningAsRoot) {
		t.Errorf("err = %v, want ErrRunningAsRoot", err)
	}
}

// A workspace given through a link is the directory it points at: the ACLs are
// set where the files are.
func TestSetupResolvesLinks(t *testing.T) {
	a, _, out := setupApp(t)
	real := workspaceOutside(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := runSetup(a, []string{"--workspace", link}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), real) || strings.Contains(out.String(), link) {
		t.Errorf("setup should name %s and not the link %s:\n%s", real, link, out)
	}
}

func TestSetupWarnings(t *testing.T) {
	t.Run("workspace inside the home", func(t *testing.T) {
		a, home, out := setupApp(t)
		ws := filepath.Join(home, "proyecto")
		if err := os.Mkdir(ws, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := runSetup(a, []string{"--workspace", ws}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "dentro de tu carpeta personal") {
			t.Errorf("no warning about a workspace inside the home:\n%s", out)
		}
	})
	t.Run("workspace outside the home", func(t *testing.T) {
		a, _, out := setupApp(t)
		if err := runSetup(a, []string{"--workspace", workspaceOutside(t)}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "dentro de tu carpeta personal") {
			t.Errorf("warning about the home for a workspace outside it:\n%s", out)
		}
	})
	t.Run("no workspace", func(t *testing.T) {
		a, _, out := setupApp(t)
		if err := runSetup(a, nil); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "--workspace") {
			t.Errorf("no hint to give a workspace:\n%s", out)
		}
	})
	tiocsti := []struct {
		name    string
		content string
		err     error
		warns   bool
	}{
		{"tiocsti off", "0\n", nil, false},
		{"tiocsti on", "1\n", nil, true},
		{"kernel without the switch", "", os.ErrNotExist, true},
		{"cannot be read", "", os.ErrPermission, true},
	}
	for _, tt := range tiocsti {
		t.Run(tt.name, func(t *testing.T) {
			a, _, out := setupApp(t)
			a.readFile = func(path string) ([]byte, error) {
				if path != isolate.TIOCSTIPath {
					t.Errorf("setup read %s", path)
				}
				return []byte(tt.content), tt.err
			}
			if err := runSetup(a, nil); err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(out.String(), "legacy_tiocsti"); got != tt.warns {
				t.Errorf("warns = %v, want %v:\n%s", got, tt.warns, out)
			}
		})
	}
}
