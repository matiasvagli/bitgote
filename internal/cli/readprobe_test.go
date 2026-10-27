package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/matiasvagli/bitgote/internal/isolate"
)

func isReadProbe(l isolate.Launch) bool {
	return len(l.Command) > 1 && l.Command[1] == readProbeCommand
}

func skipAsRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
}

// readProbeFiles makes, in a temp dir, one file of each kind the probe tells
// apart, and returns their paths by name.
func readProbeFiles(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	p := func(name string) string { return filepath.Join(dir, name) }
	write := func(name string, mode os.FileMode) {
		if err := os.WriteFile(p(name), []byte("A=abcdefgh1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p(name), mode); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, name string) {
		if err := os.Symlink(target, p(name)); err != nil {
			t.Fatal(err)
		}
	}
	write("readable", 0o600)
	write("unreadable", 0o000)
	if err := os.Mkdir(p("closed"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p("closed/.env"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p("closed"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(p("closed"), 0o700) })
	if err := os.Mkdir(p("dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p("fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	link(p("readable"), "link")
	link(p("unreadable"), "link-unreadable")
	link(p("nowhere"), "dangling")
	link(p("loop"), "loop")
	return map[string]string{
		"readable":        p("readable"),
		"unreadable":      p("unreadable"),
		"closed dir":      p("closed/.env"),
		"missing":         p("missing"),
		"missing parent":  p("nope/.env"),
		"parent is file":  p("readable/.env"),
		"directory":       p("dir"),
		"fifo":            p("fifo"),
		"link":            p("link"),
		"link unreadable": p("link-unreadable"),
		"dangling link":   p("dangling"),
		"link loop":       p("loop"),
	}
}

// The probe opens the path as whoever runs it, following links, and says how
// it went. Anything it can open counts as readable, a directory or a fifo too:
// the check fails closed.
func TestProbeRead(t *testing.T) {
	skipAsRoot(t)
	files := readProbeFiles(t)
	tests := []struct {
		file string
		want int
	}{
		{"readable", readProbeReadable},
		{"unreadable", readProbeDenied},
		{"closed dir", readProbeDenied},
		{"missing", readProbeMissing},
		{"missing parent", readProbeMissing},
		{"parent is file", readProbeMissing},
		{"directory", readProbeReadable},
		{"fifo", readProbeReadable},
		{"link", readProbeReadable},
		{"link unreadable", readProbeDenied},
		{"dangling link", readProbeMissing},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			done := make(chan error, 1)
			go func() { done <- runProbeRead(nil, []string{files[tt.file]}) }()
			var err error
			select {
			case err = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the probe blocked")
			}
			var ee ExitError
			if !errors.As(err, &ee) || ee.Code != tt.want {
				t.Errorf("probe = %v, want exit code %d", err, tt.want)
			}
		})
	}
}

// What the probe can't classify is an error, never one of its answers.
func TestProbeReadFailsOnTheUnexpected(t *testing.T) {
	files := readProbeFiles(t)
	tests := []struct {
		name    string
		args    []string
		wantErr error
	}{
		{"link loop", []string{files["link loop"]}, nil},
		{"relative", []string{"workspace/.env"}, ErrUsage},
		{"not clean", []string{"/home/x/../y/.env"}, ErrUsage},
		{"trailing slash", []string{"/home/x/"}, ErrUsage},
		{"empty", []string{""}, ErrUsage},
		{"two paths", []string{"/a", "/b"}, ErrUsage},
		{"none", nil, ErrUsage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := runProbeRead(nil, tt.args)
			var ee ExitError
			if err == nil || errors.As(err, &ee) {
				t.Fatalf("probe = %v, want an error that is not an answer", err)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("probe = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

// The answers can't be mistaken for the exit codes of bitgote, of sudo or of
// the firewall probe.
func TestReadProbeCodesAreTheirOwn(t *testing.T) {
	taken := []int{exitOK, exitErr, exitUsage, probeConnected, probeRefused}
	codes := []int{readProbeReadable, readProbeDenied, readProbeMissing}
	for i, c := range codes {
		if slices.Contains(taken, c) || slices.Contains(codes[i+1:], c) {
			t.Errorf("code %d is used twice", c)
		}
	}
}

// Each file is asked about as the agent, through the same sudo as the agent,
// with nothing of the human's environment.
func TestCheckEnvFiles(t *testing.T) {
	skipAsRoot(t)
	files := readProbeFiles(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		files   []string
		wantErr error
	}{
		{"none", nil, nil},
		{"unreadable and missing", []string{"unreadable", "closed dir", "missing", "dangling link"}, nil},
		{"readable", []string{"unreadable", "readable", "missing"}, ErrEnvFileReadable},
		{"readable through a link", []string{"link"}, ErrEnvFileReadable},
		{"a directory", []string{"directory"}, ErrEnvFileReadable},
		{"a link loop", []string{"link loop"}, ErrEnvFileUnchecked},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			a, _, _ := newTestApp(&fakeTerminal{})
			var calls []isolate.Launch
			a.newCmd = probeWith("real", &calls)
			var paths []string
			for _, f := range tt.files {
				paths = append(paths, files[f])
			}
			err := a.checkEnvFiles(paths)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), paths[len(calls)-1]) {
				t.Errorf("error %q does not name the file", err)
			}
			if err == nil && len(calls) != len(paths) {
				t.Errorf("probed %d files, want %d", len(calls), len(paths))
			}
			for i, l := range calls {
				want := []string{self, readProbeCommand, paths[i]}
				if l.Argv[0] != isolate.SudoPath || !slices.Contains(l.Argv, isolate.AgentUser) || !slices.Equal(l.Command, want) {
					t.Errorf("launch = %v, want %v as %s", l, want, isolate.AgentUser)
				}
				if !slices.Equal(l.Env, probeEnv) {
					t.Errorf("probe environment = %q, want only %q", l.Env, probeEnv)
				}
			}
		})
	}
}

// Only "denied" and "missing" let run go on. Whatever else ends the probe,
// sudo's own failure included, is not an answer.
func TestCheckEnvFilesWhenTheProbeCannotTell(t *testing.T) {
	short(t, &probeWait, 300*time.Millisecond)
	tests := []struct {
		name string
		cmd  func() *exec.Cmd
		want string // in the error
	}{
		{"exits 0", func() *exec.Cmd { return exec.Command("true") }, "exited with 0"},
		{"sudo fails", func() *exec.Cmd {
			return exec.Command("sh", "-c", "echo 'sudo: a password is required' >&2; exit 1")
		}, "a password is required"},
		{"usage", func() *exec.Cmd { return exec.Command("sh", "-c", "exit 2") }, "exit code 2"},
		{"firewall answer", func() *exec.Cmd { return exec.Command("sh", "-c", fmt.Sprintf("exit %d", probeRefused)) }, "exit code 7"},
		{"does not start", func() *exec.Cmd { return exec.Command("/nonexistent/sudo") }, "/nonexistent/sudo"},
		{"hangs", func() *exec.Cmd { return exec.Command("sleep", "30") }, "did not end in time"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			a, _, _ := newTestApp(&fakeTerminal{})
			a.newCmd = func(isolate.Launch) *exec.Cmd { return tt.cmd() }
			err := a.checkEnvFiles([]string{"/home/human/app/.env"})
			if !errors.Is(err, ErrEnvFileUnchecked) {
				t.Fatalf("err = %v, want ErrEnvFileUnchecked", err)
			}
			for _, want := range []string{tt.want, "/home/human/app/.env"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q lacks %q", err, want)
				}
			}
		})
	}
}

// importEnvFiles notes files in the list as import-env would.
func importEnvFiles(t *testing.T, files ...string) {
	t.Helper()
	path, err := envFilesPath()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := addEnvFile(path, f); err != nil {
			t.Fatal(err)
		}
	}
}

// An imported .env the agent can read hands it every value: run launches
// nothing, not even the firewall probe.
func TestRunRefusesAReadableEnvFile(t *testing.T) {
	skipAsRoot(t)
	liveProxy(t)
	files := readProbeFiles(t)
	importEnvFiles(t, files["missing"], files["readable"])
	a, _, _ := newRunApp(t, &fakeTerminal{})
	var calls []isolate.Launch
	a.newCmd = probeWith("real", &calls)

	marker := filepath.Join(t.TempDir(), "ran")
	err := runRun(a, []string{"--", "touch", marker})
	if !errors.Is(err, ErrEnvFileReadable) || !strings.Contains(err.Error(), files["readable"]) {
		t.Fatalf("err = %v, want ErrEnvFileReadable naming %s", err, files["readable"])
	}
	if len(calls) != 2 || !isReadProbe(calls[0]) || !isReadProbe(calls[1]) || fileExists(marker) {
		t.Errorf("launched %v: only the read probes may run", calls)
	}
	if left, _ := os.ReadDir(a.shareDir); len(left) != 0 {
		t.Errorf("run wrote to the share dir before the env files were checked: %v", left)
	}
}

// Files the agent can't read let run go on to the firewall.
func TestRunChecksTheEnvFilesBeforeTheFirewall(t *testing.T) {
	skipAsRoot(t)
	liveProxy(t)
	files := readProbeFiles(t)
	importEnvFiles(t, files["unreadable"], files["missing"])
	a, _, _ := newRunApp(t, &fakeTerminal{})
	var calls []isolate.Launch
	a.newCmd = probeWith("real", &calls)

	if err := runRun(a, []string{"--", "true"}); !errors.Is(err, ErrFirewallOpen) {
		t.Fatalf("err = %v, want ErrFirewallOpen from the probe after the env files", err)
	}
	if len(calls) != 3 || !isReadProbe(calls[0]) || !isReadProbe(calls[1]) || !isProbe(calls[2]) {
		t.Errorf("launched %v, want the two read probes and then the firewall probe", calls)
	}
}

// A list that can't be read stops run: checking fewer files would let one
// through.
func TestRunRefusesABrokenEnvFilesList(t *testing.T) {
	liveProxy(t)
	path, err := envFilesPath()
	if err != nil {
		t.Fatal(err)
	}
	writeEnvFiles(t, path, `{"files":["/home/human/.env"`)
	a, _, _ := newRunApp(t, &fakeTerminal{})
	var calls []isolate.Launch
	a.newCmd = probeWith("real", &calls)

	if err := runRun(a, []string{"--", "true"}); !errors.Is(err, ErrBadEnvFiles) {
		t.Errorf("err = %v, want ErrBadEnvFiles", err)
	}
	if len(calls) != 0 {
		t.Errorf("launched %v with a broken list", calls)
	}
}

// Without the agent user there is nobody to ask as.
func TestRunChecksTheIsolationBeforeTheEnvFiles(t *testing.T) {
	liveProxy(t)
	importEnvFiles(t, "/home/human/app/.env")
	a, _, _ := newRunApp(t, &fakeTerminal{})
	var calls []isolate.Launch
	a.newCmd = probeWith("real", &calls)
	a.fakeHost().noAgent = true

	if err := runRun(a, []string{"--", "true"}); !errors.Is(err, isolate.ErrUserMissing) {
		t.Errorf("err = %v, want ErrUserMissing", err)
	}
	if len(calls) != 0 {
		t.Errorf("launched %v before the isolation was checked", calls)
	}
}
