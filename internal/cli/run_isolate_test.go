package cli

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/isolate"
	"github.com/matiasvagli/bitgote/internal/vault"
)

// spyLaunch records what run asks to start and then starts the command itself.
type spyLaunch struct {
	calls []isolate.Launch
	// seen is what the share dir looked like when the command was about to
	// start: the public files exist only while the agent runs.
	seen map[string]seenFile
}

type seenFile struct {
	mode os.FileMode
	data string
}

func (s *spyLaunch) newCmd(shareDir string) func(isolate.Launch) *exec.Cmd {
	return func(l isolate.Launch) *exec.Cmd {
		s.calls = append(s.calls, l)
		s.seen = map[string]seenFile{}
		entries, _ := os.ReadDir(shareDir)
		for _, e := range entries {
			path := filepath.Join(shareDir, e.Name())
			fi, _ := os.Stat(path)
			data, _ := os.ReadFile(path)
			s.seen[path] = seenFile{mode: fi.Mode().Perm(), data: string(data)}
		}
		return directCmd(l)
	}
}

// Without the isolation in place, run starts nothing. The proxy is up and its
// files are fine, so the only thing wrong is what each case breaks.
func TestRunFailsClosedWithoutIsolation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(a *app, vaultPath string)
		want   error
	}{
		{"agent user does not exist", func(a *app, _ string) { a.fakeHost().noAgent = true }, isolate.ErrUserMissing},
		{"agent shares a group with the human", func(a *app, _ string) { a.fakeHost().agent.Groups = []int{1001, 27} }, isolate.ErrUserUnsafe},
		{"agent is the human", func(a *app, _ string) { a.fakeHost().agent.UID = 1000 }, isolate.ErrUserUnsafe},
		{"agent is root", func(a *app, _ string) { a.fakeHost().agent.UID = 0 }, isolate.ErrUserUnsafe},
		{"bitgote runs as root", func(a *app, _ string) { a.fakeHost().human.UID = 0 }, isolate.ErrRunningAsRoot},
		{"home readable by others", func(a *app, _ string) {
			a.fakeHost().files["/home/human"] = isolate.FileInfo{Mode: fs.ModeDir | 0o755, UID: 1000}
		}, isolate.ErrHomeOpen},
		{"home that cannot be looked at", func(a *app, _ string) { delete(a.fakeHost().files, "/home/human") }, fs.ErrNotExist},
		{"vault directory open to the group", func(a *app, vaultPath string) {
			a.fakeHost().files[filepath.Dir(vaultPath)] = isolate.FileInfo{Mode: fs.ModeDir | 0o750, UID: 1000}
		}, isolate.ErrVaultOpen},
		{"vault file readable by others", func(a *app, vaultPath string) {
			a.fakeHost().files[vaultPath] = isolate.FileInfo{Mode: 0o644, UID: 1000}
		}, isolate.ErrVaultOpen},
		{"share dir missing", func(a *app, _ string) { delete(a.fakeHost().files, a.shareDir) }, isolate.ErrShareDir},
		{"share dir writable by others", func(a *app, _ string) {
			a.fakeHost().files[a.shareDir] = isolate.FileInfo{Mode: fs.ModeDir | 0o777, UID: 1000}
		}, isolate.ErrShareDir},
		{"share dir owned by someone else", func(a *app, _ string) {
			a.fakeHost().files[a.shareDir] = isolate.FileInfo{Mode: fs.ModeDir | 0o755, UID: 1001}
		}, isolate.ErrShareDir},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			liveProxy(t) // points the vault paths at a temporary home
			vaultPath, err := vault.DefaultPath()
			if err != nil {
				t.Fatal(err)
			}
			a, _, _ := newRunApp(t, &fakeTerminal{})
			spy := &spyLaunch{}
			a.newCmd = spy.newCmd(a.shareDir)
			tt.mutate(a, vaultPath)

			marker := filepath.Join(t.TempDir(), "ran")
			err = runRun(a, []string{"--", "touch", marker})
			if !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
			if len(spy.calls) != 0 || fileExists(marker) {
				t.Error("the agent was launched")
			}
			if left, _ := os.ReadDir(a.shareDir); len(left) != 0 {
				t.Errorf("run wrote to the share dir before it was safe: %v", left)
			}
		})
	}
}

// The isolation comes first: before it is there, run does not even look at the
// proxy, so there is nothing to find out about what the human has running.
func TestRunChecksTheIsolationFirst(t *testing.T) {
	testEnv(t) // no proxy at all
	a, _, _ := newRunApp(t, &fakeTerminal{})
	a.fakeHost().noAgent = true
	err := runRun(a, []string{"--", "true"})
	if !errors.Is(err, isolate.ErrUserMissing) {
		t.Errorf("err = %v, want ErrUserMissing", err)
	}
}

// What run hands to sudo: the agent user, the exact environment and a command
// after --. The token and the CA only travel in the environment of the sudo
// process: argv is public in /proc/PID/cmdline.
func TestRunLaunchesAsTheAgentUser(t *testing.T) {
	info, _ := liveProxy(t)
	a, _, _ := newRunApp(t, &fakeTerminal{})
	spy := &spyLaunch{}
	a.newCmd = spy.newCmd(a.shareDir)

	command := []string{"sh", "-c", "exit 0", "--preserve-env=PATH", "-u", "root"}
	if err := runRun(a, append([]string{"--"}, command...)); err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(spy.calls) != 2 || !isProbe(spy.calls[0]) {
		t.Fatalf("launched %v, want the probe and then the command", spy.calls)
	}
	l := spy.calls[1]

	if l.Argv[0] != isolate.SudoPath {
		t.Errorf("argv[0] = %q, want the absolute path of sudo", l.Argv[0])
	}
	sep := slices.Index(l.Argv, "--")
	if sep < 0 || !reflect.DeepEqual(l.Argv[sep+1:], command) {
		t.Errorf("argv after -- = %v, want the command %v", l.Argv[sep+1:], command)
	}
	if !slices.Contains(l.Argv[:sep], "-n") || !slices.Contains(l.Argv[:sep], isolate.AgentUser) {
		t.Errorf("argv before -- = %v, want sudo -n -u %s", l.Argv[:sep], isolate.AgentUser)
	}
	if !reflect.DeepEqual(l.Command, command) {
		t.Errorf("command = %v, want %v", l.Command, command)
	}

	// Names in --preserve-env are exactly the names in the environment.
	var preserve string
	for _, arg := range l.Argv[:sep] {
		if v, ok := strings.CutPrefix(arg, "--preserve-env="); ok {
			preserve = v
		}
	}
	var names []string
	for k := range envMap(l.Env) {
		names = append(names, k)
	}
	slices.Sort(names)
	listed := strings.Split(preserve, ",")
	slices.Sort(listed)
	if !slices.Equal(names, listed) {
		t.Errorf("--preserve-env lists %v, the environment has %v", listed, names)
	}

	env := envMap(l.Env)
	if !strings.Contains(env["HTTPS_PROXY"], testToken) || !strings.Contains(env["HTTPS_PROXY"], info.Addr) {
		t.Errorf("HTTPS_PROXY = %q, want the proxy with its token", env["HTTPS_PROXY"])
	}
	for _, arg := range l.Argv {
		for _, secretish := range []string{testToken, info.Token, info.CA} {
			if strings.Contains(arg, secretish) {
				t.Errorf("argv holds %q, which every user can read", secretish)
			}
		}
	}
}

// The agent reads the CA and the roots from the share dir, so they are public
// there, and they are gone when it ends.
func TestRunPublishesOnlyPublicFiles(t *testing.T) {
	liveProxy(t)
	a, _, _ := newRunApp(t, &fakeTerminal{})
	spy := &spyLaunch{}
	a.newCmd = spy.newCmd(a.shareDir)

	if err := runRun(a, []string{"--", "true"}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(spy.seen) != 2 {
		t.Fatalf("share dir held %d files while the agent ran, want the bundle and the CA: %v", len(spy.seen), spy.seen)
	}
	for path, f := range spy.seen {
		if f.mode != 0o644 {
			t.Errorf("%s is %04o, want 0644: the agent has to read it", path, f.mode)
		}
		if strings.Contains(f.data, "PRIVATE KEY") {
			t.Errorf("%s holds a private key", path)
		}
	}
	if left, _ := os.ReadDir(a.shareDir); len(left) != 0 {
		t.Errorf("files left in the share dir: %v", left)
	}
}

// Both files are removed, even when the command fails.
func TestRunCleansTheShareDirWhenTheCommandFails(t *testing.T) {
	liveProxy(t)
	a, _, _ := newRunApp(t, &fakeTerminal{})
	if code := a.run([]string{"run", "--", "sh", "-c", "exit 7"}); code != 7 {
		t.Fatalf("exit code = %d, want 7", code)
	}
	if left, _ := os.ReadDir(a.shareDir); len(left) != 0 {
		t.Errorf("files left in the share dir: %v", left)
	}
}

// Messages for the human name the way out, and never a value.
func TestIsolationErrorsHaveAMessage(t *testing.T) {
	for _, err := range []error{
		isolate.ErrUserMissing, isolate.ErrUserUnsafe, isolate.ErrRunningAsRoot,
		isolate.ErrHomeOpen, isolate.ErrVaultOpen, isolate.ErrShareDir,
		isolate.ErrBadConfig, isolate.ErrBadLaunch,
	} {
		if msg := message(err); msg == err.Error() {
			t.Errorf("%v has no message for the human", err)
		}
	}
	if msg := message(isolate.ErrUserMissing); !strings.Contains(msg, "bitgote setup") {
		t.Errorf("message = %q, want it to point at bitgote setup", msg)
	}
}

func TestSudoCmd(t *testing.T) {
	l, err := isolate.NewLaunch(isolate.SudoPath, isolate.AgentUser, []string{"A=1"}, []string{"true"})
	if err != nil {
		t.Fatal(err)
	}
	cmd := sudoCmd(l)
	if cmd.Path != isolate.SudoPath || !reflect.DeepEqual(cmd.Args, l.Argv) {
		t.Errorf("command = %v, want %v", cmd.Args, l.Argv)
	}
	if !reflect.DeepEqual(cmd.Env, l.Env) {
		t.Errorf("env = %v, want %v: nothing of the human's goes to sudo", cmd.Env, l.Env)
	}
}

// When the launch cannot start, the error names what failed to start (sudo) and
// not the agent's command, and the public files are gone anyway.
func TestRunStartErrorNamesWhatFailed(t *testing.T) {
	liveProxy(t)
	a, _, _ := newRunApp(t, &fakeTerminal{})
	a.newCmd = func(l isolate.Launch) *exec.Cmd {
		if isProbe(l) {
			return directCmd(l)
		}
		return exec.Command("/nonexistent/sudo", "-n")
	}

	err := runRun(a, []string{"--", "claude"})
	if err == nil || !strings.Contains(err.Error(), "/nonexistent/sudo") {
		t.Fatalf("err = %v, want it to name /nonexistent/sudo", err)
	}
	if strings.Contains(err.Error(), "claude") {
		t.Errorf("err = %v: it names the agent's command, not what failed to start", err)
	}
	if left, _ := os.ReadDir(a.shareDir); len(left) != 0 {
		t.Errorf("files left in the share dir: %v", left)
	}
}
