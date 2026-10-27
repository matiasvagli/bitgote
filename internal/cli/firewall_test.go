package cli

import (
	"errors"
	"fmt"
	"net"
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

// probeHelperEnv tells the test binary to act as the probe instead of running
// the tests: the fakes launch it where run would launch bitgote as the agent.
const probeHelperEnv = "BITGOTE_PROBE_HELPER"

// TestProbeHelper is not a test: it is the probe the fakes launch. "real" runs
// the probe command as the binary would; "lie" connects and then reports that
// the connection was refused.
func TestProbeHelper(t *testing.T) {
	args := os.Args
	sep := slices.Index(args, "--")
	switch os.Getenv(probeHelperEnv) {
	case "real":
		os.Exit(newApp(os.Stdout, os.Stderr).run(args[sep+1:]))
	case "lie":
		if c, err := net.Dial("tcp4", args[len(args)-1]); err == nil {
			c.Close()
		}
		os.Exit(probeRefused)
	}
}

// probeWith is a newCmd that launches the probes in mode and every other
// command as directCmd does. The probe gets the arguments run gave it.
func probeWith(mode string, calls *[]isolate.Launch) func(isolate.Launch) *exec.Cmd {
	return func(l isolate.Launch) *exec.Cmd {
		*calls = append(*calls, l)
		if !isProbe(l) && !isReadProbe(l) {
			return directCmd(l)
		}
		cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestProbeHelper$", "--"}, l.Command[1:]...)...)
		cmd.Env = append(os.Environ(), probeHelperEnv+"="+mode)
		return cmd
	}
}

func isProbe(l isolate.Launch) bool {
	return len(l.Command) > 1 && l.Command[1] == probeCommand
}

// A machine without the rule: the probe reaches the witness, and run launches
// nothing, not even with a proxy up.
func TestRunRefusesWithoutTheFirewall(t *testing.T) {
	liveProxy(t)
	a, _, _ := newRunApp(t, &fakeTerminal{})
	var calls []isolate.Launch
	a.newCmd = probeWith("real", &calls)

	marker := filepath.Join(t.TempDir(), "ran")
	err := runRun(a, []string{"--", "touch", marker})
	if !errors.Is(err, ErrFirewallOpen) {
		t.Fatalf("err = %v, want ErrFirewallOpen", err)
	}
	if len(calls) != 1 || !isProbe(calls[0]) || fileExists(marker) {
		t.Errorf("launched %v: only the probe may run", calls)
	}
	if left, _ := os.ReadDir(a.shareDir); len(left) != 0 {
		t.Errorf("run wrote to the share dir before the firewall was checked: %v", left)
	}
}

// The witness is what decides: a probe that says "refused" after reaching it
// does not let run go on.
func TestRunBelievesTheWitnessOverTheProbe(t *testing.T) {
	liveProxy(t)
	a, _, _ := newRunApp(t, &fakeTerminal{})
	var calls []isolate.Launch
	a.newCmd = probeWith("lie", &calls)
	if err := runRun(a, []string{"--", "true"}); !errors.Is(err, ErrFirewallOpen) {
		t.Errorf("err = %v, want ErrFirewallOpen", err)
	}
	if len(calls) != 1 {
		t.Errorf("launched %d commands, want only the probe", len(calls))
	}
}

// A probe that says it connected is believed, even if the witness saw nothing.
func TestRunBelievesAProbeThatConnected(t *testing.T) {
	liveProxy(t)
	a, _, _ := newRunApp(t, &fakeTerminal{})
	a.newCmd = func(l isolate.Launch) *exec.Cmd {
		if isProbe(l) {
			return exec.Command("sh", "-c", fmt.Sprintf("exit %d", probeConnected))
		}
		return directCmd(l)
	}
	if err := runRun(a, []string{"--", "true"}); !errors.Is(err, ErrFirewallOpen) {
		t.Errorf("err = %v, want ErrFirewallOpen", err)
	}
}

// When the probe cannot say, run does not guess: sudo that asks for a password,
// a bitgote the agent cannot execute, a probe that answers anything but
// "refused", one that does not start and one that hangs.
func TestRunRefusesWhenTheProbeCannotTell(t *testing.T) {
	short(t, &probeWait, 300*time.Millisecond)
	tests := []struct {
		name string
		cmd  func() *exec.Cmd
		why  string
	}{
		{"sudo fails", func() *exec.Cmd { return exec.Command("sh", "-c", "echo 'sudo: a password is required' >&2; exit 1") }, "exit code 1"},
		{"probe exits 0", func() *exec.Cmd { return exec.Command("true") }, "exited with 0"},
		{"probe does not start", func() *exec.Cmd { return exec.Command("/nonexistent/sudo") }, "/nonexistent/sudo"},
		{"probe hangs", func() *exec.Cmd { return exec.Command("sleep", "30") }, "did not end in time"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			liveProxy(t)
			a, _, _ := newRunApp(t, &fakeTerminal{})
			var launched []isolate.Launch
			a.newCmd = func(l isolate.Launch) *exec.Cmd {
				launched = append(launched, l)
				if isProbe(l) {
					return tt.cmd()
				}
				return directCmd(l)
			}
			start := time.Now()
			err := runRun(a, []string{"--", "true"})
			if !errors.Is(err, ErrFirewallUnchecked) || !strings.Contains(err.Error(), tt.why) {
				t.Errorf("err = %v, want ErrFirewallUnchecked saying %q", err, tt.why)
			}
			if len(launched) != 1 {
				t.Errorf("launched %d commands, want only the probe", len(launched))
			}
			if time.Since(start) > 5*time.Second {
				t.Errorf("run waited %v for the probe", time.Since(start))
			}
		})
	}
}

// sudo runs as root and the human's kill does not reach it: run gives up on
// the probe when the time is up instead of waiting for it to die.
func TestRunDoesNotWaitForAProbeItCannotKill(t *testing.T) {
	short(t, &probeWait, 300*time.Millisecond)
	var stuck *os.Process
	old := probeKill
	probeKill = func(p *os.Process) { stuck = p }
	t.Cleanup(func() {
		probeKill = old
		if stuck != nil {
			stuck.Kill()
		}
	})
	liveProxy(t)
	a, _, _ := newRunApp(t, &fakeTerminal{})
	a.newCmd = func(l isolate.Launch) *exec.Cmd {
		if isProbe(l) {
			return exec.Command("sleep", "30")
		}
		return directCmd(l)
	}
	start := time.Now()
	err := runRun(a, []string{"--", "true"})
	if !errors.Is(err, ErrFirewallUnchecked) || !strings.Contains(err.Error(), "did not end in time") {
		t.Errorf("err = %v, want ErrFirewallUnchecked for the time", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("run waited %v for a probe it could not kill", time.Since(start))
	}
}

// brokenWitness fails to accept for a reason that is not the deadline.
type brokenWitness struct{ *net.TCPListener }

func (brokenWitness) Accept() (net.Conn, error) { return nil, syscall.EMFILE }

// The witness has to say "nothing came": an Accept that failed for another
// reason says nothing, and a probe that answered "refused" is not enough.
func TestRunRefusesWhenTheWitnessCannotTell(t *testing.T) {
	old := listenWitness
	listenWitness = func() (witness, error) {
		ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		return brokenWitness{ln}, err
	}
	t.Cleanup(func() { listenWitness = old })
	liveProxy(t)
	a, _, _ := newRunApp(t, &fakeTerminal{})
	var calls []isolate.Launch
	a.newCmd = probeWith("lie", &calls)
	if err := runRun(a, []string{"--", "true"}); !errors.Is(err, ErrFirewallUnchecked) {
		t.Errorf("err = %v, want ErrFirewallUnchecked", err)
	}
	if len(calls) != 1 {
		t.Errorf("launched %d commands, want only the probe", len(calls))
	}
}

// What sudo says goes into the error, so the human sees why the probe failed.
func TestRunNamesWhySudoFailed(t *testing.T) {
	liveProxy(t)
	a, _, stderr := newRunApp(t, &fakeTerminal{})
	a.newCmd = func(l isolate.Launch) *exec.Cmd {
		return exec.Command("sh", "-c", "echo 'sudo: a password is required' >&2; exit 1")
	}
	if code := a.run([]string{"run", "--", "true"}); code != exitErr {
		t.Fatalf("exit code = %d, want %d", code, exitErr)
	}
	for _, want := range []string{"a password is required", "make install"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr lacks %q: %s", want, stderr)
		}
	}
}

// The probe runs as the agent, through the same sudo as the agent, and gets
// nothing of the proxy: it only has to try one connection.
func TestRunProbesAsTheAgent(t *testing.T) {
	info, _ := liveProxy(t)
	t.Setenv("HTTPS_PROXY", "http://x:"+info.Token+"@127.0.0.1:1")
	a, _, _ := newRunApp(t, &fakeTerminal{})
	var calls []isolate.Launch
	a.newCmd = probeWith("real", &calls)
	runRun(a, []string{"--", "true"})
	if len(calls) == 0 || !isProbe(calls[0]) {
		t.Fatalf("calls = %v, want the probe first", calls)
	}
	l := calls[0]
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if l.Argv[0] != isolate.SudoPath || !slices.Contains(l.Argv, isolate.AgentUser) || l.Command[0] != self {
		t.Errorf("probe launch = %v, want %s as %s", l, self, isolate.AgentUser)
	}
	addr := l.Command[len(l.Command)-1]
	if !strings.HasPrefix(addr, "127.0.0.1:") || addr == info.Addr {
		t.Errorf("probe address = %q, want a witness on 127.0.0.1 that is not the proxy (%s)", addr, info.Addr)
	}
	if !slices.Equal(l.Env, []string{"LC_ALL=C"}) {
		t.Errorf("probe environment = %q, want only LC_ALL=C", l.Env)
	}
}

// The isolation is checked before the probe: without the agent user there is
// nobody to probe as.
func TestRunChecksTheIsolationBeforeTheFirewall(t *testing.T) {
	liveProxy(t)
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

func TestProbeFirewall(t *testing.T) {
	open, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	closed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	closed.Close()

	tests := []struct {
		name string
		args []string
		code int
	}{
		{"connects", []string{open.Addr().String()}, probeConnected},
		{"refused", []string{closedAddr}, probeRefused},
		{"not loopback", []string{"10.0.0.1:80"}, exitUsage},
		{"a name", []string{"localhost:80"}, exitUsage},
		{"another loopback", []string{"127.0.0.2:80"}, exitUsage},
		{"ipv6", []string{"[::1]:80"}, exitUsage},
		{"no port", []string{"127.0.0.1"}, exitUsage},
		{"port zero", []string{"127.0.0.1:0"}, exitUsage},
		{"no address", nil, exitUsage},
		{"two addresses", []string{closedAddr, closedAddr}, exitUsage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, stdout, _ := newTestApp(&fakeTerminal{})
			if code := a.run(append([]string{probeCommand}, tt.args...)); code != tt.code {
				t.Errorf("exit code = %d, want %d", code, tt.code)
			}
			if stdout.Len() != 0 {
				t.Errorf("the probe printed %q", stdout)
			}
		})
	}
}

// Only a refused connection is an answer: a timeout, or any other failure, is
// not the reject of the rule.
func TestProbeTimeoutIsNotRefused(t *testing.T) {
	short(t, &probeDial, time.Nanosecond)
	a, _, _ := newTestApp(&fakeTerminal{})
	if code := a.run([]string{probeCommand, "127.0.0.1:9"}); code == probeRefused || code == probeConnected {
		t.Errorf("exit code = %d for a dial that timed out", code)
	}
}

// The probe is for run, not for the human: help does not list it.
func TestProbeIsHidden(t *testing.T) {
	a, stdout, _ := newTestApp(&fakeTerminal{})
	a.run([]string{"help"})
	if strings.Contains(stdout.String(), probeCommand) {
		t.Errorf("help lists the probe:\n%s", stdout)
	}
}

// short sets *v to d for the length of the test.
func short(t *testing.T, v *time.Duration, d time.Duration) {
	old := *v
	*v = d
	t.Cleanup(func() { *v = old })
}
