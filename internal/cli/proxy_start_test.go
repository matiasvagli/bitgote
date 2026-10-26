package cli

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/matiasvagli/bitgote/internal/audit"
	"github.com/matiasvagli/bitgote/internal/proxy"
	"github.com/matiasvagli/bitgote/internal/vault"
)

// dumpableTerminal records the dumpable flag when the passphrase is asked.
type dumpableTerminal struct {
	*fakeTerminal
	atAsk int
}

func (d *dumpableTerminal) ReadHidden(prompt string, limit int) ([]byte, error) {
	d.atAsk = dumpable()
	return d.fakeTerminal.ReadHidden(prompt, limit)
}

// The flag has to be off before the passphrase is typed, not after.
func TestStartProxyNotDumpableBeforeThePassphrase(t *testing.T) {
	testEnv(t)
	keepDumpable(t)
	syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 1, 0)
	preparedVault(t, policyBody)
	term := &dumpableTerminal{fakeTerminal: passTerminal(), atAsk: -1}
	a, _, _ := newTestApp(term.fakeTerminal)
	pr, err := a.startProxy(term, policyAt(t, policyBody), 0)
	if err != nil {
		t.Fatalf("startProxy: %v", err)
	}
	t.Cleanup(pr.close)
	if term.atAsk != 0 {
		t.Errorf("dumpable = %d when the passphrase was asked, want 0", term.atAsk)
	}
}

// openFD finds the descriptor the process holds on path.
func openFD(t *testing.T, path string) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("no /proc")
	}
	for _, e := range entries {
		if target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name())); err == nil && target == path {
			fd, _ := strconv.Atoi(e.Name())
			return fd
		}
	}
	t.Fatalf("no descriptor on %s", path)
	return -1
}

// startProxy has to wire the audit failure to wait: a log that stops working
// stops the proxy that was started, not just a recorder built by hand.
func TestStartProxyStopsWhenTheAuditLogFails(t *testing.T) {
	testEnv(t)
	keepDumpable(t)
	preparedVault(t, policyBody)
	term := passTerminal()
	a, _, _ := newTestApp(term)
	pr, err := a.startProxy(term, policyAt(t, policyBody), 0)
	if err != nil {
		t.Fatalf("startProxy: %v", err)
	}
	t.Cleanup(pr.close)
	info, err := readProxyInfo(mustRunFilePath(t))
	if err != nil {
		t.Fatal(err)
	}

	// Every write to the log fails from here on (ENOSPC).
	auditFile, _ := auditPath()
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skip("no /dev/full")
	}
	defer full.Close()
	if err := syscall.Dup3(int(full.Fd()), openFD(t, auditFile), 0); err != nil {
		t.Fatal(err)
	}

	connectStatus(t, pr.addr, "example.org:443", "bitgote:"+info.Token)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := pr.wait(ctx); !errors.Is(err, ErrAuditFailed) {
		t.Errorf("wait = %v, want ErrAuditFailed", err)
	}
}

// The proxy asks Healthy before sending a secret: it has to turn false as
// soon as the log fails to write, not only when someone reads wait.
func TestAuditRecorderHealthy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "audit.log")
	log, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	rec := auditRecorder{log: log, failed: make(chan error, 1)}
	rec.Record(proxy.Event{Kind: proxy.EventIntercept, Host: "example.org"})
	if !rec.Healthy() {
		t.Fatal("a log that writes is not healthy")
	}

	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skip("no /dev/full")
	}
	defer full.Close()
	if err := syscall.Dup3(int(full.Fd()), openFD(t, path), 0); err != nil {
		t.Fatal(err)
	}
	rec.Record(proxy.Event{Kind: proxy.EventSecret, Host: "example.org"})
	if rec.Healthy() {
		t.Error("a log that failed to write is still healthy")
	}
	rec.Record(proxy.Event{Kind: proxy.EventSecret, Host: "example.org"})
	if rec.Healthy() {
		t.Error("a failed log recovered")
	}
}

func TestStartProxyAuditOpenFails(t *testing.T) {
	testEnv(t)
	keepDumpable(t)
	preparedVault(t, policyBody)
	auditFile, _ := auditPath()
	if err := os.MkdirAll(filepath.Dir(auditFile), 0o700); err != nil {
		t.Fatal(err)
	}
	// A link where the log goes: it must not be followed.
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Symlink(elsewhere, auditFile); err != nil {
		t.Fatal(err)
	}
	term := passTerminal()
	a, _, _ := newTestApp(term)
	if _, err := a.startProxy(term, policyAt(t, policyBody), 0); err == nil {
		t.Fatal("startProxy opened the audit log through a link")
	}
	if fileExists(elsewhere) {
		t.Error("the audit log was written through the link")
	}
	if !wiped(term.given) {
		t.Error("the passphrase was not wiped")
	}
	nothingLeft(t)
}

// An error that says nothing about the files must not make checkNoProxy
// delete them: they may be a live proxy's.
func TestCheckNoProxyKeepsTheFilesOnOtherErrors(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads any file")
	}
	testEnv(t)
	path := mustRunFilePath(t)
	if err := writeProxyInfo(path, "127.0.0.1:1", testToken, testCertPEM(t, "ca")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(path, 0o600) })

	err := checkNoProxy(path)
	if err == nil || errors.Is(err, ErrProxyRunning) {
		t.Errorf("err = %v, want the read error", err)
	}
	for _, p := range []string{path, filepath.Join(filepath.Dir(path), caFileName)} {
		if !fileExists(p) {
			t.Errorf("%s was deleted", p)
		}
	}
}

func mustRunFilePath(t *testing.T) string {
	t.Helper()
	p, err := runFilePath()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The firewall rule names one port, so the proxy listens on exactly the one it
// is given, and only on loopback.
func TestStartProxyListensOnThePort(t *testing.T) {
	testEnv(t)
	keepDumpable(t)
	preparedVault(t, policyBody)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	term := passTerminal()
	a, _, _ := newTestApp(term)
	pr, err := a.startProxy(term, policyAt(t, policyBody), port)
	if err != nil {
		t.Fatalf("startProxy: %v", err)
	}
	t.Cleanup(pr.close)
	info, err := readProxyInfo(mustRunFilePath(t))
	if err != nil {
		t.Fatal(err)
	}
	if want := net.JoinHostPort("127.0.0.1", strconv.Itoa(port)); info.Addr != want {
		t.Errorf("proxy at %s, want %s", info.Addr, want)
	}
}

// A port that is taken is an error with a message that says what to do, and
// the proxy does not move to another port: the firewall would not let it through.
// It shows before the passphrase is asked, not after the human typed it.
func TestStartProxyPortInUse(t *testing.T) {
	testEnv(t)
	keepDumpable(t)
	preparedVault(t, policyBody)
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { busy.Close() })
	port := busy.Addr().(*net.TCPAddr).Port

	term := passTerminal()
	a, _, _ := newTestApp(term)
	_, err = a.startProxy(term, policyAt(t, policyBody), port)
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("err = %v, want EADDRINUSE", err)
	}
	if msg := message(err); !strings.Contains(msg, "--port") {
		t.Errorf("message = %q, want it to point at --port", msg)
	}
	if len(term.asked) != 0 {
		t.Errorf("asked %q before finding the port taken", term.asked)
	}
	if fileExists(mustRunFilePath(t)) {
		t.Error("proxy.json left behind by a proxy that did not start")
	}
}

func TestProxyPortFlag(t *testing.T) {
	for _, port := range []string{"0", "80", "1023", "65536", "-1", "abc"} {
		a, _, _ := newTestApp(&fakeTerminal{})
		if err := runProxy(a, []string{"--port", port}); !errors.Is(err, ErrUsage) {
			t.Errorf("--port %s: err = %v, want ErrUsage", port, err)
		}
	}
}

// A port in range is a flag proxy knows: what fails next is the policy that is
// not there, and not the usage.
func TestProxyPortFlagAcceptsAPortInRange(t *testing.T) {
	testEnv(t)
	missing := filepath.Join(t.TempDir(), "nope.yaml")
	a, _, _ := newTestApp(&fakeTerminal{})
	err := runProxy(a, []string{"--policy", missing, "--port", "47475"})
	if err == nil || errors.Is(err, ErrUsage) {
		t.Errorf("err = %v, want the error of the missing policy", err)
	}
}

// The port is taken before the passphrase, so a proxy that fails after it
// has to give the port back: the next try would find it busy.
func TestStartProxyFreesThePortOnError(t *testing.T) {
	testEnv(t)
	keepDumpable(t)
	preparedVault(t, policyBody)
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()

	term := &fakeTerminal{hidden: [][]byte{[]byte("not the passphrase")}}
	a, _, _ := newTestApp(term)
	// It has to fail after the listen: an earlier error frees nothing.
	if _, err := a.startProxy(term, policyAt(t, policyBody), port); !errors.Is(err, vault.ErrWrongPassphrase) {
		t.Fatalf("err = %v, want ErrWrongPassphrase", err)
	}
	nothingLeft(t)
	again, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("port still taken after a failed start: %v", err)
	}
	again.Close()
}
