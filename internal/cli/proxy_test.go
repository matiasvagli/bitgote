package cli

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/matiasvagli/bitgote/internal/audit"
	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/proxy"
	"github.com/matiasvagli/bitgote/internal/vault"
)

// Opening a vault costs a second or ten under -race, so the vaults the proxy
// tests need are made once per run and copied.
var (
	vaultCacheMu sync.Mutex
	vaultCache   = map[string][]byte{}
)

// preparedVault leaves a vault at the default path whose seal for the
// project of body is body's fingerprint; with an empty body it has no seal.
func preparedVault(t *testing.T, body string) {
	t.Helper()
	path, err := vault.DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	vaultCacheMu.Lock()
	defer vaultCacheMu.Unlock()
	if data, ok := vaultCache[body]; ok {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	v, err := vault.Create(path, []byte(testPass))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		p, err := readPolicy(policyAt(t, body))
		if err != nil {
			t.Fatal(err)
		}
		if err := v.SetSeal(p.Project(), p.Fingerprint()); err != nil {
			t.Fatal(err)
		}
		if err := v.Save(); err != nil {
			t.Fatal(err)
		}
	}
	v.Close()
	if vaultCache[body], err = os.ReadFile(path); err != nil {
		t.Fatal(err)
	}
}

func passTerminal() *fakeTerminal {
	return &fakeTerminal{hidden: [][]byte{[]byte(testPass)}}
}

func dumpable() int {
	r, _, _ := syscall.RawSyscall(syscall.SYS_PRCTL, 3, 0, 0) // PR_GET_DUMPABLE
	return int(r)
}

// keepDumpable gives the test process back the flag startProxy clears.
func keepDumpable(t *testing.T) {
	t.Helper()
	prev := uintptr(dumpable())
	t.Cleanup(func() { syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, prev, 0) })
}

// connectStatus asks the proxy for a CONNECT and returns the status it answers.
func connectStatus(t *testing.T, addr, target, creds string) int {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if creds != "" {
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(creds)) + "\r\n"
	}
	if _, err := io.WriteString(c, req+"\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func readAudit(t *testing.T) string {
	t.Helper()
	path, err := auditPath()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

func nothingLeft(t *testing.T) {
	t.Helper()
	info, _ := runFilePath()
	for _, p := range []string{info, filepath.Join(filepath.Dir(info), caFileName)} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s left behind", p)
		}
	}
}

func TestStartProxy(t *testing.T) {
	testEnv(t)
	keepDumpable(t)
	syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 1, 0)
	preparedVault(t, policyBody)
	file := policyAt(t, policyBody)

	// A proxy that died leaves its files; the next one replaces them.
	infoPath, _ := runFilePath()
	if err := writeProxyInfo(infoPath, "127.0.0.1:1", testToken, testCertPEM(t, "dead")); err != nil {
		t.Fatal(err)
	}

	term := passTerminal()
	a, _, _ := newTestApp(term)
	pr, err := a.startProxy(term, file, 0)
	if err != nil {
		t.Fatalf("startProxy: %v", err)
	}
	t.Cleanup(pr.close)

	if pr.project != "zona" || pr.secrets != 1 || pr.rules != 1 {
		t.Errorf("proxy = %q, %d secrets, %d rules", pr.project, pr.secrets, pr.rules)
	}
	if !wiped(term.given) {
		t.Error("the passphrase was not wiped")
	}
	if dumpable() != 0 {
		t.Error("the process is still dumpable while it holds the vault")
	}
	info, err := readProxyInfo(infoPath)
	if err != nil || info.Addr != pr.addr {
		t.Fatalf("info = %+v, %v; want the live proxy's", info, err)
	}
	for _, p := range []string{infoPath, info.CA} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, %v; want 0600", p, fi, err)
		}
	}
	if ca, err := readCA(info.CA); err != nil || len(ca) == 0 {
		t.Errorf("readCA: %v", err)
	}

	// Another proxy is refused before it asks for anything.
	term2 := passTerminal()
	a2, _, _ := newTestApp(term2)
	if _, err := a2.startProxy(term2, file, 0); !errors.Is(err, ErrProxyRunning) {
		t.Errorf("second proxy: %v, want ErrProxyRunning", err)
	}
	if len(term2.asked) != 0 {
		t.Errorf("the second proxy asked %q", term2.asked)
	}

	if got := connectStatus(t, pr.addr, "github.com:443", ""); got != http.StatusProxyAuthRequired {
		t.Errorf("no token: %d, want 407", got)
	}
	if got := connectStatus(t, pr.addr, "github.com:443", "bitgote:"+strings.ToLower(testToken)); got != http.StatusProxyAuthRequired {
		t.Errorf("wrong token: %d, want 407", got)
	}
	if got := connectStatus(t, pr.addr, "example.org:443", "bitgote:"+info.Token); got != http.StatusForbidden {
		t.Errorf("host outside the policy: %d, want 403", got)
	}
	log := readAudit(t)
	if !strings.Contains(log, `"kind":"denied"`) || !strings.Contains(log, "example.org") {
		t.Errorf("the refusal is not in the audit log:\n%s", log)
	}
	if strings.Contains(log, info.Token) {
		t.Error("the proxy token reached the audit log")
	}

	pr.close()
	nothingLeft(t)
	if info.alive() {
		t.Error("the proxy still answers after close")
	}
}

// Closing the proxy closes the connections it took over too: the HTTP
// server's Close doesn't reach them.
func TestProxyCloseClosesTakenConnections(t *testing.T) {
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
	path, _ := runFilePath()
	info, err := readProxyInfo(path)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := readCA(info.CA)
	if err != nil {
		t.Fatal(err)
	}

	// The import host is answered by the proxy itself: nothing is dialed.
	c, err := net.DialTimeout("tcp", pr.addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	auth := base64.StdEncoding.EncodeToString([]byte("bitgote:" + info.Token))
	if _, err := io.WriteString(c, "CONNECT bitgote.invalid:443 HTTP/1.1\r\nHost: bitgote.invalid:443\r\n"+
		"Proxy-Authorization: Basic "+auth+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("connect = %v, %v", resp, err)
	}
	if br.Buffered() != 0 {
		t.Fatal("bytes after the CONNECT answer")
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	tc := tls.Client(c, &tls.Config{ServerName: "bitgote.invalid", RootCAs: roots, NextProtos: []string{"http/1.1"}})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}

	pr.close()
	_ = tc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := tc.Read(make([]byte, 1)); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("the taken connection is still open after close")
	}
}

// A question still waiting when the proxy closes is withdrawn, and the
// audit log gets its no before it closes.
func TestProxyCloseRecordsWithdrawnQuestion(t *testing.T) {
	body := strings.Replace(policyBody, "default: deny", "default: ask", 1)
	testEnv(t)
	keepDumpable(t)
	preparedVault(t, body)
	term := passTerminal()
	term.hold = make(chan struct{})
	held := term.hold
	a, _, _ := newTestApp(term)
	pr, err := a.startProxy(term, policyAt(t, body), 0)
	if err != nil {
		t.Fatalf("startProxy: %v", err)
	}
	t.Cleanup(pr.close)
	path, _ := runFilePath()
	info, err := readProxyInfo(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", pr.addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	auth := base64.StdEncoding.EncodeToString([]byte("bitgote:" + info.Token))
	if _, err := io.WriteString(c, "CONNECT ask.example.net:443 HTTP/1.1\r\nHost: ask.example.net:443\r\n"+
		"Proxy-Authorization: Basic "+auth+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("the human was never asked")
	}

	pr.close()
	log := readAudit(t)
	if !strings.Contains(log, `"kind":"approval"`) || !strings.Contains(log, "no: context canceled") {
		t.Errorf("the withdrawn question is not in the audit log:\n%s", log)
	}
}

func TestStartProxyRefusesBeforeAskingForTheVault(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T) string // returns the policy path
		want  error
	}{
		{"policy missing", func(t *testing.T) string { return filepath.Join(t.TempDir(), "nope.yaml") }, nil},
		{"policy with an unknown field", func(t *testing.T) string {
			return policyAt(t, policyBody+"surprise: true\n")
		}, nil},
		{"proxy already running", func(t *testing.T) string {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ln.Close() })
			path, _ := runFilePath()
			if err := writeProxyInfo(path, ln.Addr().String(), testToken, testCertPEM(t, "ca")); err != nil {
				t.Fatal(err)
			}
			return policyAt(t, policyBody)
		}, ErrProxyRunning},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			keepDumpable(t)
			file := tt.setup(t)
			term := passTerminal()
			a, _, _ := newTestApp(term)
			_, err := a.startProxy(term, file, 0)
			if err == nil || (tt.want != nil && !errors.Is(err, tt.want)) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
			if len(term.asked) != 0 {
				t.Errorf("asked for %q before refusing", term.asked)
			}
			if audit, _ := auditPath(); fileExists(audit) {
				t.Error("the audit log was opened")
			}
		})
	}
}

func TestStartProxyDoesNotServeUnapprovedPolicy(t *testing.T) {
	tests := []struct {
		name   string
		sealed string // the policy the vault was sealed with; "" for none
		file   string
		want   error
	}{
		{"never approved", "", policyBody, policy.ErrNotApproved},
		{"changed after approval", policyBody, strings.Replace(policyBody, "github.com", "evil.example", 1), policy.ErrPolicyChanged},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			keepDumpable(t)
			preparedVault(t, tt.sealed)
			term := passTerminal()
			a, _, _ := newTestApp(term)
			pr, err := a.startProxy(term, policyAt(t, tt.file), 0)
			if !errors.Is(err, tt.want) || pr != nil {
				t.Fatalf("startProxy = %v, %v; want %v", pr, err, tt.want)
			}
			nothingLeft(t)
			if audit, _ := auditPath(); fileExists(audit) {
				t.Error("the audit log was opened for a policy that was refused")
			}
		})
	}
}

func TestStartProxyWrongPassphrase(t *testing.T) {
	testEnv(t)
	keepDumpable(t)
	preparedVault(t, policyBody)
	term := &fakeTerminal{hidden: [][]byte{[]byte("not the passphrase")}}
	a, _, _ := newTestApp(term)
	if _, err := a.startProxy(term, policyAt(t, policyBody), 0); !errors.Is(err, vault.ErrWrongPassphrase) {
		t.Errorf("err = %v, want ErrWrongPassphrase", err)
	}
	if !wiped(term.given) {
		t.Error("the passphrase was not wiped")
	}
	nothingLeft(t)
}

func TestSetNotDumpable(t *testing.T) {
	keepDumpable(t)
	syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 1, 0)
	if err := setNotDumpable(); err != nil {
		t.Fatal(err)
	}
	if got := dumpable(); got != 0 {
		t.Errorf("dumpable = %d, want 0", got)
	}
}

// A proxy that can't write its audit log stops instead of going on unseen.
func TestAuditFailureStopsTheProxy(t *testing.T) {
	testEnv(t)
	path, _ := auditPath()
	log, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	failed := make(chan error, 1)
	rec := auditRecorder{log: log, failed: failed}
	pr := &proxyRun{failed: failed}

	rec.Record(proxy.Event{Kind: proxy.EventDenied, Host: "example.org"})
	select {
	case err := <-failed:
		t.Fatalf("a healthy log stopped the proxy: %v", err)
	default:
	}

	log.Close() // from here on, writes fail
	rec.Record(proxy.Event{Kind: proxy.EventDenied, Host: "example.org"})
	rec.Record(proxy.Event{Kind: proxy.EventDenied, Host: "example.net"}) // a second failure must not block
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := pr.wait(ctx); !errors.Is(err, ErrAuditFailed) {
		t.Errorf("wait = %v, want ErrAuditFailed", err)
	}
}

func TestProxyRunWait(t *testing.T) {
	pr := &proxyRun{failed: make(chan error, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := pr.wait(ctx); err != nil {
		t.Errorf("a normal exit returned %v", err)
	}
	boom := errors.New("boom")
	pr.fail(boom)
	pr.fail(errors.New("second")) // only the first is kept, and it doesn't block
	if err := pr.wait(context.Background()); !errors.Is(err, boom) {
		t.Errorf("wait = %v, want the first failure", err)
	}
}

func TestProxyRunCloseRunsBackwards(t *testing.T) {
	var order []int
	pr := &proxyRun{}
	for i := range 3 {
		pr.cleanups = append(pr.cleanups, func() { order = append(order, i) })
	}
	pr.close()
	pr.close() // closing twice does nothing more
	if len(order) != 3 || order[0] != 2 || order[1] != 1 || order[2] != 0 {
		t.Errorf("order = %v, want [2 1 0]", order)
	}
}

func TestCheckNoProxyClearsWhatADeadProxyLeft(t *testing.T) {
	testEnv(t)
	path, _ := runFilePath()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if err := writeProxyInfo(path, addr, testToken, testCertPEM(t, "dead")); err != nil {
		t.Fatal(err)
	}
	if err := checkNoProxy(path); err != nil {
		t.Fatalf("checkNoProxy: %v", err)
	}
	nothingLeft(t)

	// A damaged file is also left over: the directory is private.
	write(t, path, "{nope", 0o600)
	if err := checkNoProxy(path); err != nil {
		t.Fatalf("checkNoProxy with a damaged file: %v", err)
	}
	nothingLeft(t)
}

func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
