package cli

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// envMap is the environment as a child sees it: the last value of a name wins.
func envMap(env []string) map[string]string {
	m := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	return m
}

func TestAgentEnv(t *testing.T) {
	info := proxyInfo{Addr: "127.0.0.1:4321", Token: testToken, CA: "/run/bitgote/ca.pem"}
	base := []string{
		"TERM=xterm", "COLORTERM=truecolor", "LANG=es_AR.UTF-8", "LC_ALL=C", "LC_CTYPE=C.UTF-8", "TZ=UTC",
		// Whatever else the human's shell has stays out: the agent runs as
		// another user and gets only what it needs to draw its output.
		"PATH=/usr/bin", "HOME=/home/x", "SHELL=/bin/zsh", "USER=x",
		"AWS_SECRET_ACCESS_KEY=hunter2hunter2", "GITHUB_TOKEN=ghp_abc", "SSH_AUTH_SOCK=/run/user/1000/agent",
		"DISPLAY=:0", "XDG_RUNTIME_DIR=/run/user/1000", "LD_PRELOAD=/evil.so",
		"NO_PROXY=*", "no_proxy=*", "HTTP_PROXY=http://evil:1", "http_proxy=http://evil:1",
		"HTTPS_PROXY=http://evil:2", "https_proxy=http://evil:2",
		"ALL_PROXY=socks5://evil:3", "all_proxy=socks5://evil:3",
		"SSL_CERT_FILE=/evil.pem", "CURL_CA_BUNDLE=/evil.pem",
		"REQUESTS_CA_BUNDLE=/evil.pem", "NODE_EXTRA_CA_CERTS=/evil.pem",
	}
	env := agentEnv(base, info, "/var/lib/bitgote/bundle-1.pem", "/var/lib/bitgote/ca-1.pem")

	seen := map[string]int{}
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		seen[k]++
	}
	for k, n := range seen {
		if n != 1 {
			t.Errorf("%s appears %d times, want 1", k, n)
		}
	}

	got := envMap(env)
	proxyURL := "http://bitgote:" + testToken + "@127.0.0.1:4321"
	want := map[string]string{
		"TERM": "xterm", "COLORTERM": "truecolor", "LANG": "es_AR.UTF-8",
		"LC_ALL": "C", "LC_CTYPE": "C.UTF-8", "TZ": "UTC",
		"HTTPS_PROXY": proxyURL, "https_proxy": proxyURL,
		"HTTP_PROXY": "", "http_proxy": "", "ALL_PROXY": "", "all_proxy": "",
		"NO_PROXY": "", "no_proxy": "",
		"SSL_CERT_FILE": "/var/lib/bitgote/bundle-1.pem", "CURL_CA_BUNDLE": "/var/lib/bitgote/bundle-1.pem",
		"REQUESTS_CA_BUNDLE":  "/var/lib/bitgote/bundle-1.pem",
		"NODE_EXTRA_CA_CERTS": "/var/lib/bitgote/ca-1.pem",
	}
	for k, v := range want {
		if g, ok := got[k]; !ok || g != v {
			t.Errorf("%s = %q (set: %v), want %q", k, g, ok, v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("env has %d names, want %d: nothing else is passed on: %v", len(got), len(want), env)
	}
	for _, kv := range env {
		if strings.Contains(kv, info.CA) {
			t.Errorf("%q names the proxy's private CA file, which the agent cannot read", kv)
		}
	}
}

func TestSystemRoots(t *testing.T) {
	dir := t.TempDir()
	good := testCertPEM(t, "root")
	goodPath := filepath.Join(dir, "good.pem")
	write(t, goodPath, string(good), 0o644)
	junk := filepath.Join(dir, "junk.pem")
	write(t, junk, "not a certificate", 0o644)
	missing := filepath.Join(dir, "missing.pem")

	set := func(paths ...string) {
		old := rootFiles
		rootFiles = paths
		t.Cleanup(func() { rootFiles = old })
	}

	t.Run("skips what is missing or not PEM", func(t *testing.T) {
		set(missing, junk, goodPath)
		got, err := systemRoots()
		if err != nil || string(got) != string(good) {
			t.Errorf("systemRoots = %q, %v", got, err)
		}
	})
	t.Run("takes the first one that works", func(t *testing.T) {
		other := filepath.Join(dir, "other.pem")
		write(t, other, string(testCertPEM(t, "other")), 0o644)
		set(goodPath, other)
		got, _ := systemRoots()
		if string(got) != string(good) {
			t.Error("did not take the first file")
		}
	})
	t.Run("skips a file that is too big", func(t *testing.T) {
		big := filepath.Join(dir, "big.pem")
		write(t, big, string(good)+strings.Repeat("\n", maxBundleLen), 0o644)
		set(big)
		if _, err := systemRoots(); !errors.Is(err, ErrNoSystemRoots) {
			t.Errorf("err = %v, want ErrNoSystemRoots", err)
		}
	})
	t.Run("none", func(t *testing.T) {
		set(missing, junk)
		if _, err := systemRoots(); !errors.Is(err, ErrNoSystemRoots) {
			t.Errorf("err = %v, want ErrNoSystemRoots", err)
		}
	})
	t.Run("environment does not point at roots", func(t *testing.T) {
		set(missing)
		t.Setenv("SSL_CERT_FILE", goodPath)
		t.Setenv("SSL_CERT_DIR", dir)
		if _, err := systemRoots(); !errors.Is(err, ErrNoSystemRoots) {
			t.Errorf("err = %v, want ErrNoSystemRoots", err)
		}
	})
}

func TestWriteBundle(t *testing.T) {
	dir := t.TempDir()
	root, ca := testCertPEM(t, "root"), testCertPEM(t, "bitgote ca")
	path, err := writeBundle(dir, root, ca)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(path) != dir {
		t.Errorf("bundle at %s, want it in %s", path, dir)
	}
	// Public on purpose: the agent runs as another user and has to read it.
	// It holds certificates and no key.
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o644 {
		t.Errorf("bundle mode = %v, want 0644", fi.Mode().Perm())
	}
	data, _ := os.ReadFile(path)
	var names []string
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, c.Subject.CommonName)
	}
	if strings.Join(names, ",") != "root,bitgote ca" {
		t.Errorf("bundle holds %v, want the roots and then the CA", names)
	}

	// A root file without a final newline must not glue two certificates.
	path, err = writeBundle(dir, []byte(strings.TrimRight(string(root), "\n")), ca)
	if err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(path)
	if !x509.NewCertPool().AppendCertsFromPEM(data) || strings.Count(string(data), "BEGIN CERTIFICATE") != 2 {
		t.Error("the bundle is damaged when the roots lack a final newline")
	}

	if _, err := writeBundle(filepath.Join(dir, "missing"), root, ca); err == nil {
		t.Error("writeBundle in a missing dir succeeded")
	}
}

func TestExitStatus(t *testing.T) {
	if err := exitStatus(nil); err != nil {
		t.Errorf("nil: %v", err)
	}
	tests := []struct {
		name   string
		script string
		code   int
	}{
		{"code", "exit 3", 3},
		{"killed by a signal", "kill -9 $$", 128 + 9},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := exitStatus(exec.Command("sh", "-c", tt.script).Run())
			var ee ExitError
			if !errors.As(err, &ee) || ee.Code != tt.code {
				t.Errorf("err = %v, want ExitError{%d}", err, tt.code)
			}
		})
	}
	err := exitStatus(errors.New("boom"))
	var ee ExitError
	if err == nil || errors.As(err, &ee) {
		t.Errorf("a failure that is not an exit became %v", err)
	}
}

// liveProxy leaves what a running proxy leaves (a listener, proxy.json and the
// CA) and points the system roots at a fake file.
func liveProxy(t *testing.T) (proxyInfo, string) {
	t.Helper()
	testEnv(t)
	path, err := runFilePath()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	if err := writeProxyInfo(path, ln.Addr().String(), testToken, testCertPEM(t, "bitgote ca")); err != nil {
		t.Fatal(err)
	}
	roots := filepath.Join(t.TempDir(), "roots.pem")
	write(t, roots, string(testCertPEM(t, "root")), 0o644)
	old := rootFiles
	rootFiles = []string{roots}
	t.Cleanup(func() { rootFiles = old })
	info, err := readProxyInfo(path)
	if err != nil {
		t.Fatal(err)
	}
	return info, filepath.Dir(path)
}

func TestRunWithoutProxy(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, dir string)
	}{
		{"no proxy.json", func(*testing.T, string) {}},
		{"proxy.json of a proxy that died", func(t *testing.T, dir string) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := ln.Addr().String()
			ln.Close()
			if err := writeProxyInfo(filepath.Join(dir, "proxy.json"), addr, testToken, testCertPEM(t, "ca")); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			path, _ := runFilePath()
			tt.setup(t, filepath.Dir(path))
			marker := filepath.Join(t.TempDir(), "ran")
			a, _, _ := newRunApp(t, &fakeTerminal{})
			err := runRun(a, []string{"--", "touch", marker})
			if !errors.Is(err, ErrNoProxy) {
				t.Errorf("err = %v, want ErrNoProxy", err)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Error("the command was launched without a proxy")
			}
		})
	}
}

func TestRunLaunchesWithTheProxyEnv(t *testing.T) {
	info, _ := liveProxy(t)
	t.Setenv("NO_PROXY", "*")
	t.Setenv("SSL_CERT_FILE", "/evil.pem")

	a, stdout, stderr := newRunApp(t, &fakeTerminal{})
	script := `echo "proxy=$HTTPS_PROXY"; echo "noproxy=[$NO_PROXY]"; echo "bundle=$SSL_CERT_FILE"; test -f "$SSL_CERT_FILE" && echo "bundle-exists"; exit 3`
	code := a.run([]string{"run", "--", "sh", "-c", script})

	if code != 3 {
		t.Errorf("exit code = %d, want 3 (the command's)", code)
	}
	if stderr.Len() != 0 {
		t.Errorf("bitgote added to stderr: %q", stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"proxy=http://bitgote:" + testToken + "@" + info.Addr + "\n",
		"noproxy=[]\n",
		"bundle-exists\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "/evil.pem") {
		t.Error("the inherited SSL_CERT_FILE reached the command")
	}
	if left, _ := os.ReadDir(a.shareDir); len(left) != 0 {
		t.Errorf("files left in the share dir: %v", left)
	}
}

func TestRunExitCodeZero(t *testing.T) {
	liveProxy(t)
	a, _, stderr := newRunApp(t, &fakeTerminal{})
	if code := a.run([]string{"run", "--", "true"}); code != exitOK {
		t.Errorf("exit code = %d, want 0 (stderr %q)", code, stderr)
	}
}

func TestRunCommandNotFound(t *testing.T) {
	liveProxy(t)
	a, _, stderr := newRunApp(t, &fakeTerminal{})
	if code := a.run([]string{"run", "--", "bitgote-no-such-command"}); code != exitErr {
		t.Errorf("exit code = %d, want %d", code, exitErr)
	}
	if stderr.Len() == 0 {
		t.Error("no message for a command that does not exist")
	}
}

func TestRunUsage(t *testing.T) {
	liveProxy(t)
	for _, args := range [][]string{{"run"}, {"run", "--"}, {"run", "-x", "true"}} {
		a, _, _ := newRunApp(t, &fakeTerminal{})
		if code := a.run(args); code != exitUsage {
			t.Errorf("%v: exit code = %d, want %d", args, code, exitUsage)
		}
	}
}

// Every command has to be reachable from the binary: a typo in a name would
// not break anything else.
func TestCommandsRegistered(t *testing.T) {
	for _, name := range []string{
		"init", "secret set", "secret gen", "secret ls", "secret rm",
		"policy check", "policy approve", "policy explain", "doctor", "proxy", "run", "setup",
	} {
		if _, rest, ok := find(strings.Fields(name)); !ok || len(rest) != 0 {
			t.Errorf("command %q is not registered", name)
		}
	}
}
