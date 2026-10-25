package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const testToken = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// testCertPEM is a self-signed certificate, enough for the PEM checks.
func testCertPEM(t *testing.T, name string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func infoDir(t *testing.T) string {
	t.Helper()
	testEnv(t)
	path, err := runFilePath()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Dir(path)
}

func TestWriteReadProxyInfo(t *testing.T) {
	dir := infoDir(t)
	path := filepath.Join(dir, "proxy.json")
	ca := testCertPEM(t, "bitgote test")

	if err := writeProxyInfo(path, "127.0.0.1:4321", testToken, ca); err != nil {
		t.Fatalf("writeProxyInfo: %v", err)
	}
	for _, p := range []string{path, filepath.Join(dir, caFileName)} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v, want 0600", filepath.Base(p), fi.Mode().Perm())
		}
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %v, want 0700", fi.Mode().Perm())
	}

	info, err := readProxyInfo(path)
	if err != nil {
		t.Fatalf("readProxyInfo: %v", err)
	}
	if info.Addr != "127.0.0.1:4321" || info.Token != testToken || info.CA != filepath.Join(dir, caFileName) {
		t.Errorf("info = %+v", info)
	}
	got, err := readCA(info.CA)
	if err != nil || string(got) != string(ca) {
		t.Errorf("readCA = %v, %v; want the CA that was written", string(got), err)
	}

	// Whoever starts first owns the name, and keeps its CA.
	other := testCertPEM(t, "other")
	if err := writeProxyInfo(path, "127.0.0.1:1", testToken, other); !errors.Is(err, ErrProxyRunning) {
		t.Errorf("second write: %v, want ErrProxyRunning", err)
	}
	if got, err := readCA(info.CA); err != nil || string(got) != string(ca) {
		t.Errorf("the first proxy's CA was replaced or removed: %v", err)
	}
	if again, err := readProxyInfo(path); err != nil || again != info {
		t.Errorf("the first proxy's info changed: %+v, %v", again, err)
	}

	removeProxyInfo(path)
	if _, err := readProxyInfo(path); !errors.Is(err, ErrNoProxy) {
		t.Errorf("after remove: %v, want ErrNoProxy", err)
	}
	if _, err := os.Stat(filepath.Join(dir, caFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ca left behind: %v", err)
	}
}

// A CA left by a proxy that crashed is replaced, not trusted.
func TestWriteProxyInfoReplacesOldCA(t *testing.T) {
	dir := infoDir(t)
	path := filepath.Join(dir, "proxy.json")
	if err := privateDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, caFileName), testCertPEM(t, "old"), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh := testCertPEM(t, "fresh")
	if err := writeProxyInfo(path, "127.0.0.1:4321", testToken, fresh); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, caFileName)); string(got) != string(fresh) {
		t.Error("the old CA is still there")
	}
}

func TestReadProxyInfoRejects(t *testing.T) {
	good := func(dir string) proxyInfo {
		return proxyInfo{Addr: "127.0.0.1:4321", Token: testToken, CA: filepath.Join(dir, caFileName)}
	}
	tests := []struct {
		name   string
		change func(dir string, i *proxyInfo)
	}{
		{"remote address", func(_ string, i *proxyInfo) { i.Addr = "203.0.113.5:4321" }},
		{"hostname", func(_ string, i *proxyInfo) { i.Addr = "localhost:4321" }},
		{"no port", func(_ string, i *proxyInfo) { i.Addr = "127.0.0.1" }},
		{"port zero", func(_ string, i *proxyInfo) { i.Addr = "127.0.0.1:0" }},
		{"empty address", func(_ string, i *proxyInfo) { i.Addr = "" }},
		{"short token", func(_ string, i *proxyInfo) { i.Token = testToken[:10] }},
		{"empty token", func(_ string, i *proxyInfo) { i.Token = "" }},
		{"token with @", func(_ string, i *proxyInfo) { i.Token = testToken + "@evil.example" }},
		{"token with /", func(_ string, i *proxyInfo) { i.Token = testToken + "/x" }},
		{"token with space", func(_ string, i *proxyInfo) { i.Token = testToken + " x" }},
		{"token with :", func(_ string, i *proxyInfo) { i.Token = testToken + ":" }},
		{"token with [", func(_ string, i *proxyInfo) { i.Token = testToken + "[" }},
		{"token with `", func(_ string, i *proxyInfo) { i.Token = testToken + "`" }},
		{"token with {", func(_ string, i *proxyInfo) { i.Token = testToken + "{" }},
		{"token with newline", func(_ string, i *proxyInfo) { i.Token = testToken + "\n" }},
		{"token too long", func(_ string, i *proxyInfo) { i.Token = strings.Repeat("A", 129) }},
		{"ca elsewhere", func(_ string, i *proxyInfo) { i.CA = "/etc/ssl/certs/ca-certificates.crt" }},
		{"ca relative", func(_ string, i *proxyInfo) { i.CA = caFileName }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := infoDir(t)
			if err := privateDir(dir); err != nil {
				t.Fatal(err)
			}
			info := good(dir)
			tt.change(dir, &info)
			data, _ := json.Marshal(info)
			path := filepath.Join(dir, "proxy.json")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := readProxyInfo(path); !errors.Is(err, ErrBadRunFile) {
				t.Errorf("err = %v, want ErrBadRunFile", err)
			}
		})
	}
}

// Every letter and digit a token can hold, at both ends of each range.
func TestReadProxyInfoTokenAlphabet(t *testing.T) {
	dir := infoDir(t)
	path := filepath.Join(dir, "proxy.json")
	token := "azAZ09" + strings.Repeat("x", 20)
	if err := writeProxyInfo(path, "127.0.0.1:4321", token, testCertPEM(t, "ca")); err != nil {
		t.Fatal(err)
	}
	if info, err := readProxyInfo(path); err != nil || info.Token != token {
		t.Errorf("readProxyInfo = %+v, %v", info, err)
	}
}

// createFile is what keeps two proxies, or a planted file, from sharing a name.
func TestCreateFileRefusesToReplace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := createFile(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := createFile(path, []byte("second")); !errors.Is(err, os.ErrExist) {
		t.Errorf("err = %v, want ErrExist", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "first" {
		t.Errorf("file = %q, want it untouched", got)
	}
	link := filepath.Join(filepath.Dir(path), "link")
	if err := os.Symlink(filepath.Join(filepath.Dir(path), "target"), link); err != nil {
		t.Fatal(err)
	}
	if err := createFile(link, []byte("x")); err == nil {
		t.Error("createFile wrote through a dangling symlink")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), "target")); err == nil {
		t.Error("the symlink's target was created")
	}
}

func TestReadProxyInfoBadFiles(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, dir, path string)
		want  error
	}{
		{"missing", func(*testing.T, string, string) {}, ErrNoProxy},
		{"not json", func(t *testing.T, _, path string) { write(t, path, "{nope", 0o600) }, ErrBadRunFile},
		{"json array", func(t *testing.T, _, path string) { write(t, path, "[]", 0o600) }, ErrBadRunFile},
		{"too big", func(t *testing.T, _, path string) { write(t, path, strings.Repeat(" ", maxRunFileLen+1), 0o600) }, ErrBadRunFile},
		{"group readable", func(t *testing.T, _, path string) { write(t, path, "{}", 0o640) }, ErrInsecureRunDir},
		{"world readable", func(t *testing.T, _, path string) { write(t, path, "{}", 0o604) }, ErrInsecureRunDir},
		{"symlink to a valid info", func(t *testing.T, dir, path string) {
			target := filepath.Join(dir, "elsewhere")
			write(t, target, validInfoJSON(dir), 0o600)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}, ErrBadRunFile},
		{"directory", func(t *testing.T, _, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"fifo", func(t *testing.T, _, path string) { mkfifo(t, path) }, ErrBadRunFile},
		{"fifo with valid content", func(t *testing.T, dir, path string) {
			mkfifo(t, path)
			// O_RDWR does not wait for a reader; the data stays in the pipe.
			w, err := os.OpenFile(path, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { w.Close() })
			if _, err := w.WriteString(validInfoJSON(dir)); err != nil {
				t.Fatal(err)
			}
		}, ErrBadRunFile},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := infoDir(t)
			if err := privateDir(dir); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "proxy.json")
			tt.setup(t, dir, path)
			_, err := readProxyInfo(path)
			if err == nil {
				t.Fatal("readProxyInfo succeeded, want an error")
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestReadCARejects(t *testing.T) {
	cert := string(testCertPEM(t, "x"))
	tests := []struct {
		name string
		body string
		mode os.FileMode
	}{
		{"not pem", "hello", 0o600},
		{"empty", "", 0o600},
		{"pem without a certificate", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", 0o600},
		{"too big", cert + strings.Repeat("\n", maxRunFileLen), 0o600},
		{"group readable", cert, 0o640},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := infoDir(t)
			if err := privateDir(dir); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, caFileName)
			write(t, path, tt.body, tt.mode)
			if _, err := readCA(path); err == nil {
				t.Error("readCA succeeded, want an error")
			}
		})
	}
	t.Run("symlink", func(t *testing.T) {
		dir := infoDir(t)
		if err := privateDir(dir); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(dir, "real.pem")
		write(t, target, string(testCertPEM(t, "x")), 0o600)
		link := filepath.Join(dir, caFileName)
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := readCA(link); err == nil {
			t.Error("readCA followed a symlink")
		}
	})
}

func TestPrivateDir(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T, dir string)
		wantErr bool
	}{
		{"missing is created", func(*testing.T, string) {}, false},
		{"private", func(t *testing.T, dir string) { mkdir(t, dir, 0o700) }, false},
		{"group readable", func(t *testing.T, dir string) { mkdir(t, dir, 0o750) }, true},
		{"world readable", func(t *testing.T, dir string) { mkdir(t, dir, 0o755) }, true},
		{"group writable", func(t *testing.T, dir string) { mkdir(t, dir, 0o770) }, true},
		{"world writable", func(t *testing.T, dir string) { mkdir(t, dir, 0o707) }, true},
		{"symlink to a private dir", func(t *testing.T, dir string) {
			real := dir + "-real"
			mkdir(t, real, 0o700)
			if err := os.Symlink(real, dir); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"is a file", func(t *testing.T, dir string) { write(t, dir, "", 0o600) }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "bitgote")
			tt.setup(t, dir)
			if err := privateDir(dir); (err != nil) != tt.wantErr {
				t.Errorf("err = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestProxyInfoAlive(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	info := proxyInfo{Addr: ln.Addr().String()}
	if !info.alive() {
		t.Error("alive = false for a listening address")
	}
	ln.Close()
	if info.alive() {
		t.Error("alive = true after the listener closed")
	}
}

func validInfoJSON(dir string) string {
	data, _ := json.Marshal(proxyInfo{Addr: "127.0.0.1:4321", Token: testToken, CA: filepath.Join(dir, caFileName)})
	return string(data)
}

func write(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	// WriteFile is subject to the umask.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func mkfifo(t *testing.T, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
}

func mkdir(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Mkdir(path, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}
