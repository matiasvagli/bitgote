package cli

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Anything wrong with what the proxy left stops run before the command starts.
func TestRunRefusesToLaunchWithBadProxyFiles(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, info proxyInfo, dir string)
		want  error
	}{
		{"token that is not letters and digits", func(t *testing.T, info proxyInfo, dir string) {
			write(t, filepath.Join(dir, "proxy.json"), `{"addr":"`+info.Addr+`","token":"@evil.example.com/aaaaaaaaaaaaaaa","ca":"`+info.CA+`"}`, 0o600)
		}, ErrBadRunFile},
		{"ca that is not a certificate", func(t *testing.T, info proxyInfo, _ string) {
			write(t, info.CA, "not a certificate", 0o600)
		}, ErrBadRunFile},
		{"ca readable by others", func(t *testing.T, info proxyInfo, _ string) {
			if err := os.Chmod(info.CA, 0o644); err != nil {
				t.Fatal(err)
			}
		}, ErrInsecureRunDir},
		{"no system roots", func(*testing.T, proxyInfo, string) { rootFiles = []string{"/nonexistent/roots.pem"} }, ErrNoSystemRoots},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, dir := liveProxy(t)
			tt.setup(t, info, dir)
			marker := filepath.Join(t.TempDir(), "ran")
			a, _, _ := newRunApp(t, &fakeTerminal{})
			if err := runRun(a, []string{"--", "touch", marker}); !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
			if fileExists(marker) {
				t.Error("the command was launched")
			}
		})
	}
}

// The bundle the command sees holds the system roots and the proxy's CA,
// lives in the share dir and is gone when the command ends.
func TestRunBundleHasTheRootsAndTheCA(t *testing.T) {
	liveProxy(t)
	out := filepath.Join(t.TempDir(), "bundle")
	a, _, _ := newRunApp(t, &fakeTerminal{})
	script := `cat "$SSL_CERT_FILE" > "$1"; printf %s "$SSL_CERT_FILE" > "$1.path"`
	if err := runRun(a, []string{"--", "sh", "-c", script, "sh", out}); err != nil {
		t.Fatalf("run: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) || len(pool.Subjects()) != 2 { //nolint:staticcheck // counting only
		t.Errorf("the command's bundle does not hold exactly the root and the CA:\n%s", data)
	}
	path, _ := os.ReadFile(out + ".path")
	if filepath.Dir(string(path)) != a.shareDir {
		t.Errorf("bundle at %s, want it in the share dir %s", path, a.shareDir)
	}
	if fileExists(string(path)) {
		t.Error("the bundle was left behind")
	}
}
