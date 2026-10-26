package cli

import (
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The phase 5 flow with the real binaries of the system: bitgote proxy in
// front, bitgote run launching curl, a local TLS server behind. Nothing
// touches the real vault: testEnv points every path at temp dirs.
func TestCurlThroughProxyAndRun(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed")
	}
	testEnv(t)
	keepDumpable(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello from upstream")
	}))
	upstream.Listener = ln
	upstream.StartTLS()
	t.Cleanup(upstream.Close)
	port := ln.Addr().(*net.TCPAddr).Port

	body := fmt.Sprintf(`version: 1
project: zona
secrets:
  zona/prod/API_KEY:
    allow:
      - host: api.example.com
        in: header:Authorization
network:
  default: deny
  allow:
    - host: 127.0.0.1:%d
`, port)
	preparedVault(t, body)

	term := passTerminal()
	a, stdout, stderr := newRunApp(t, term)
	pr, err := a.startProxy(term, policyAt(t, body), 0)
	if err != nil {
		t.Fatalf("startProxy: %v", err)
	}
	t.Cleanup(pr.close)

	// The upstream's certificate stands in for the system's roots.
	roots := filepath.Join(t.TempDir(), "roots.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw})
	if err := os.WriteFile(roots, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	old := rootFiles
	rootFiles = []string{roots}
	t.Cleanup(func() { rootFiles = old })

	curl := func(url string) int {
		stdout.Reset()
		stderr.Reset()
		return a.run([]string{"run", "--", "curl", "-sS", "--max-time", "20", url})
	}

	if code := curl(fmt.Sprintf("https://127.0.0.1:%d/", port)); code != exitOK || stdout.String() != "hello from upstream" {
		t.Fatalf("allowed host: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}

	// Outside the policy, the proxy refuses and curl fails: nothing goes out.
	if code := curl("https://example.org/"); code == exitOK {
		t.Fatalf("denied host: exit 0, stdout %q", stdout)
	}
	if !strings.Contains(stderr.String(), "403") {
		t.Errorf("curl did not report the refusal: %q", stderr)
	}

	// Events are recorded as the connections end; give them a moment.
	var log string
	for range 50 {
		log = readAudit(t)
		if strings.Contains(log, `"kind":"tunnel"`) && strings.Contains(log, `"kind":"denied"`) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, want := range []string{`"kind":"tunnel"`, `"kind":"denied"`, "127.0.0.1", "example.org"} {
		if !strings.Contains(log, want) {
			t.Errorf("audit log lacks %s:\n%s", want, log)
		}
	}
	info, err := runFilePath()
	if err != nil {
		t.Fatal(err)
	}
	pi, err := readProxyInfo(info)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log, pi.Token) {
		t.Error("the proxy token reached the audit log")
	}
}
