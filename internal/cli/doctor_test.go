package cli

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/matiasvagli/bitgote/internal/isolate"
)

func doctorApp(t *testing.T) (*app, *bytes.Buffer, string) {
	t.Helper()
	testEnv(t)
	a, out, _ := newRunApp(t, &fakeTerminal{})
	path := testVault(t)
	host := a.fakeHost()
	host.files[filepath.Dir(path)] = isolate.FileInfo{Mode: fs.ModeDir | 0o700, UID: 1000}
	host.files[path] = isolate.FileInfo{Mode: 0o600, UID: 1000}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	host.files[exe] = isolate.FileInfo{Mode: 0o755, UID: 0}
	for dir := filepath.Dir(exe); ; dir = filepath.Dir(dir) {
		host.files[dir] = isolate.FileInfo{Mode: fs.ModeDir | 0o755, UID: 0}
		if dir == "/" {
			break
		}
	}
	a.openTerminal = func() (terminal, error) { t.Fatal("doctor without --seal opened a terminal"); return nil, nil }
	a.newCmd = nil // a diagnostic must never launch sudo or any command
	return a, out, path
}

func TestDoctorReportsWithoutWriting(t *testing.T) {
	a, out, path := doctorApp(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := runDoctor(a, []string{"--policy", policyAt(t, policyBody)}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"[OK] Política", "[OK] Binario", "[OK] Usuario", "[OK] Aislamiento", "[OK] Bóveda", "[NO COMPROBADO] Sello", "[NO COMPROBADO] Proxy", "[NO COMPROBADO] Firewall", "ACL"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q: %s", want, out)
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("doctor changed the vault")
	}
	for _, name := range []string{"XDG_RUNTIME_DIR", "XDG_STATE_HOME"} {
		if _, err := os.Stat(os.Getenv(name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("doctor created %s", name)
		}
	}
}

func TestDoctorContinuesAfterFailures(t *testing.T) {
	a, out, _ := doctorApp(t)
	a.fakeHost().noAgent = true
	file := policyAt(t, "invalid: true")
	var exit ExitError
	if err := runDoctor(a, []string{"--policy", file}); !errors.As(err, &exit) || exit.Code != 1 {
		t.Fatalf("error = %v", err)
	}
	for _, want := range []string{"[FALLO] Política", "[FALLO] Usuario", "[FALLO] Aislamiento", "[NO COMPROBADO] Firewall", "[OK] Bóveda"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q: %s", want, out)
		}
	}
}

func TestDoctorSealIsExplicitAndReadOnly(t *testing.T) {
	for _, approved := range []bool{true, false} {
		t.Run(map[bool]string{true: "approved", false: "not approved"}[approved], func(t *testing.T) {
			a, out, path := doctorApp(t)
			file := policyAt(t, policyBody)
			p, err := readPolicy(file)
			if err != nil {
				t.Fatal(err)
			}
			if approved {
				setSeal(t, path, p.Project(), p.Fingerprint())
			}
			before, _ := os.ReadFile(path)
			term := passTerminal()
			a.openTerminal = func() (terminal, error) { return term, nil }
			err = runDoctor(a, []string{"--policy", file, "--seal"})
			if (err == nil) != approved {
				t.Fatalf("approved %t: error = %v", approved, err)
			}
			if len(term.asked) != 1 || !term.closed || !wiped(term.given) {
				t.Fatal("seal did not use and close the terminal safely")
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Fatal("doctor --seal changed the vault")
			}
			want := "[OK] Sello"
			if !approved {
				want = "[FALLO] Sello"
			}
			if !strings.Contains(out.String(), want) {
				t.Fatal(out.String())
			}
		})
	}
}

func TestDoctorDoesNotReadUnsafeProxyInfo(t *testing.T) {
	a, out, _ := doctorApp(t)
	path, _ := runFilePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("sensitive-proxy-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runDoctor(a, []string{"--policy", policyAt(t, policyBody)}); err == nil {
		t.Fatal("insecure directory accepted")
	}
	if !strings.Contains(out.String(), "[FALLO] Proxy") || strings.Contains(out.String(), "sensitive-proxy-token") {
		t.Fatal(out.String())
	}
}

func TestDoctorBinaryChecksAncestors(t *testing.T) {
	for _, bad := range []string{"", "/usr/local/bin", "/usr/local/bin/bitgote"} {
		host := newFakeHost()
		for _, dir := range []string{"/", "/usr", "/usr/local", "/usr/local/bin"} {
			host.files[dir] = isolate.FileInfo{Mode: fs.ModeDir | 0o755, UID: 0}
		}
		host.files["/usr/local/bin/bitgote"] = isolate.FileInfo{Mode: 0o755, UID: 0}
		if bad != "" {
			host.files[bad] = isolate.FileInfo{Mode: 0o777, UID: 1001}
		}
		if err := checkDoctorBinary(host, "/usr/local/bin/bitgote"); (err == nil) != (bad == "") {
			t.Errorf("bad %q: %v", bad, err)
		}
	}
}

func TestDoctorSealFailureDoesNotExposePassphrase(t *testing.T) {
	a, out, _ := doctorApp(t)
	term := &fakeTerminal{hidden: [][]byte{[]byte("fake-wrong-passphrase")}}
	a.openTerminal = func() (terminal, error) { return term, nil }
	if err := runDoctor(a, []string{"--policy", policyAt(t, policyBody), "--seal"}); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	if strings.Contains(out.String(), "fake-wrong-passphrase") {
		t.Fatal("passphrase leaked")
	}
}

func TestDoctorProxyChecksWithoutSendingToken(t *testing.T) {
	a, out, _ := doctorApp(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	path, _ := runFilePath()
	if err := writeProxyInfo(path, ln.Addr().String(), testToken, testCertPEM(t, "doctor")); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	received := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			received <- nil
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		b, _ := io.ReadAll(c)
		received <- b
	}()
	if err := runDoctor(a, []string{"--policy", policyAt(t, policyBody)}); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-received:
		if len(b) != 0 {
			t.Fatalf("doctor sent data: %d bytes", len(b))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("doctor did not finish its TCP probe")
	}
	if !strings.Contains(out.String(), "[OK] Proxy") || !strings.Contains(out.String(), "Identidad, política y salud del proceso no comprobadas") || strings.Contains(out.String(), testToken) {
		t.Fatal(out.String())
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("doctor changed proxy info")
	}
}

func TestDoctorProxyMissingCAAndDeadListener(t *testing.T) {
	for _, missingCA := range []bool{true, false} {
		a, out, _ := doctorApp(t)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		path, _ := runFilePath()
		if err := writeProxyInfo(path, addr, testToken, testCertPEM(t, "doctor")); err != nil {
			t.Fatal(err)
		}
		if missingCA {
			if err := os.Remove(filepath.Join(filepath.Dir(path), caFileName)); err != nil {
				t.Fatal(err)
			}
		}
		if err := runDoctor(a, []string{"--policy", policyAt(t, policyBody)}); err == nil {
			t.Fatal("invalid proxy state accepted")
		}
		if !strings.Contains(out.String(), "[FALLO] Proxy") || strings.Contains(out.String(), testToken) {
			t.Fatal(out.String())
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatal("doctor removed stale proxy info")
		}
	}
}

// doctor reads the list of imported .env files but can't check them: that
// takes sudo. A broken list fails, like it stops run.
func TestDoctorEnvFiles(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T)
		want    string
		wantErr bool
	}{
		{"none", func(*testing.T) {}, "[NO COMPROBADO] .env importados: 0 anotados en ", false},
		{"two", func(t *testing.T) { importEnvFiles(t, "/home/human/a/.env", "/home/human/b/.env") }, "[NO COMPROBADO] .env importados: 2 anotados en ", false},
		{"broken", func(t *testing.T) {
			path, _ := envFilesPath()
			writeEnvFiles(t, path, "{")
		}, "[FALLO] .env importados", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, out, _ := doctorApp(t)
			tt.setup(t)
			err := runDoctor(a, []string{"--policy", policyAt(t, policyBody)})
			if (err != nil) != tt.wantErr {
				t.Errorf("err = %v, want error %t", err, tt.wantErr)
			}
			if !strings.Contains(out.String(), tt.want) {
				t.Errorf("output lacks %q: %s", tt.want, out)
			}
			// The human needs the path to fix or remove the list.
			if path, _ := envFilesPath(); !strings.Contains(out.String(), path) {
				t.Errorf("output lacks the list path %s: %s", path, out)
			}
		})
	}
}
