package cli

import (
	"errors"
	"net"
	"path/filepath"
	"testing"

	"github.com/matiasvagli/bitgote/internal/secret"
)

// startFakeProxy leaves the proxy info of a proxy that answers, as a live
// one does.
func startFakeProxy(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	path, err := runFilePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := privateDir(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	if err := writeProxyInfo(path, ln.Addr().String(), testToken, testCertPEM(t, "bitgote ca")); err != nil {
		t.Fatal(err)
	}
}

// The proxy keeps its own copy of the vault and of what to redact: a value
// saved while it runs would not reach it, and it would go on sending the old
// one and showing the new one. Every command that changes the vault refuses.
func TestVaultWritesRefusedWhileProxyRuns(t *testing.T) {
	const ref = "app/prod/TOKEN"
	commands := []struct {
		name string
		run  func(*app, []string) error
		term func() *fakeTerminal
	}{
		{"secret set", runSecretSet, func() *fakeTerminal {
			return &fakeTerminal{hidden: [][]byte{[]byte(testPass), []byte("fake-new-value-123")}, confirms: []bool{true}}
		}},
		{"secret gen", runSecretGen, func() *fakeTerminal {
			return &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{true}}
		}},
		{"secret rm", runSecretRm, func() *fakeTerminal {
			return &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{true}}
		}},
	}
	for _, c := range commands {
		t.Run(c.name+" with the proxy open", func(t *testing.T) {
			testEnv(t)
			path := seedVault(t, map[string]string{ref: "fake-old-value-123"})
			startFakeProxy(t)
			term := c.term()
			a, stdout, _ := newTestApp(term)
			if err := c.run(a, []string{ref}); !errors.Is(err, ErrProxyOpen) {
				t.Fatalf("err = %v, want %v", err, ErrProxyOpen)
			}
			// Before the passphrase: nothing to type for nothing.
			if len(term.asked) != 0 {
				t.Errorf("asked %q, want nothing", term.asked)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q", stdout)
			}
			checkUnchanged(t, path, ref)
		})
		t.Run(c.name+" with a proxy opened meanwhile", func(t *testing.T) {
			testEnv(t)
			path := seedVault(t, map[string]string{ref: "fake-old-value-123"})
			term := c.term()
			term.onAsk = func() {
				if len(term.asked) == 1 {
					startFakeProxy(t)
				}
			}
			a, _, _ := newTestApp(term)
			if err := c.run(a, []string{ref}); !errors.Is(err, ErrProxyOpen) {
				t.Fatalf("err = %v, want %v", err, ErrProxyOpen)
			}
			checkUnchanged(t, path, ref)
			// Refusing lets go of the lock too.
			holdRunDir(t)
		})
		t.Run(c.name+" with a dead proxy's info", func(t *testing.T) {
			testEnv(t)
			seedVault(t, map[string]string{ref: "fake-old-value-123"})
			infoPath, err := runFilePath()
			if err != nil {
				t.Fatal(err)
			}
			if err := privateDir(filepath.Dir(infoPath)); err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			if err := writeProxyInfo(infoPath, ln.Addr().String(), testToken, testCertPEM(t, "bitgote ca")); err != nil {
				t.Fatal(err)
			}
			ln.Close()
			a, _, _ := newTestApp(c.term())
			if err := c.run(a, []string{ref}); err != nil {
				t.Fatalf("err = %v, want nil: nobody answers at that address", err)
			}
		})
		t.Run(c.name+" with damaged proxy info", func(t *testing.T) {
			// It can't tell where the proxy is: fail closed.
			testEnv(t)
			path := seedVault(t, map[string]string{ref: "fake-old-value-123"})
			infoPath, err := runFilePath()
			if err != nil {
				t.Fatal(err)
			}
			if err := privateDir(filepath.Dir(infoPath)); err != nil {
				t.Fatal(err)
			}
			write(t, infoPath, "{not json", 0o600)
			a, _, _ := newTestApp(c.term())
			if err := c.run(a, []string{ref}); !errors.Is(err, ErrBadRunFile) {
				t.Fatalf("err = %v, want %v", err, ErrBadRunFile)
			}
			checkUnchanged(t, path, ref)
		})
		t.Run(c.name+" without a runtime dir", func(t *testing.T) {
			// No proxy can run without one: there is nothing to refuse.
			testEnv(t)
			seedVault(t, map[string]string{ref: "fake-old-value-123"})
			t.Setenv("XDG_RUNTIME_DIR", "")
			a, _, _ := newTestApp(c.term())
			if err := c.run(a, []string{ref}); err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
		})
	}
}

func checkUnchanged(t *testing.T, path, ref string) {
	t.Helper()
	r, err := secret.ParseRef(ref)
	if err != nil {
		t.Fatal(err)
	}
	s, err := reopenVault(t, path).Get(r)
	if err != nil {
		t.Fatalf("get %s: %v", ref, err)
	}
	if !s.Previous.IsZero() {
		t.Errorf("%s was rotated", ref)
	}
}
