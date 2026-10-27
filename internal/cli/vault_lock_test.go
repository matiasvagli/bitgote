package cli

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// holdRunDir takes the runtime dir's lock as a proxy that is starting does,
// before its info exists. It fails the test if someone else holds it.
func holdRunDir(t *testing.T) (release func()) {
	t.Helper()
	path, err := runFilePath()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	if err := privateDir(dir); err != nil {
		t.Fatal(err)
	}
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		d.Close()
		t.Fatalf("runtime dir locked: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return func() { d.Close() }
}

// vaultWriters are the commands that save the vault, each with what it
// needs and a check that the vault is as it was.
func vaultWriters() []struct {
	name  string
	run   func(*app, []string) error
	term  func() *fakeTerminal
	setup func(t *testing.T) (args []string, unchanged func(*testing.T))
} {
	const ref = "app/prod/TOKEN"
	pass := func() *fakeTerminal {
		return &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{true}}
	}
	seeded := func(t *testing.T) ([]string, func(*testing.T)) {
		path := seedVault(t, map[string]string{ref: "fake-old-value-123"})
		return []string{ref}, func(t *testing.T) { checkUnchanged(t, path, ref) }
	}
	return []struct {
		name  string
		run   func(*app, []string) error
		term  func() *fakeTerminal
		setup func(t *testing.T) (args []string, unchanged func(*testing.T))
	}{
		{"secret set", runSecretSet, func() *fakeTerminal {
			return &fakeTerminal{hidden: [][]byte{[]byte(testPass), []byte("fake-new-value-123")}, confirms: []bool{true}}
		}, seeded},
		{"secret gen", runSecretGen, pass, seeded},
		{"secret rm", runSecretRm, pass, seeded},
		{"policy approve", runPolicyApprove, pass, func(t *testing.T) ([]string, func(*testing.T)) {
			path := testVault(t)
			return []string{policyAt(t, policyBody)}, func(t *testing.T) {
				if got := sealOf(t, path, "zona"); got != "" {
					t.Errorf("seal = %q, want none", got)
				}
			}
		}},
		{"secret import-env", runSecretImportEnv, pass, func(t *testing.T) ([]string, func(*testing.T)) {
			path := seedVault(t, nil)
			return []string{envFile(t, "A="+importA+"\n"), "app/prod"}, func(t *testing.T) { checkNotStored(t, path, "A") }
		}},
	}
}

// A proxy reads the vault after the passphrase and leaves its info only once
// it serves: a command that checked for its info in between and saved would
// leave it with the old copy, sending the old value and showing the new one.
// While a proxy starts, every command that saves the vault refuses.
func TestVaultWritesRefusedWhileProxyStarts(t *testing.T) {
	for _, c := range vaultWriters() {
		t.Run(c.name, func(t *testing.T) {
			testEnv(t)
			args, unchanged := c.setup(t)
			// Taken while the human types, after the check before the
			// passphrase.
			term := c.term()
			term.onAsk = func() {
				if len(term.asked) == 1 {
					holdRunDir(t)
				}
			}
			a, stdout, _ := newTestApp(term)
			if err := c.run(a, args); !errors.Is(err, ErrVaultBusy) {
				t.Fatalf("err = %v, want %v", err, ErrVaultBusy)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q", stdout)
			}
			unchanged(t)
		})
		t.Run(c.name+" before the passphrase", func(t *testing.T) {
			testEnv(t)
			args, unchanged := c.setup(t)
			holdRunDir(t)
			term := c.term()
			a, _, _ := newTestApp(term)
			if err := c.run(a, args); !errors.Is(err, ErrVaultBusy) {
				t.Fatalf("err = %v, want %v", err, ErrVaultBusy)
			}
			if len(term.asked) != 0 {
				t.Errorf("asked %q, want nothing", term.asked)
			}
			unchanged(t)
		})
		// A runtime dir that can't be made fails before anything is typed,
		// not after.
		t.Run(c.name+" with a runtime dir it can't make", func(t *testing.T) {
			testEnv(t)
			args, unchanged := c.setup(t)
			ro := filepath.Join(t.TempDir(), "ro")
			if err := os.Mkdir(ro, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Setenv("XDG_RUNTIME_DIR", filepath.Join(ro, "run"))
			term := c.term()
			a, _, _ := newTestApp(term)
			if err := c.run(a, args); err == nil {
				t.Fatal("saved without the lock")
			}
			if len(term.asked) != 0 {
				t.Errorf("asked %q, want nothing", term.asked)
			}
			unchanged(t)
		})
		t.Run(c.name+" lets go when done", func(t *testing.T) {
			testEnv(t)
			args, _ := c.setup(t)
			a, _, _ := newTestApp(c.term())
			if err := c.run(a, args); err != nil {
				t.Fatalf("err = %v", err)
			}
			holdRunDir(t)
		})
	}
}

// The other way around: a proxy doesn't start while a command saves, and
// asks for nothing.
func TestProxyRefusedWhileVaultSaves(t *testing.T) {
	testEnv(t)
	keepDumpable(t)
	preparedVault(t, policyBody)
	file := policyAt(t, policyBody)

	release := holdRunDir(t)
	term := passTerminal()
	a, _, _ := newTestApp(term)
	if _, err := a.startProxy(term, file, 0); !errors.Is(err, ErrVaultBusy) {
		t.Fatalf("err = %v, want %v", err, ErrVaultBusy)
	}
	if len(term.asked) != 0 {
		t.Errorf("asked %q, want nothing", term.asked)
	}
	nothingLeft(t)
	release()

	// The lock covers reading the vault: a save while the human types the
	// passphrase is refused.
	term = passTerminal()
	var during error
	term.onAsk = func() {
		wa, _, _ := newTestApp(&fakeTerminal{hidden: [][]byte{[]byte(testPass), []byte("fake-new-value-123")}})
		during = runSecretSet(wa, []string{"zona/prod/NEW_TOKEN"})
	}
	a, _, _ = newTestApp(term)
	pr, err := a.startProxy(term, file, 0)
	if err != nil {
		t.Fatalf("startProxy: %v", err)
	}
	t.Cleanup(pr.close)
	if !errors.Is(during, ErrVaultBusy) {
		t.Errorf("save while the proxy unlocks: %v, want %v", during, ErrVaultBusy)
	}
	// Once it serves, its info is there and the lock is free.
	holdRunDir(t)
}

// A proxy that fails to start lets go of the lock.
func TestProxyFailedStartLetsGo(t *testing.T) {
	testEnv(t)
	keepDumpable(t)
	preparedVault(t, policyBody)
	term := &fakeTerminal{hidden: [][]byte{[]byte("not-the-passphrase")}}
	a, _, _ := newTestApp(term)
	if _, err := a.startProxy(term, policyAt(t, policyBody), 0); err == nil {
		t.Fatal("started with the wrong passphrase")
	}
	holdRunDir(t)
}

// The lock is held while saving, and let go after, also on error.
func TestWithProxyClosed(t *testing.T) {
	testEnv(t)
	path, err := runFilePath()
	if err != nil {
		t.Fatal(err)
	}
	failed := errors.New("save failed")
	for _, want := range []error{nil, failed} {
		saved := false
		err := withProxyClosed(func() error {
			saved = true
			if _, err := lockRunDir(filepath.Dir(path)); !errors.Is(err, ErrVaultBusy) {
				t.Errorf("lock while saving: %v, want %v", err, ErrVaultBusy)
			}
			return want
		})
		if !saved || !errors.Is(err, want) || (err == nil) != (want == nil) {
			t.Errorf("saved = %v, err = %v, want %v", saved, err, want)
		}
		holdRunDir(t)()
	}
}
