package cli

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A running proxy applies the policy it read at start and never rereads the
// seal: sealing another one now would leave the vault approving a policy that
// is not in force. approve refuses, like every other command that changes the
// vault, even when the policy is already sealed.
func TestPolicyApproveRefusedWhileProxyRuns(t *testing.T) {
	t.Run("proxy open", func(t *testing.T) {
		testEnv(t)
		vpath := testVault(t)
		startFakeProxy(t)
		before, err := os.ReadFile(vpath)
		if err != nil {
			t.Fatal(err)
		}
		term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{true}}
		a, stdout, _ := newTestApp(term)
		if err := runPolicyApprove(a, []string{policyAt(t, policyBody)}); !errors.Is(err, ErrProxyOpen) {
			t.Fatalf("err = %v, want %v", err, ErrProxyOpen)
		}
		// Before the passphrase: nothing to type for nothing.
		if len(term.asked) != 0 {
			t.Errorf("asked %q, want nothing", term.asked)
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout = %q", stdout)
		}
		after, err := os.ReadFile(vpath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Error("vault file rewritten")
		}
	})
	t.Run("proxy opened meanwhile", func(t *testing.T) {
		testEnv(t)
		vpath := testVault(t)
		term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{true}}
		term.onAsk = func() {
			// The second question is the confirmation: the human is deciding.
			if len(term.asked) == 2 {
				startFakeProxy(t)
			}
		}
		a, _, _ := newTestApp(term)
		if err := runPolicyApprove(a, []string{policyAt(t, policyBody)}); !errors.Is(err, ErrProxyOpen) {
			t.Fatalf("err = %v, want %v", err, ErrProxyOpen)
		}
		// The proxy has to appear on the confirmation, not before: passphrase
		// and confirmation are the only two questions.
		if len(term.asked) != 2 || !strings.Contains(term.asked[1], "zona") {
			t.Errorf("asked = %q, want the passphrase and the confirmation", term.asked)
		}
		if got := sealOf(t, vpath, "zona"); got != "" {
			t.Errorf("seal = %q, want none", got)
		}
	})
	t.Run("already sealed", func(t *testing.T) {
		testEnv(t)
		vpath := testVault(t)
		file := policyAt(t, policyBody)
		p, err := readPolicy(file)
		if err != nil {
			t.Fatal(err)
		}
		setSeal(t, vpath, "zona", p.Fingerprint())
		startFakeProxy(t)
		term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}}
		a, _, _ := newTestApp(term)
		if err := runPolicyApprove(a, []string{file}); !errors.Is(err, ErrProxyOpen) {
			t.Fatalf("err = %v, want %v", err, ErrProxyOpen)
		}
	})
	t.Run("dead proxy's info", func(t *testing.T) {
		// A proxy that died without cleaning up must not block approve.
		testEnv(t)
		vpath := testVault(t)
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
		file := policyAt(t, policyBody)
		p, err := readPolicy(file)
		if err != nil {
			t.Fatal(err)
		}
		term := &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{true}}
		a, _, _ := newTestApp(term)
		if err := runPolicyApprove(a, []string{file}); err != nil {
			t.Fatalf("approve: %v", err)
		}
		if got := sealOf(t, vpath, "zona"); got != p.Fingerprint() {
			t.Errorf("seal = %q, want %q", got, p.Fingerprint())
		}
	})
}
