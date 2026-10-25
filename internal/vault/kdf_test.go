//go:build !bitgote_fastkdf

package vault

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// defaultWorkFactor is what the package starts with, before TestMain lowers
// it. With the bitgote_fastkdf tag this file is not built, so it can't read
// the tag's value by mistake.
var defaultWorkFactor = scryptWorkFactor

// Nothing else looks at the factor real vaults are written with: the tests
// lower it. make test-kdf runs this one without the tag.
func TestDefaultWorkFactor(t *testing.T) {
	if defaultWorkFactor != 18 {
		t.Errorf("default scrypt work factor = %d, want 18", defaultWorkFactor)
	}
	if maxScryptWorkFactor < defaultWorkFactor {
		t.Errorf("Open's cap %d is below the default %d", maxScryptWorkFactor, defaultWorkFactor)
	}
}

// A binary built with bitgote_fastkdf has to refuse to start: the tag
// weakens the key derivation, and it is only for tests.
func TestFastKDFRefusesToRunOutsideTests(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go in PATH")
	}
	bin := filepath.Join(t.TempDir(), "bitgote")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if out, err := exec.CommandContext(ctx, goBin, "build", "-tags", "bitgote_fastkdf", "-o", bin, "../../cmd/bitgote").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	// It dies before main, but the real vault is never in reach anyway.
	home := t.TempDir()
	cmd := exec.CommandContext(ctx, bin, "version")
	cmd.Env = []string{"HOME=" + home, "XDG_CONFIG_HOME=" + home, "XDG_STATE_HOME=" + home, "PATH=" + os.Getenv("PATH")}
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("a binary built with bitgote_fastkdf ran:\n%s", out)
	}
	if !strings.Contains(string(out), "bitgote_fastkdf") {
		t.Errorf("output doesn't say why:\n%s", out)
	}
}
