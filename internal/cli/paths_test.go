package cli

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestAuditPath(t *testing.T) {
	tests := []struct {
		name  string
		state string // XDG_STATE_HOME
		want  func(home string) string
	}{
		{"from XDG_STATE_HOME", "state", func(h string) string { return filepath.Join(h, "state", "bitgote", "audit.jsonl") }},
		{"unset falls back to ~/.local/state", "", func(h string) string { return filepath.Join(h, ".local", "state", "bitgote", "audit.jsonl") }},
		{"relative is ignored", "relative/dir", func(h string) string { return filepath.Join(h, ".local", "state", "bitgote", "audit.jsonl") }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			home := testEnv(t)
			state := tc.state
			if state == "state" {
				state = filepath.Join(home, "state")
			}
			t.Setenv("XDG_STATE_HOME", state)
			got, err := auditPath()
			if err != nil {
				t.Fatalf("auditPath: %v", err)
			}
			if want := tc.want(home); got != want {
				t.Errorf("auditPath = %q, want %q", got, want)
			}
		})
	}
}

func TestRunFilePath(t *testing.T) {
	home := testEnv(t)
	got, err := runFilePath()
	if err != nil {
		t.Fatalf("runFilePath: %v", err)
	}
	if want := filepath.Join(home, "run", "bitgote", "proxy.json"); got != want {
		t.Errorf("runFilePath = %q, want %q", got, want)
	}
}

// Without a private runtime dir there is nowhere safe to leave the proxy's
// token: /tmp is shared with every other user.
func TestRunFilePathFailsClosed(t *testing.T) {
	for _, dir := range []string{"", "relative/run"} {
		t.Run("XDG_RUNTIME_DIR="+dir, func(t *testing.T) {
			testEnv(t)
			t.Setenv("XDG_RUNTIME_DIR", dir)
			if _, err := runFilePath(); !errors.Is(err, ErrNoRuntimeDir) {
				t.Errorf("error = %v, want ErrNoRuntimeDir", err)
			}
		})
	}
}

// A relative HOME would put the audit log in the current directory.
func TestAuditPathRelativeHome(t *testing.T) {
	testEnv(t)
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("HOME", "relative/home")
	if got, err := auditPath(); !errors.Is(err, ErrRelativeHome) {
		t.Errorf("auditPath = %q, %v; want ErrRelativeHome", got, err)
	}
}
