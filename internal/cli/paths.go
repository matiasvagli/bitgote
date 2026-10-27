package cli

import (
	"fmt"
	"os"
	"path/filepath"
)

// stateDir is $XDG_STATE_HOME/bitgote, usually ~/.local/state/bitgote. Like
// the XDG spec says, a relative XDG_STATE_HOME is ignored.
func stateDir() (string, error) {
	if dir := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, "bitgote"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find home dir: %w", err)
	}
	// The state would land wherever the process happens to be.
	if !filepath.IsAbs(home) {
		return "", ErrRelativeHome
	}
	return filepath.Join(home, ".local", "state", "bitgote"), nil
}

// auditPath is audit.jsonl in the state dir.
func auditPath() (string, error) {
	dir, err := stateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "audit.jsonl"), nil
}

// runFilePath is $XDG_RUNTIME_DIR/bitgote/proxy.json, where the proxy leaves
// its address and token. There is no fallback to /tmp: it is shared with
// every other user, so without a private runtime dir the command fails.
func runFilePath() (string, error) {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if !filepath.IsAbs(dir) {
		return "", ErrNoRuntimeDir
	}
	return filepath.Join(dir, "bitgote", "proxy.json"), nil
}
