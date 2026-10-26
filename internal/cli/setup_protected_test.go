package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/matiasvagli/bitgote/internal/isolate"
	"github.com/matiasvagli/bitgote/internal/vault"
)

// The vault and the state can live outside the home (XDG_CONFIG_HOME,
// XDG_STATE_HOME), where the hidden-directory rule does not see them. A
// workspace that holds them, is them or is inside them would hand the agent
// their ACLs.
func TestSetupRefusesAWorkspaceThatReachesTheVaultOrTheState(t *testing.T) {
	file := map[string]func() (string, error){
		"XDG_CONFIG_HOME": vault.DefaultPath,
		"XDG_STATE_HOME":  auditPath,
	}
	for env, path := range file {
		for _, reach := range []string{"holds", "is", "is inside"} {
			t.Run(env+" "+reach, func(t *testing.T) {
				a, _, _ := setupApp(t)
				base := workspaceOutside(t)
				ws := base
				if reach == "holds" {
					t.Setenv(env, filepath.Join(base, "cfg"))
				} else {
					t.Setenv(env, base)
					p, err := path()
					if err != nil {
						t.Fatal(err)
					}
					ws = filepath.Dir(p)
					if reach == "is inside" {
						ws = filepath.Join(ws, "proj")
					}
					if err := os.MkdirAll(ws, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				if err := runSetup(a, []string{"--workspace", ws}); !errors.Is(err, isolate.ErrBadConfig) {
					t.Errorf("err = %v, want ErrBadConfig", err)
				}
			})
		}
	}
}

// If it cannot tell where the vault or the state is, setup prints no plan: the
// protection would be missing and nobody would know.
func TestSetupFailsClosedWhenItCannotResolveTheVaultOrTheState(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads any directory")
	}
	for _, env := range []string{"XDG_CONFIG_HOME", "XDG_STATE_HOME"} {
		t.Run(env, func(t *testing.T) {
			a, _, out := setupApp(t)
			closed := filepath.Join(workspaceOutside(t), "closed")
			if err := os.Mkdir(closed, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(closed, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(closed, 0o700) })
			t.Setenv(env, closed)

			if err := runSetup(a, []string{"--workspace", workspaceOutside(t)}); err == nil {
				t.Error("setup went on without knowing where the vault and the state are")
			}
			if out.Len() != 0 {
				t.Errorf("setup printed a plan:\n%s", out)
			}
		})
	}
}

// Before init the directory of the vault is not there, and a link on the way to
// it can lead into the workspace.
func TestSetupFollowsLinksToTheVaultDir(t *testing.T) {
	a, _, _ := setupApp(t)
	ws := workspaceOutside(t)
	link := filepath.Join(t.TempDir(), "cfg")
	if err := os.Symlink(ws, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", link)
	if err := runSetup(a, []string{"--workspace", ws}); !errors.Is(err, isolate.ErrBadConfig) {
		t.Errorf("err = %v, want ErrBadConfig", err)
	}
}

func TestResolveAhead(t *testing.T) {
	real := workspaceOutside(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, path, want string
	}{
		{"exists", real, real},
		{"through a link", link, real},
		{"does not exist", filepath.Join(real, "a", "b"), filepath.Join(real, "a", "b")},
		{"does not exist, behind a link", filepath.Join(link, "a", "b"), filepath.Join(real, "a", "b")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveAhead(tt.path)
			if err != nil || got != tt.want {
				t.Errorf("resolveAhead(%s) = %q, %v, want %q", tt.path, got, err, tt.want)
			}
		})
	}
}

// Only a path that is not there yet is kept as it is. Any other error says
// nothing about where the path leads, and the check that needs it fails closed.
func TestResolveAheadReturnsOtherErrors(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads any directory")
	}
	closed := filepath.Join(workspaceOutside(t), "closed")
	if err := os.Mkdir(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(closed, 0o700) })

	if got, err := resolveAhead(filepath.Join(closed, "x")); !errors.Is(err, os.ErrPermission) {
		t.Errorf("resolveAhead = %q, %v, want a permission error", got, err)
	}
}
