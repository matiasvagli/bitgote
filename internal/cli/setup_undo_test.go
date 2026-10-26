package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetupUndoPrintsTheUndo(t *testing.T) {
	a, _, out := setupApp(t)
	ws := workspaceOutside(t)
	if err := runSetup(a, []string{"--undo", "--workspace", ws}); err != nil {
		t.Fatalf("setup --undo: %v", err)
	}
	text := out.String()
	for _, want := range []string{
		"set -e", "rm -f /etc/sudoers.d/bitgote", "usermod --expiredate 1", "pkill -KILL", "-execdir chown -h", "setfacl -R -k", ws,
		"nft delete table inet bitgote", "rm -rf -- /var/lib/bitgote", "userdel --remove",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("undo output lacks %q:\n%s", want, text)
		}
	}
	for _, unwanted := range []string{"useradd", "visudo", "setfacl -R -m", " -exec "} {
		if strings.Contains(text, unwanted) {
			t.Errorf("undo output sets up again (%q):\n%s", unwanted, text)
		}
	}
}

// The vault, the state and the mode of the home stay as they are: the lines
// that would change them are only comments, for the human to decide.
func TestSetupUndoKeepsTheVault(t *testing.T) {
	a, home, out := setupApp(t)
	if err := runSetup(a, []string{"--undo", "--workspace", workspaceOutside(t)}); err != nil {
		t.Fatal(err)
	}
	protected, err := protectedDirs()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, l := range strings.Split(out.String(), "\n") {
		for _, p := range append(protected, home, "/usr/local/bin/bitgote") {
			if strings.Contains(l, p) {
				seen[p] = true
				if !strings.HasPrefix(l, "#") {
					t.Errorf("undo runs a command on %s: %s", p, l)
				}
			}
		}
	}
	for _, p := range append(protected, home) {
		if !seen[p] {
			t.Errorf("undo does not say what to do with %s:\n%s", p, out)
		}
	}
	if !strings.Contains(out.String(), "make uninstall") {
		t.Errorf("undo does not say how to remove the binary:\n%s", out)
	}
}

// Without the workspaces their ACLs stay, and the agent's files keep a UID that
// the next user created gets.
func TestSetupUndoWithoutWorkspaces(t *testing.T) {
	a, _, out := setupApp(t)
	if err := runSetup(a, []string{"--undo"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "ATENCIÓN: no diste --workspace") {
		t.Errorf("no warning about the missing workspaces:\n%s", out)
	}
	a, _, out = setupApp(t)
	if err := runSetup(a, []string{"--undo", "--workspace", workspaceOutside(t)}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "no diste --workspace") {
		t.Errorf("warning about workspaces that were given:\n%s", out)
	}
}

// The port plays no part in undoing.
func TestSetupUndoIgnoresThePort(t *testing.T) {
	a, _, _ := setupApp(t)
	if err := runSetup(a, []string{"--undo", "--port", "80"}); err != nil {
		t.Errorf("setup --undo --port 80: %v", err)
	}
}

// setfacl runs as the human and stops at a file of someone else's, docker's or
// root's: the human has to know how to find them.
func TestSetupUndoSaysWhatToDoWhenSetfaclFails(t *testing.T) {
	a, _, out := setupApp(t)
	ws := workspaceOutside(t)
	if err := runSetup(a, []string{"--undo", "--workspace", ws}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "#   sudo find '"+ws+"' -xdev ! -user ") {
		t.Errorf("undo does not say how to find what setfacl stops at:\n%s", out)
	}
}

func TestSetupUndoRefusesWhatIsNotAProject(t *testing.T) {
	a, home, _ := setupApp(t)
	if err := runSetup(a, []string{"--undo", "--workspace", home}); err == nil {
		t.Error("undo accepted the home as a workspace: sudo find would chown in it")
	}
}

func TestSetupUndoPrintsAScriptTheShellParses(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	a, home, out := setupApp(t)
	inHome := filepath.Join(home, "it's here")
	if err := os.Mkdir(inHome, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := runSetup(a, []string{"--undo", "--workspace", inHome, "--workspace", workspaceOutside(t)}); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, "-n")
	cmd.Stdin = strings.NewReader(out.String())
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("sh -n: %v\n%s\n%s", err, msg, out)
	}
}

// setup warns about what isolation does not cover: an agent that runs as the
// human, without bitgote run, can do whatever the human can.
func TestSetupWarnsAboutAgentsOutsideRun(t *testing.T) {
	a, _, out := setupApp(t)
	if err := runSetup(a, nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"sin bitgote run", "passphrase", "vault.age", "sin pasar por el proxy"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("setup output lacks %q:\n%s", want, out)
		}
	}
}
