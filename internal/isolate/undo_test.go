package isolate

import (
	"errors"
	"strings"
	"testing"
)

func TestUndoSteps(t *testing.T) {
	cfg := testConfig()
	cfg.Workspaces = []string{"/srv/a", "/srv/b"}
	steps, err := UndoPlan(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range steps {
		got = append(got, string(s.ID)+":"+s.Subject)
	}
	// sudoers first: nobody launches the agent again. The workspaces before the
	// user: setfacl and find name it, and fail once it is gone. The firewall
	// last: whatever of the agent's still runs has no way out until the user is
	// gone.
	want := []string{"sudoers:", "stop:", "workspace:/srv/a", "workspace:/srv/b", "sharedir:", "user:", "firewall:"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("steps = %v, want %v", got, want)
	}
}

func TestUndoWorkspaces(t *testing.T) {
	const guard = "if id -u bitgote-agent >/dev/null 2>&1; then"
	tests := []struct {
		name string
		path string
		want string
	}{
		{"outside the home", "/srv/proj", guard + "\n" +
			"\tsudo find '/srv/proj' -xdev -user bitgote-agent -execdir chown -h 'matias': {} +\n" +
			"\tsetfacl -R -x 'u:bitgote-agent,u:matias' '/srv/proj'\n" +
			"fi\n" +
			"setfacl -R -k '/srv/proj'"},
		{"in the home", "/home/matias/work/proj", guard + "\n" +
			"\tsudo find '/home/matias/work/proj' -xdev -user bitgote-agent -execdir chown -h 'matias': {} +\n" +
			"\tsetfacl -R -x 'u:bitgote-agent,u:matias' '/home/matias/work/proj'\n" +
			"\tsetfacl -x 'u:bitgote-agent' '/home/matias' '/home/matias/work'\n" +
			"fi\n" +
			"setfacl -R -k '/home/matias/work/proj'"},
		{"quotes", "/srv/it's here", guard + "\n" +
			`	sudo find '/srv/it'\''s here' -xdev -user bitgote-agent -execdir chown -h 'matias': {} +` + "\n" +
			`	setfacl -R -x 'u:bitgote-agent,u:matias' '/srv/it'\''s here'` + "\n" +
			"fi\n" +
			`setfacl -R -k '/srv/it'\''s here'`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Workspaces = []string{tt.path}
			steps, err := UndoPlan(cfg)
			if err != nil {
				t.Fatal(err)
			}
			var ws *Step
			for i := range steps {
				if steps[i].ID == StepWorkspace {
					ws = &steps[i]
				}
			}
			if ws == nil || ws.Subject != tt.path {
				t.Fatalf("no workspace step for %s in %+v", tt.path, steps)
			}
			if got := strings.Join(ws.Lines, "\n"); got != tt.want {
				t.Errorf("lines =\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

// The agent wrote in the workspace: a link of its own to /etc/shadow would hand
// the file to the human if chown followed it, and so would one into another
// file system. With -exec, chown gets the whole path and resolves the
// directories in it again: one the agent swaps for a link to /etc between find
// and chown takes it there. -execdir runs in the directory find already holds.
func TestUndoChownStaysInTheWorkspace(t *testing.T) {
	cfg := testConfig()
	cfg.Workspaces = []string{"/srv/proj"}
	steps, err := UndoPlan(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got := lines(t, steps, StepWorkspace)
	for _, want := range []string{" -execdir chown -h ", " -xdev "} {
		if !strings.Contains(got, want) {
			t.Errorf("workspace step lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, " -exec ") || strings.Contains(got, "chown -R") || strings.Contains(got, " -L") {
		t.Errorf("workspace step follows links:\n%s", got)
	}
}

func TestUndoStopsTheAgentBeforeAnythingElse(t *testing.T) {
	steps, err := UndoPlan(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if got := lines(t, steps, StepSudoers); got != "sudo rm -f /etc/sudoers.d/bitgote /etc/sudoers.d/.bitgote.new" {
		t.Errorf("sudoers step = %q", got)
	}
	// The account expires first, so cron and at start nothing new as the agent
	// while the workspaces are handed back; then it is killed until nothing is
	// left, because one pass misses what forks during it. pkill fails when
	// nothing runs, and that ends the loop.
	want := "if id -u bitgote-agent >/dev/null 2>&1; then\n" +
		"\tsudo usermod --expiredate 1 bitgote-agent\n" +
		"\tsudo crontab -r -u bitgote-agent 2>/dev/null || true\n" +
		"fi\n" +
		"while sudo pkill -KILL -u bitgote-agent; do sleep 1; done"
	if got := lines(t, steps, StepStop); got != want {
		t.Errorf("stop step =\n%s\nwant\n%s", got, want)
	}
}

func TestUndoFirewall(t *testing.T) {
	steps, err := UndoPlan(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	got := lines(t, steps, StepFirewall)
	// Stopping a oneshot unit runs nothing: the table has to be deleted by hand.
	want := strings.Join([]string{
		"if [ -e /etc/systemd/system/bitgote-nft.service ]; then sudo systemctl disable --now bitgote-nft.service; fi",
		"sudo rm -f /etc/systemd/system/bitgote-nft.service /etc/bitgote.nft",
		"sudo systemctl daemon-reload",
		"if sudo nft list table inet bitgote >/dev/null 2>&1; then sudo nft delete table inet bitgote; fi",
	}, "\n")
	if got != want {
		t.Errorf("firewall step =\n%s\nwant\n%s", got, want)
	}
}

func TestUndoShareDirAndUser(t *testing.T) {
	steps, err := UndoPlan(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if got := lines(t, steps, StepShareDir); got != "sudo rm -rf -- /var/lib/bitgote" {
		t.Errorf("share dir step = %q", got)
	}
	want := "if id -u bitgote-agent >/dev/null 2>&1; then sudo userdel --remove bitgote-agent; fi\n" +
		"if getent group bitgote-agent >/dev/null; then sudo groupdel bitgote-agent; fi"
	if got := lines(t, steps, StepUser); got != want {
		t.Errorf("user step =\n%s\nwant\n%s", got, want)
	}
}

// Nothing the undo prints touches the home's mode, the vault or the state:
// those are the human's to decide.
func TestUndoLeavesTheHumansFilesAlone(t *testing.T) {
	cfg := testConfig()
	cfg.Workspaces = []string{"/srv/proj"}
	steps, err := UndoPlan(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		for _, l := range s.Lines {
			if strings.Contains(l, "chmod") || strings.Contains(l, ".config") || strings.Contains(l, ".local") {
				t.Errorf("step %s touches the human's files: %s", s.ID, l)
			}
		}
	}
}

// The port plays no part in undoing; the rest is checked as in Plan, because
// the workspaces end up under sudo find and setfacl.
func TestUndoRejects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(c *Config)
		want   error
	}{
		{"running as root", func(c *Config) { c.Human.UID = 0 }, ErrRunningAsRoot},
		{"name with shell syntax", func(c *Config) { c.Human.Name = "x;id" }, ErrBadConfig},
		{"the agent as human", func(c *Config) { c.Human.Name = AgentUser }, ErrBadConfig},
		{"home is the root", func(c *Config) { c.Human.Home = "/" }, ErrBadConfig},
		{"workspace is the root", func(c *Config) { c.Workspaces = []string{"/"} }, ErrBadConfig},
		{"workspace is the home", func(c *Config) { c.Workspaces = []string{testHome} }, ErrBadConfig},
		{"workspace in a hidden dir", func(c *Config) { c.Workspaces = []string{testHome + "/.ssh"} }, ErrBadConfig},
		{"relative workspace", func(c *Config) { c.Workspaces = []string{"proj"} }, ErrBadConfig},
		{"workspace reaches the vault", func(c *Config) {
			c.Protected = []string{"/srv/proj/.config/bitgote"}
			c.Workspaces = []string{"/srv/proj"}
		}, ErrBadConfig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			tt.mutate(&cfg)
			if _, err := UndoPlan(cfg); !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
		})
	}
	t.Run("any port", func(t *testing.T) {
		cfg := testConfig()
		cfg.Port = 0
		if _, err := UndoPlan(cfg); err != nil {
			t.Errorf("err = %v, want none", err)
		}
	})
}
