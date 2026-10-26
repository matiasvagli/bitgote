package isolate

import (
	"errors"
	"path"
	"regexp"
	"strings"
	"testing"
)

func testConfig() Config {
	return Config{Human: Account{Name: "matias", UID: 1000, Home: testHome}, Port: 47474}
}

// lines is what a step prints, one per line.
func lines(t *testing.T, steps []Step, id StepID) string {
	t.Helper()
	for _, s := range steps {
		if s.ID == id {
			return strings.Join(s.Lines, "\n")
		}
	}
	t.Fatalf("no step %q in the plan", id)
	return ""
}

func TestPlanSteps(t *testing.T) {
	steps, err := Plan(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	var got []StepID
	for _, s := range steps {
		got = append(got, s.ID)
	}
	want := []StepID{StepUser, StepHome, StepShareDir, StepFirewall, StepSudoers}
	if len(got) != len(want) {
		t.Fatalf("steps = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("steps = %v, want %v: the user has to exist before the firewall names it", got, want)
		}
	}
}

func TestPlanUser(t *testing.T) {
	steps, _ := Plan(testConfig())
	got := lines(t, steps, StepUser)
	for _, want := range []string{
		// Its own group: the agent must not share one with the human.
		"id -u bitgote-agent >/dev/null 2>&1 || sudo useradd --create-home --user-group --shell /bin/bash bitgote-agent",
		"sudo passwd --lock bitgote-agent",
		// useradd makes the home with the umask of the distribution, often 0755:
		// the agent's login lives there.
		`sudo chmod 0700 "$(getent passwd bitgote-agent | cut -d: -f6)"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("user step lacks %q:\n%s", want, got)
		}
	}
}

func TestPlanHomeAndShareDir(t *testing.T) {
	steps, _ := Plan(testConfig())
	if got := lines(t, steps, StepHome); got != "chmod o-rwx '/home/matias'" {
		t.Errorf("home step = %q", got)
	}
	if got := lines(t, steps, StepShareDir); got != "sudo install -d -o 'matias' -m 0755 '/var/lib/bitgote'" {
		t.Errorf("share dir step = %q", got)
	}
}

// The ruleset is exact: the accept is for the proxy's port only and the
// reject after it takes everything else the agent sends, IPv6 included.
func TestPlanFirewall(t *testing.T) {
	ruleset := "table inet bitgote\n" +
		"delete table inet bitgote\n" +
		"table inet bitgote {\n" +
		"\tchain output {\n" +
		"\t\ttype filter hook output priority 0; policy accept;\n" +
		"\t\tmeta skuid \"bitgote-agent\" ip daddr 127.0.0.1 tcp dport 47474 accept\n" +
		"\t\tmeta skuid \"bitgote-agent\" reject\n" +
		"\t}\n" +
		"}\n"

	steps, _ := Plan(testConfig())
	got := lines(t, steps, StepFirewall)
	if !strings.Contains(got, ruleset) {
		t.Errorf("firewall step lacks the exact ruleset:\n%s", got)
	}
	for _, want := range []string{
		"sudo tee /etc/systemd/system/bitgote-nft.service >/dev/null <<'EOF'",
		"ExecStart=/usr/sbin/nft -f /etc/bitgote.nft",
		"Type=oneshot\nRemainAfterExit=yes",
		"Before=network-pre.target",
		// Without it the unit is loaded now and never again: the rule is gone after a reboot.
		"[Install]\nWantedBy=multi-user.target",
		"sudo systemctl daemon-reload",
		"sudo systemctl enable bitgote-nft.service",
		// Not "enable --now": a unit that stays active does nothing the second time,
		// so setup run again with another port would leave the old port loaded.
		"sudo systemctl restart bitgote-nft.service",
		// nftables.service (Debian, Ubuntu) may start with "flush ruleset": when it
		// runs again, our table has to be loaded again after it.
		"After=nftables.service",
		"PartOf=nftables.service",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("firewall step lacks %q:\n%s", want, got)
		}
	}
	// The unit is read again before it is restarted.
	if reload, restart := strings.Index(got, "systemctl daemon-reload"), strings.Index(got, "systemctl restart"); reload < 0 || restart < reload {
		t.Errorf("restart is not after daemon-reload:\n%s", got)
	}
	// The distribution's own file is not ours to edit: on Debian and Ubuntu it
	// starts with "flush ruleset", and on Fedora it is not even the one that loads.
	for _, banned := range []string{"nftables.conf", "systemctl enable nftables", "systemctl restart nftables"} {
		if strings.Contains(got, banned) {
			t.Errorf("firewall step touches the distribution's firewall (%q):\n%s", banned, got)
		}
	}

	t.Run("port", func(t *testing.T) {
		cfg := testConfig()
		cfg.Port = 18000
		steps, _ := Plan(cfg)
		got := lines(t, steps, StepFirewall)
		if !strings.Contains(got, "tcp dport 18000 accept") || strings.Contains(got, "47474") {
			t.Errorf("firewall step does not follow the port:\n%s", got)
		}
	})
}

// A sudoers file with a typo can lock the human out of sudo: it is checked
// before it is installed, and it names one user and one target.
func TestPlanSudoers(t *testing.T) {
	steps, _ := Plan(testConfig())
	got := lines(t, steps, StepSudoers)
	for _, want := range []string{
		"Defaults>bitgote-agent env_reset",
		"Defaults>bitgote-agent use_pty",
		"matias ALL=(bitgote-agent) NOPASSWD:SETENV: ALL",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("sudoers step lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "mktemp") || strings.Contains(got, "$tmp") {
		t.Errorf("sudoers step goes through a file of the human's:\n%s", got)
	}
}

// What visudo checks is what ends up in /etc/sudoers.d, and it is checked where
// only root can write: a file of the human's could be rewritten between the
// check and the install, by the very process this setup is meant to contain.
func TestPlanSudoersInstallsWhatItChecked(t *testing.T) {
	steps, _ := Plan(testConfig())
	got := lines(t, steps, StepSudoers)

	checked := regexp.MustCompile(`visudo -cf (\S+)`).FindStringSubmatch(got)
	moved := regexp.MustCompile(`sudo mv (\S+) (\S+)`).FindStringSubmatch(got)
	if checked == nil || moved == nil {
		t.Fatalf("sudoers step does not check and then move a file:\n%s", got)
	}
	stage, final := checked[1], moved[2]
	if moved[1] != stage {
		t.Errorf("visudo checks %s and mv installs %s", stage, moved[1])
	}
	if !strings.HasPrefix(stage, "/etc/sudoers.d/") || final != "/etc/sudoers.d/bitgote" {
		t.Errorf("stage %s, final %s: both have to be in /etc/sudoers.d", stage, final)
	}
	// sudo skips the files of /etc/sudoers.d that have a dot in their name, so a
	// stage left behind by a failure is never read as policy.
	if !strings.Contains(path.Base(stage), ".") || strings.Contains(path.Base(final), ".") {
		t.Errorf("stage %s has to be skipped by sudo and %s read by it", stage, final)
	}
	for _, want := range []string{
		"sudo tee " + stage + " >/dev/null <<'EOF'",
		"sudo chmod 0440 " + stage,
		// A rejected file leaves nothing behind and the step fails.
		"|| { sudo rm -f " + stage + "; false; }",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("sudoers step lacks %q:\n%s", want, got)
		}
	}
	for _, l := range strings.Split(got, "\n") {
		if strings.Contains(l, "/etc/sudoers.d") && !strings.HasPrefix(l, "sudo ") {
			t.Errorf("a line writes to /etc/sudoers.d without root: %q", l)
		}
	}
}

func TestPlanWorkspaces(t *testing.T) {
	const acl = "'u:bitgote-agent:rwX,u:matias:rwX'"
	tests := []struct {
		name string
		path string
		want string
	}{
		{"outside the home", "/srv/proj",
			"setfacl -R -m " + acl + " '/srv/proj'\n" +
				"setfacl -R -d -m " + acl + " '/srv/proj'"},
		{"in the home", "/home/matias/work/proj",
			"setfacl -m 'u:bitgote-agent:--x' '/home/matias' '/home/matias/work'\n" +
				"setfacl -R -m " + acl + " '/home/matias/work/proj'\n" +
				"setfacl -R -d -m " + acl + " '/home/matias/work/proj'"},
		{"child of the home", "/home/matias/proj",
			"setfacl -m 'u:bitgote-agent:--x' '/home/matias'\n" +
				"setfacl -R -m " + acl + " '/home/matias/proj'\n" +
				"setfacl -R -d -m " + acl + " '/home/matias/proj'"},
		{"quotes", "/srv/it's here",
			"setfacl -R -m " + acl + ` '/srv/it'\''s here'` + "\n" +
				"setfacl -R -d -m " + acl + ` '/srv/it'\''s here'`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Workspaces = []string{tt.path}
			steps, err := Plan(cfg)
			if err != nil {
				t.Fatal(err)
			}
			last := steps[len(steps)-1]
			if last.ID != StepWorkspace || last.Subject != tt.path {
				t.Fatalf("last step = %+v, want the workspace %s", last, tt.path)
			}
			if got := strings.Join(last.Lines, "\n"); got != tt.want {
				t.Errorf("lines =\n%s\nwant\n%s", got, tt.want)
			}
		})
	}

	t.Run("one step each, in order", func(t *testing.T) {
		cfg := testConfig()
		cfg.Workspaces = []string{"/srv/a", "/srv/b"}
		steps, _ := Plan(cfg)
		n := len(steps)
		if steps[n-2].Subject != "/srv/a" || steps[n-1].Subject != "/srv/b" {
			t.Errorf("workspace steps = %q, %q", steps[n-2].Subject, steps[n-1].Subject)
		}
	})
}

func TestPlanRejects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(c *Config)
		want   error
	}{
		{"running as root", func(c *Config) { c.Human.UID = 0 }, ErrRunningAsRoot},

		{"empty name", func(c *Config) { c.Human.Name = "" }, ErrBadConfig},
		{"upper case name", func(c *Config) { c.Human.Name = "Root" }, ErrBadConfig},
		{"name with a space", func(c *Config) { c.Human.Name = "a b" }, ErrBadConfig},
		{"name with shell syntax", func(c *Config) { c.Human.Name = "x;id" }, ErrBadConfig},
		{"name with a dollar", func(c *Config) { c.Human.Name = "ro$ot" }, ErrBadConfig},
		{"name that is an option", func(c *Config) { c.Human.Name = "-x" }, ErrBadConfig},
		{"name with a newline", func(c *Config) { c.Human.Name = "a\nALL ALL=(ALL) NOPASSWD: ALL" }, ErrBadConfig},
		{"name too long", func(c *Config) { c.Human.Name = strings.Repeat("a", 33) }, ErrBadConfig},
		{"human is the agent", func(c *Config) { c.Human.Name = AgentUser }, ErrBadConfig},

		{"relative home", func(c *Config) { c.Human.Home = "home/matias" }, ErrBadConfig},
		{"root home", func(c *Config) { c.Human.Home = "/" }, ErrBadConfig},
		{"home not clean", func(c *Config) { c.Human.Home = "/home/../etc" }, ErrBadConfig},
		{"home with a newline", func(c *Config) { c.Human.Home = "/home/m\nx" }, ErrBadConfig},

		{"port 0", func(c *Config) { c.Port = 0 }, ErrBadConfig},
		{"negative port", func(c *Config) { c.Port = -1 }, ErrBadConfig},
		{"privileged port", func(c *Config) { c.Port = 1023 }, ErrBadConfig},
		{"port out of range", func(c *Config) { c.Port = 65536 }, ErrBadConfig},

		{"relative workspace", func(c *Config) { c.Workspaces = []string{"proj"} }, ErrBadConfig},
		{"root as workspace", func(c *Config) { c.Workspaces = []string{"/"} }, ErrBadConfig},
		{"the home as workspace", func(c *Config) { c.Workspaces = []string{testHome} }, ErrBadConfig},
		{"parent of the home as workspace", func(c *Config) { c.Workspaces = []string{"/home"} }, ErrBadConfig},
		{"vault dir as workspace", func(c *Config) { c.Workspaces = []string{"/home/matias/.config/bitgote"} }, ErrBadConfig},
		{"config dir as workspace", func(c *Config) { c.Workspaces = []string{"/home/matias/.config"} }, ErrBadConfig},
		{"ssh dir as workspace", func(c *Config) { c.Workspaces = []string{"/home/matias/.ssh"} }, ErrBadConfig},
		{"inside a hidden dir of the home", func(c *Config) { c.Workspaces = []string{"/home/matias/.aws/x"} }, ErrBadConfig},
		{"workspace not clean", func(c *Config) { c.Workspaces = []string{"/srv/../etc"} }, ErrBadConfig},
		{"workspace with escape codes", func(c *Config) { c.Workspaces = []string{"/srv/\x1b[31mx"} }, ErrBadConfig},
		{"workspace with a newline", func(c *Config) { c.Workspaces = []string{"/srv/a\nb"} }, ErrBadConfig},
		// U+202E reverses what follows: the printed command would read differently.
		{"workspace with a bidi override", func(c *Config) { c.Workspaces = []string{"/srv/\u202eevil"} }, ErrBadConfig},
		{"workspace with a zero width space", func(c *Config) { c.Workspaces = []string{"/srv/a\u200bb"} }, ErrBadConfig},

		// The vault and the state can be outside the home (XDG_CONFIG_HOME,
		// XDG_STATE_HOME): the hidden-directory rule does not see them, and the ACLs
		// would hand the agent the vault.
		{"workspace is the vault dir", func(c *Config) { protect(c, "/srv/m/cfg/bitgote") }, ErrBadConfig},
		{"workspace inside the vault dir", func(c *Config) { protect(c, "/srv/m/cfg/bitgote/x") }, ErrBadConfig},
		{"workspace contains the vault dir", func(c *Config) { protect(c, "/srv/m") }, ErrBadConfig},
		{"workspace is the state dir", func(c *Config) { protect(c, "/srv/m/state/bitgote") }, ErrBadConfig},
		{"workspace contains the state dir", func(c *Config) { protect(c, "/srv/m/state") }, ErrBadConfig},
		{"relative protected path", func(c *Config) { c.Protected = []string{"cfg/bitgote"} }, ErrBadConfig},
		{"protected path not clean", func(c *Config) { c.Protected = []string{"/srv/../etc"} }, ErrBadConfig},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			tt.mutate(&cfg)
			steps, err := Plan(cfg)
			if !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
			if steps != nil {
				t.Errorf("Plan returned steps with its error: %v", steps)
			}
		})
	}
}

// protect sets the vault dir and the state dir of an owner who keeps them
// outside the home, and asks for ws as the workspace.
func protect(c *Config, ws string) {
	c.Protected = []string{"/srv/m/cfg/bitgote", "/srv/m/state/bitgote"}
	c.Workspaces = []string{ws}
}

// A neighbour is not the protected directory, even if its name starts the same.
func TestPlanProtectedLetsOtherWorkspacesThrough(t *testing.T) {
	cfg := testConfig()
	cfg.Protected = []string{"/srv/m/cfg/bitgote", "/srv/m/state/bitgote"}
	cfg.Workspaces = []string{"/srv/m/proj", "/srv/m/cfg/bitgote-notes"}
	if _, err := Plan(cfg); err != nil {
		t.Errorf("Plan: %v", err)
	}
}

func TestWithin(t *testing.T) {
	tests := []struct {
		dir, path string
		want      bool
	}{
		{"/home/matias", "/home/matias/x", true},
		{"/home/matias", "/home/matias/x/y", true},
		{"/home/matias", "/home/matias", false},
		{"/home/matias", "/home/matiasx", false},
		{"/home/matias", "/home", false},
		{"/home/matias", "/srv", false},
		{"/", "/srv", true},
	}
	for _, tt := range tests {
		if got := Within(tt.dir, tt.path); got != tt.want {
			t.Errorf("Within(%q, %q) = %v, want %v", tt.dir, tt.path, got, tt.want)
		}
	}
}

func TestTIOCSTIAllowed(t *testing.T) {
	tests := []struct {
		name    string
		content string
		err     error
		want    bool
	}{
		{"off", "0\n", nil, false},
		{"on", "1\n", nil, true},
		{"empty", "", nil, true},
		{"unknown value", "2\n", nil, true},
		// Kernels before 6.2 have no sysctl, and TIOCSTI always works there.
		{"no sysctl", "", errors.New("not exist"), true},
	}
	for _, tt := range tests {
		if got := TIOCSTIAllowed([]byte(tt.content), tt.err); got != tt.want {
			t.Errorf("%s: TIOCSTIAllowed = %v, want %v", tt.name, got, tt.want)
		}
	}
}
