package isolate

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

const (
	// AgentUser runs the agent. It has no password and no sudo.
	AgentUser = "bitgote-agent"
	// ShareDir holds the public files run hands to the agent: the system
	// roots and the CA certificate, never a key.
	ShareDir = "/var/lib/bitgote"
	// DefaultPort is where the proxy listens. The firewall names one port, so
	// proxy and setup have to agree on it.
	DefaultPort = 47474
	// SudoPath is absolute: the lookup in $PATH is not trusted.
	SudoPath = "/usr/bin/sudo"

	nftFile = "/etc/bitgote.nft"
	// unitName loads nftFile at boot. It is our own unit: the distribution's
	// nftables.conf is not ours to edit.
	unitName = "bitgote-nft.service"
	unitFile = "/etc/systemd/system/" + unitName

	sudoersFile = "/etc/sudoers.d/bitgote"
	// sudoersStage is where the file is checked before it takes its place. sudo
	// skips the files of sudoers.d with a dot in their name, so a stage left
	// behind by a failure is never read as policy.
	sudoersStage = "/etc/sudoers.d/.bitgote.new"
)

// userName is what a Linux user name looks like here. It is narrow on purpose:
// the name ends up in a shell, in a sudoers file and in a firewall rule.
var userName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Config is what the plan is made for.
type Config struct {
	Human      Account
	Port       int
	Workspaces []string // absolute, clean paths the agent may work in
	// Protected are the directories of the vault and of the state, with their
	// links followed. A workspace may not contain one, be one or be inside one:
	// the ACLs would reach them.
	Protected []string
}

type StepID string

const (
	StepUser      StepID = "user"
	StepHome      StepID = "home"
	StepShareDir  StepID = "sharedir"
	StepFirewall  StepID = "firewall"
	StepSudoers   StepID = "sudoers"
	StepWorkspace StepID = "workspace"
	StepStop      StepID = "stop" // undo only: what the agent has running
)

// Step is one thing the human runs. bitgote only prints it.
type Step struct {
	ID      StepID
	Subject string // the workspace, for StepWorkspace
	Lines   []string
}

// Plan returns the commands that set up the isolation, in the order to run
// them: the firewall rule names the user, so the user comes first.
func Plan(cfg Config) ([]Step, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	name := cfg.Human.Name
	steps := []Step{
		{ID: StepUser, Lines: []string{
			"id -u " + AgentUser + " >/dev/null 2>&1 || sudo useradd --create-home --user-group --shell /bin/bash " + AgentUser,
			"sudo passwd --lock " + AgentUser,
			// useradd makes the home with the umask of the distribution, often
			// 0755, and the agent's login lives there.
			`sudo chmod 0700 "$(getent passwd ` + AgentUser + ` | cut -d: -f6)"`,
		}},
		{ID: StepHome, Lines: []string{"chmod o-rwx " + quote(cfg.Human.Home)}},
		{ID: StepShareDir, Lines: []string{"sudo install -d -o " + quote(name) + " -m 0755 " + quote(ShareDir)}},
		{ID: StepFirewall, Lines: firewall(cfg.Port)},
		{ID: StepSudoers, Lines: sudoers(name)},
	}
	for _, ws := range cfg.Workspaces {
		steps = append(steps, Step{ID: StepWorkspace, Subject: ws, Lines: workspace(cfg.Human, ws)})
	}
	return steps, nil
}

// firewall rejects, and does not drop, whatever the agent sends but the
// connection to the proxy: it fails at once, IPv6 included. It is a table of
// its own that a unit of its own loads: it touches nothing of the distribution's
// firewall, and the rules of ufw, docker or firewalld stay as they are.
func firewall(port int) []string {
	who := fmt.Sprintf("meta skuid %q", AgentUser)
	return []string{
		"sudo tee " + nftFile + " >/dev/null <<'EOF'",
		"table inet bitgote",
		"delete table inet bitgote",
		"table inet bitgote {",
		"\tchain output {",
		"\t\ttype filter hook output priority 0; policy accept;",
		fmt.Sprintf("\t\t%s ip daddr 127.0.0.1 tcp dport %d accept", who, port),
		"\t\t" + who + " reject",
		"\t}",
		"}",
		"EOF",
		"sudo tee " + unitFile + " >/dev/null <<'EOF'",
		"[Unit]",
		"Description=BitGoTe: " + AgentUser + " solo habla con el proxy",
		"Wants=network-pre.target",
		// nftables.service may start with "flush ruleset", which wipes our table:
		// ours loads after it, and again whenever it is restarted.
		"After=nftables.service",
		"PartOf=nftables.service",
		"Before=network-pre.target shutdown.target",
		"Conflicts=shutdown.target",
		"DefaultDependencies=no",
		"",
		"[Service]",
		"Type=oneshot",
		"RemainAfterExit=yes",
		"ExecStart=/usr/sbin/nft -f " + nftFile,
		"",
		"[Install]",
		"WantedBy=multi-user.target",
		"EOF",
		"sudo systemctl daemon-reload",
		"sudo systemctl enable " + unitName,
		// Not "enable --now": a unit that stays active is not started again, and
		// the port of an earlier setup would stay loaded.
		"sudo systemctl restart " + unitName,
	}
}

// sudoers lets the human run commands as the agent and nothing else. A typo in
// /etc/sudoers.d can lock the human out of sudo, so the file is checked before
// it takes its place, and checked where only root can write: in a file of the
// human's it could change between the check and the install.
func sudoers(human string) []string {
	return []string{
		"sudo tee " + sudoersStage + " >/dev/null <<'EOF'",
		"Defaults>" + AgentUser + " use_pty",
		"Defaults>" + AgentUser + " env_reset",
		human + " ALL=(" + AgentUser + ") NOPASSWD:SETENV: ALL",
		"EOF",
		"sudo chmod 0440 " + sudoersStage,
		"sudo visudo -cf " + sudoersStage + " && sudo mv " + sudoersStage + " " + sudoersFile +
			" || { sudo rm -f " + sudoersStage + "; false; }",
	}
}

// workspace gives both users access to a directory, the files the agent
// creates in it included. Inside the home, the agent can also walk through
// the directories that lead to it, but not list them.
func workspace(human Account, ws string) []string {
	acl := quote(fmt.Sprintf("u:%s:rwX,u:%s:rwX", AgentUser, human.Name))
	var lines []string
	if Within(human.Home, ws) {
		lines = append(lines, "setfacl -m "+quote("u:"+AgentUser+":--x")+" "+pathTo(human.Home, ws))
	}
	return append(lines,
		"setfacl -R -m "+acl+" "+quote(ws),
		"setfacl -R -d -m "+acl+" "+quote(ws),
	)
}

// pathTo is home and the directories between it and ws, quoted for the shell.
// ws has to be inside home.
func pathTo(home, ws string) string {
	dirs := []string{quote(home)}
	rel, _ := filepath.Rel(home, ws)
	parts := strings.Split(rel, string(filepath.Separator))
	dir := home
	for _, part := range parts[:len(parts)-1] {
		dir = filepath.Join(dir, part)
		dirs = append(dirs, quote(dir))
	}
	return strings.Join(dirs, " ")
}

func (c Config) validate() error {
	if err := c.validateTargets(); err != nil {
		return err
	}
	if c.Port < 1024 || c.Port > 65535 {
		return fmt.Errorf("%w: port %d is not between 1024 and 65535", ErrBadConfig, c.Port)
	}
	return nil
}

// validateTargets checks what ends up in the commands as a name or a path.
func (c Config) validateTargets() error {
	if c.Human.UID == 0 {
		return ErrRunningAsRoot
	}
	if !userName.MatchString(c.Human.Name) || c.Human.Name == AgentUser {
		return fmt.Errorf("%w: bad user name", ErrBadConfig)
	}
	if !plainPath(c.Human.Home) || c.Human.Home == "/" {
		return fmt.Errorf("%w: home is not an absolute, clean path", ErrBadConfig)
	}
	for _, p := range c.Protected {
		if !plainPath(p) {
			return fmt.Errorf("%w: protected path %q is not an absolute, clean path", ErrBadConfig, p)
		}
	}
	for _, ws := range c.Workspaces {
		if err := c.validateWorkspace(ws); err != nil {
			return err
		}
	}
	return nil
}

// validateWorkspace keeps the agent out of what is not a project. The home and
// anything above it are the human's; inside the home, a hidden directory holds
// configuration and credentials (.ssh, .aws, .config/bitgote). The vault and
// the state can be anywhere, so they are named in Protected.
func (c Config) validateWorkspace(ws string) error {
	if !plainPath(ws) {
		return fmt.Errorf("%w: workspace %q is not an absolute, clean path", ErrBadConfig, ws)
	}
	for _, p := range c.Protected {
		if ws == p || Within(p, ws) || Within(ws, p) {
			return fmt.Errorf("%w: workspace %s reaches %s", ErrBadConfig, ws, p)
		}
	}
	home := c.Human.Home
	if ws == home || Within(ws, home) {
		return fmt.Errorf("%w: workspace %s contains the home", ErrBadConfig, ws)
	}
	if Within(home, ws) {
		rel, _ := filepath.Rel(home, ws)
		if strings.HasPrefix(rel, ".") {
			return fmt.Errorf("%w: workspace %s is in a hidden directory of the home", ErrBadConfig, ws)
		}
	}
	return nil
}

// plainPath is an absolute path in its clean form, with nothing a terminal
// would act on or would draw differently: control characters, and the format
// ones (U+202E reverses the text that follows it, U+200B is invisible).
func plainPath(p string) bool {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return false
	}
	return !strings.ContainsFunc(p, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	})
}

// Within reports whether path is inside dir, and not dir itself.
func Within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	if err != nil || rel == "." || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// Quote wraps s for a POSIX shell, for the commands cli prints around a plan.
func Quote(s string) string { return quote(s) }

// quote wraps s for a POSIX shell.
func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
