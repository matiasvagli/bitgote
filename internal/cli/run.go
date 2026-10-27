package cli

import (
	"crypto/x509"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/matiasvagli/bitgote/internal/isolate"
	"github.com/matiasvagli/bitgote/internal/vault"
)

func init() {
	commands = append(commands, command{
		name: "run", args: "-- <comando> [argumentos]", help: "lanza un comando por el proxy; el entorno no lleva secretos",
		run: runRun,
	})
}

// maxBundleLen is far more than any CA bundle.
const maxBundleLen = 8 << 20

// rootFiles are the places the system keeps its CA bundle, in the order
// they are tried. Only fixed paths: an environment variable could point at a
// file the agent can write.
var rootFiles = []string{
	"/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Alpine, Arch
	"/etc/pki/tls/certs/ca-bundle.crt",   // Fedora, RHEL
	"/etc/ssl/ca-bundle.pem",             // openSUSE
	"/etc/ssl/cert.pem",
}

// ExitError is returned by run when the command it launched exits with a
// non-zero code, so that bitgote exits with the same one.
type ExitError struct{ Code int }

func (e ExitError) Error() string { return fmt.Sprintf("command exited with code %d", e.Code) }

func runRun(a *app, args []string) error {
	rest, err := parseFlags("run", args, 1, math.MaxInt, nil)
	if err != nil {
		return err
	}
	// Before anything else: an agent that runs as the human can read the vault
	// and the proxy's token, so without the isolation nothing is launched.
	if err := a.checkIsolation(); err != nil {
		return err
	}
	// An imported .env the agent can read hands it every value in it.
	if err := a.checkImportedFiles(); err != nil {
		return err
	}
	// Without the rule, the agent goes out without the proxy.
	if err := a.checkFirewall(); err != nil {
		return err
	}
	infoPath, err := runFilePath()
	if err != nil {
		return err
	}
	dir := filepath.Dir(infoPath)
	if err := privateDir(dir); err != nil {
		return err
	}
	// Without a proxy that answers, nothing is launched: the command would
	// either fail on its own or, worse, go out without the proxy.
	info, err := readProxyInfo(infoPath)
	if err != nil {
		return err
	}
	if !info.alive() {
		return ErrNoProxy
	}
	ca, err := readCA(info.CA)
	if err != nil {
		return err
	}
	roots, err := systemRoots()
	if err != nil {
		return err
	}
	// The agent is another user: it reads the bundle and the CA from the share
	// dir, not from the private run dir. Neither holds a key.
	bundle, err := writeBundle(a.shareDir, roots, ca)
	if err != nil {
		return err
	}
	defer os.Remove(bundle)
	caCopy, err := writePublic(a.shareDir, "ca-*.pem", ca)
	if err != nil {
		return err
	}
	defer os.Remove(caCopy)

	launch, err := isolate.NewLaunch(isolate.SudoPath, isolate.AgentUser, agentEnv(os.Environ(), info, bundle, caCopy), rest)
	if err != nil {
		return err
	}
	cmd := a.newCmd(launch)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, a.stdout, a.stderr

	// The terminal sends ^C to the command too; bitgote just has to outlive
	// it to remove the bundle. SIGTERM and SIGHUP are only sent to bitgote,
	// so they are passed on.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, os.Interrupt, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	if err := cmd.Start(); err != nil {
		// What failed to start is sudo, not the agent's command.
		return fmt.Errorf("start %s: %w", cmd.Path, err)
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case s := <-sigs:
				if s == syscall.SIGTERM || s == syscall.SIGHUP {
					cmd.Process.Signal(s)
				}
			case <-done:
				return
			}
		}
	}()
	return exitStatus(cmd.Wait())
}

// exitStatus turns how the command ended into an error bitgote can exit
// with: nil for success, ExitError for any other end.
func exitStatus(err error) error {
	if err == nil {
		return nil
	}
	ee, ok := err.(*exec.ExitError)
	if !ok {
		return fmt.Errorf("wait for command: %w", err)
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		// What a shell reports for a command killed by a signal.
		return ExitError{Code: 128 + int(ws.Signal())}
	}
	return ExitError{Code: ee.ExitCode()}
}

// checkIsolation verifies that the agent can run as another user that cannot
// read the human's files. The vault is where it is always looked for.
func (a *app) checkIsolation() error {
	vaultPath, err := vault.DefaultPath()
	if err != nil {
		return err
	}
	_, err = isolate.Check(a.host, isolate.Spec{AgentUser: isolate.AgentUser, VaultPath: vaultPath, ShareDir: a.shareDir})
	return err
}

// sudoCmd starts the agent's command as the agent user. The environment is the
// one of the sudo process: the values never go in argv.
func sudoCmd(l isolate.Launch) *exec.Cmd {
	cmd := exec.Command(l.Argv[0], l.Argv[1:]...)
	cmd.Env = l.Env
	return cmd
}

// terminalVars are the only variables of the human's environment the agent
// gets: they are what a program needs to draw its output. The rest (PATH, HOME,
// tokens, SSH_AUTH_SOCK) is the human's, and the agent is another user.
var terminalVars = []string{"TERM", "COLORTERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ"}

// agentEnv is the whole environment of the agent: a few terminal variables
// from base plus the proxy and the CA. No secret goes through it. ca is the
// public copy of the proxy's CA, which Node adds to its own roots.
func agentEnv(base []string, info proxyInfo, bundle, ca string) []string {
	env := make([]string, 0, len(terminalVars)+12) // 12: the variables set below
	for _, kv := range base {
		if k, _, _ := strings.Cut(kv, "="); slices.Contains(terminalVars, k) {
			env = append(env, kv)
		}
	}
	proxyURL := "http://bitgote:" + info.Token + "@" + info.Addr
	return append(env,
		"HTTPS_PROXY="+proxyURL, "https_proxy="+proxyURL,
		"HTTP_PROXY=", "http_proxy=", "ALL_PROXY=", "all_proxy=", "NO_PROXY=", "no_proxy=",
		"SSL_CERT_FILE="+bundle, "CURL_CA_BUNDLE="+bundle, "REQUESTS_CA_BUNDLE="+bundle,
		// Node adds this one to its own roots, so it gets the CA alone.
		"NODE_EXTRA_CA_CERTS="+ca,
	)
}

// systemRoots reads the first system CA bundle that holds certificates.
func systemRoots() ([]byte, error) {
	for _, path := range rootFiles {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		pem, err := io.ReadAll(io.LimitReader(f, maxBundleLen+1))
		f.Close()
		if err == nil && len(pem) <= maxBundleLen && x509.NewCertPool().AppendCertsFromPEM(pem) {
			return pem, nil
		}
	}
	return nil, ErrNoSystemRoots
}

// writeBundle writes the system roots and the proxy's CA to a new public file
// in dir, which the caller removes.
func writeBundle(dir string, roots, ca []byte) (string, error) {
	// The roots may or may not end in a newline.
	return writePublic(dir, "bundle-*.pem", append(append(append([]byte{}, roots...), '\n'), ca...))
}

// writePublic writes data to a new file in dir that every user can read. Only
// for what is public (certificates, never a key): the agent is another user and
// has to read it. The caller removes it.
func writePublic(dir, pattern string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", fmt.Errorf("create public file: %w", err)
	}
	err = f.Chmod(0o644)
	if err == nil {
		_, err = f.Write(data)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(f.Name())
		return "", fmt.Errorf("write public file: %w", err)
	}
	return f.Name(), nil
}
