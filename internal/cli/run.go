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
	"strings"
	"syscall"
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

// proxyVars are the variables run sets. Whatever the human's shell had in
// them is dropped first: an inherited NO_PROXY would skip the proxy, and an
// inherited CA bundle would not trust the proxy's CA.
var proxyVars = []string{
	"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
	"ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy",
	"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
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
	bundle, err := writeBundle(dir, roots, ca)
	if err != nil {
		return err
	}
	defer os.Remove(bundle)

	cmd := exec.Command(rest[0], rest[1:]...)
	cmd.Env = agentEnv(os.Environ(), info, bundle)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, a.stdout, a.stderr

	// The terminal sends ^C to the command too; bitgote just has to outlive
	// it to remove the bundle. SIGTERM and SIGHUP are only sent to bitgote,
	// so they are passed on.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, os.Interrupt, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", rest[0], err)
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

// agentEnv is base with the proxy and the CA set and nothing else added:
// no secret goes through the environment.
func agentEnv(base []string, info proxyInfo, bundle string) []string {
	managed := make(map[string]bool, len(proxyVars))
	for _, k := range proxyVars {
		managed[k] = true
	}
	env := make([]string, 0, len(base)+len(proxyVars))
	for _, kv := range base {
		if k, _, _ := strings.Cut(kv, "="); !managed[k] {
			env = append(env, kv)
		}
	}
	proxyURL := "http://bitgote:" + info.Token + "@" + info.Addr
	return append(env,
		"HTTPS_PROXY="+proxyURL, "https_proxy="+proxyURL,
		"HTTP_PROXY=", "http_proxy=", "ALL_PROXY=", "all_proxy=", "NO_PROXY=", "no_proxy=",
		"SSL_CERT_FILE="+bundle, "CURL_CA_BUNDLE="+bundle, "REQUESTS_CA_BUNDLE="+bundle,
		// Node adds this one to its own roots, so it gets the CA alone.
		"NODE_EXTRA_CA_CERTS="+info.CA,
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

// writeBundle writes the system roots and the proxy's CA to a new private
// file in dir, which the caller removes.
func writeBundle(dir string, roots, ca []byte) (string, error) {
	f, err := os.CreateTemp(dir, "bundle-*.pem")
	if err != nil {
		return "", fmt.Errorf("create ca bundle: %w", err)
	}
	// The roots may or may not end in a newline.
	_, err = f.Write(append(append(append([]byte{}, roots...), '\n'), ca...))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(f.Name())
		return "", fmt.Errorf("write ca bundle: %w", err)
	}
	return f.Name(), nil
}
