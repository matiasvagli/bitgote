package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/matiasvagli/bitgote/internal/audit"
	"github.com/matiasvagli/bitgote/internal/proxy"
	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

func init() {
	commands = append(commands, command{
		name: "proxy", args: "[--policy archivo] [--port N]", help: "levanta el proxy; las aprobaciones se contestan en esta pestaña",
		run: runProxy,
	})
}

// prSetDumpable is PR_SET_DUMPABLE from <linux/prctl.h>.
const prSetDumpable = 4

func runProxy(a *app, args []string) error {
	policyPath := policyFile
	var port *int
	if _, err := parseFlags("proxy", args, 0, 0, func(fs *flag.FlagSet) {
		fs.StringVar(&policyPath, "policy", policyFile, "")
		port = portFlag(fs)
	}); err != nil {
		return err
	}
	if err := checkPort(*port); err != nil {
		return err
	}
	return a.withTerminal(func(t terminal) error {
		pr, err := a.startProxy(t, policyPath, *port)
		if err != nil {
			return err
		}
		defer pr.close()
		fmt.Fprintf(a.stdout, "Proxy escuchando en %s. Política de %s: %d secretos, %d reglas de red.\n"+
			"Dejá esta pestaña abierta: acá se contestan las aprobaciones. Ctrl+C lo cierra.\n",
			pr.addr, tty.Clean(pr.project), pr.secrets, pr.rules)

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return pr.wait(ctx)
	})
}

// proxyRun is a proxy that is serving. close undoes whatever start did,
// whether or not it got to the end.
type proxyRun struct {
	addr    string
	project string
	secrets int
	rules   int

	failed   chan error // the first thing that stopped the proxy by itself
	cleanups []func()   // in the order they were added
}

// startProxy checks everything it can and takes 127.0.0.1:port (any free port
// if port is 0) before asking for the passphrase, then unlocks the vault,
// checks that the policy is the approved one and starts serving. Nothing is
// left behind on error.
func (a *app) startProxy(t terminal, policyPath string, port int) (pr *proxyRun, err error) {
	infoPath, err := runFilePath()
	if err != nil {
		return nil, err
	}
	p, err := readPolicy(policyPath)
	if err != nil {
		return nil, err
	}
	if err := checkNoProxy(infoPath); err != nil {
		return nil, err
	}
	vaultPath, err := vault.DefaultPath()
	if err != nil {
		return nil, err
	}
	auditFile, err := auditPath()
	if err != nil {
		return nil, err
	}

	// Before the passphrase is typed: from here on a process of the same
	// user can't read this one's memory with ptrace.
	if err := setNotDumpable(); err != nil {
		return nil, err
	}

	// A local: "return nil, err" clears the named result before the defer runs.
	run := &proxyRun{
		project: p.Project(),
		secrets: len(p.Refs()),
		rules:   len(p.NetworkRules()),
		failed:  make(chan error, 1),
	}
	pr = run
	defer func() {
		if err != nil {
			run.close()
			pr = nil
		}
	}()

	// Also before the passphrase: a port that is taken shows now, not after
	// the human typed it. Anyone local can connect from here on, but nobody gets
	// through without the token, and the token only exists in the files below.
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	run.addr = ln.Addr().String()
	run.cleanups = append(run.cleanups, func() { ln.Close() })

	// Held until the info is written: a command that saved after this
	// proxy read the vault would find no info and leave it with the old copy.
	release, err := lockRunDir(filepath.Dir(infoPath))
	if err != nil {
		return nil, err
	}
	defer release()

	v, err := unlock(t, vaultPath)
	if err != nil {
		return nil, err
	}
	run.cleanups = append(run.cleanups, func() { v.Close() })

	// The policy has to be the one the human approved, byte for byte.
	seal, err := v.Seal(p.Project())
	if err != nil {
		return nil, fmt.Errorf("read seal: %w", err)
	}
	if err := p.CheckSeal(seal); err != nil {
		return nil, err
	}
	redactor, err := v.Redactor()
	if err != nil {
		return nil, err
	}
	log, err := audit.Open(auditFile)
	if err != nil {
		return nil, err
	}
	run.cleanups = append(run.cleanups, func() { log.Close() })

	token := proxy.NewToken()
	srv, err := proxy.New(proxy.Config{
		Policy:   p,
		Token:    token,
		Events:   auditRecorder{log: log, failed: run.failed},
		Secrets:  v,
		Redactor: redactor,
		Approver: ttyApprover{t: t},
	})
	if err != nil {
		return nil, err
	}
	// The files go last: once they exist, bitgote run can find the proxy.
	if err := writeProxyInfo(infoPath, run.addr, token, srv.CACert()); err != nil {
		return nil, err
	}
	run.cleanups = append(run.cleanups, func() { removeProxyInfo(infoPath) })

	// Its errors would land on the tab where approvals are answered.
	hs := &http.Server{Handler: srv, ReadHeaderTimeout: 10 * time.Second, ErrorLog: stdlog.New(io.Discard, "", 0)}
	// hs.Close doesn't reach the connections taken over, nor the questions
	// waiting for the human: srv.Close does.
	run.cleanups = append(run.cleanups, func() { hs.Close(); srv.Close() })
	go func() {
		if err := hs.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			run.fail(fmt.Errorf("serve: %w", err))
		}
	}()
	return run, nil
}

// wait blocks until ctx is done, which is a normal exit, or until the proxy
// stops by itself.
func (pr *proxyRun) wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return nil
	case err := <-pr.failed:
		return err
	}
}

// fail reports the first reason the proxy has to stop.
func (pr *proxyRun) fail(err error) {
	select {
	case pr.failed <- err:
	default:
	}
}

// close runs the cleanups backwards: the server and the files first, so
// bitgote run stops finding the proxy, then the vault, and the port last.
func (pr *proxyRun) close() {
	for i := len(pr.cleanups) - 1; i >= 0; i-- {
		pr.cleanups[i]()
	}
	pr.cleanups = nil
}

// auditRecorder is the proxy's recorder: it writes to the log and stops the
// proxy if the log stops working, because a proxy that can't say what it
// did is not one to trust with secrets.
type auditRecorder struct {
	log    *audit.Log
	failed chan<- error
}

func (r auditRecorder) Record(ev proxy.Event) {
	r.log.Record(ev)
	if err := r.log.Err(); err != nil {
		select {
		case r.failed <- fmt.Errorf("%w: %w", ErrAuditFailed, err):
		default:
		}
	}
}

// Healthy is false from the first write that failed, and stays so: the proxy
// asks before it sends a secret.
func (r auditRecorder) Healthy() bool { return r.log.Err() == nil }

// checkNoProxy fails if a proxy is already answering at the address in the
// proxy info, and clears the info a dead one left behind.
func checkNoProxy(infoPath string) error {
	if err := privateDir(filepath.Dir(infoPath)); err != nil {
		return err
	}
	info, err := readProxyInfo(infoPath)
	switch {
	case errors.Is(err, ErrNoProxy):
		return nil
	case err == nil && info.alive():
		return fmt.Errorf("%w: %s", ErrProxyRunning, infoPath)
	case err == nil, errors.Is(err, ErrBadRunFile), errors.Is(err, ErrInsecureRunDir):
		// Damaged, or pointing at nobody: the directory is private, so it
		// is left over from a proxy that died.
		removeProxyInfo(infoPath)
		return nil
	}
	// Any other error (no descriptors, EIO) says nothing about the files, which
	// may be a live proxy's: don't touch them.
	return err
}

// setNotDumpable stops other processes of the same user from reading this
// one's memory with ptrace or /proc/PID/mem.
func setNotDumpable() error {
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return fmt.Errorf("set not dumpable: %w", errno)
	}
	return nil
}
