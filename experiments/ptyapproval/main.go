//go:build linux && bitgote_ptyprobe

// Experimental only. Runs a synthetic agent with a real vault/proxy and
// internal/tty approvals. Never opens the user's vault or agent login.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/matiasvagli/bitgote/internal/tty"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

func main() {
	if err := entry(); err != nil {
		fmt.Fprintln(os.Stderr, "Prueba PTY:", tty.Clean(err.Error()))
		os.Exit(1)
	}
}

func entry() error {
	if os.Getenv("BITGOTE_PTY_PROBE_CHILD") == "1" {
		return runChild()
	}
	t, err := tty.Open()
	if err != nil {
		return err
	}
	defer t.Close()
	if err := t.Print("PRUEBA EXPERIMENTAL: agente sintético, bóveda nueva y credencial ficticia.\nNo abre tus cuentas ni tu bóveda real. p: pedir un secreto; q: salir.\n"); err != nil {
		return err
	}
	pass, err := t.ReadHidden("Passphrase para esta bóveda descartable (mínimo 12 caracteres): ", 1024)
	if err != nil {
		return err
	}
	defer clear(pass[:cap(pass)])
	return runProbe(pass)
}

func runProbe(pass []byte) (resultErr error) {
	// Same ptrace hardening as the production proxy, before opening a vault.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	human, err := os.OpenFile("/dev/tty", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	defer human.Close()
	t, err := tty.Open()
	if err != nil {
		return err
	}
	defer t.Close()
	master, slave, err := openPTY()
	if err != nil {
		return err
	}
	defer master.Close()
	defer slave.Close()
	console := newConsole(human, master, human)
	a := &approver{console: console, terminal: t}
	f, err := newFixture(pass, a)
	if err != nil {
		return err
	}
	defer f.close()
	cmd, err := childCommand(f)
	if err != nil {
		return err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	// The controlling terminal of bwrap and all its children is the slave
	// of this NEW PTY, never the human's controlling terminal.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	humanFD, err := fileFD(human)
	if err != nil {
		return err
	}
	masterFD, err := fileFD(master)
	if err != nil {
		return err
	}
	if err := resizePTY(humanFD, masterFD); err != nil {
		return err
	}
	old, err := term.MakeRaw(humanFD)
	if err != nil {
		return err
	}
	defer func() {
		if err := term.Restore(humanFD, old); err != nil && resultErr == nil {
			resultErr = fmt.Errorf("restore terminal: %w", err)
		}
	}()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := cmd.Start(); err != nil {
		return err
	}
	defer cmd.Process.Kill()
	if err := slave.Close(); err != nil {
		return err
	}
	pumpCtx, cancelPump := context.WithCancel(ctx)
	defer cancelPump()
	pumped := make(chan error, 1)
	go func() { pumped <- console.pump(pumpCtx) }()
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	resizes := make(chan os.Signal, 1)
	signal.Notify(resizes, syscall.SIGWINCH)
	defer signal.Stop(resizes)
	var result error
running:
	for {
		select {
		case result = <-waited:
			break running
		case result = <-pumped:
			pumped = nil
			cmd.Process.Kill()
			<-waited
			break running
		case <-resizes:
			if result = resizePTY(humanFD, masterFD); result != nil {
				cmd.Process.Kill()
				<-waited
				break running
			}
		case <-ctx.Done():
			cmd.Process.Kill()
			<-waited
			result = ctx.Err()
			break running
		}
	}
	cancelPump()
	if pumped != nil {
		<-pumped
	}
	if _, err := fmt.Fprintf(human, "\r\nUPSTREAM:%d\r\n", f.hits.Load()); err != nil {
		return err
	}
	if errors.Is(result, io.EOF) || errors.Is(result, syscall.EIO) {
		return nil
	}
	return result
}

func resizePTY(from, to int) error {
	size, err := unix.IoctlGetWinsize(from, unix.TIOCGWINSZ)
	if err != nil {
		return err
	}
	if size.Row == 0 {
		size.Row = 24
	}
	if size.Col == 0 {
		size.Col = 80
	}
	return unix.IoctlSetWinsize(to, unix.TIOCSWINSZ, size)
}

func childCommand(f *fixture) (*exec.Cmd, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		return nil, err
	}
	// All mount paths are trusted fixture paths, created afresh. No agent
	// home/workspace is reused by this prototype; no symlinks are copied.
	args := []string{
		"--unshare-all", "--die-with-parent", "--cap-drop", "ALL", "--clearenv",
		"--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
		"--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
		"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run",
		"--ro-bind", exe, "/run/bitgote/probe",
		"--ro-bind", filepath.Join(f.dir, "proxy.sock"), "/run/bitgote/proxy.sock",
		"--ro-bind", filepath.Join(f.dir, "ca.pem"), "/run/bitgote/ca.pem",
		"--setenv", "BITGOTE_PTY_PROBE_CHILD", "1",
		"--setenv", "BITGOTE_PROBE_TARGET", f.target,
		"--setenv", "BITGOTE_PROBE_PROXY_TOKEN", f.token,
		"--setenv", "TERM", "xterm-256color",
	}
	if os.Getenv("BITGOTE_PTY_PROBE_HELPER") == "1" {
		args = append(args, "--setenv", "BITGOTE_PTY_PROBE_HELPER", "1")
		args = append(args, "--", "/run/bitgote/probe", "-test.run=^TestProbeProcess$")
	} else {
		args = append(args, "--", "/run/bitgote/probe")
	}
	return exec.Command(bwrap, args...), nil
}
