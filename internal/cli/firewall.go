package cli

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/matiasvagli/bitgote/internal/isolate"
)

func init() {
	commands = append(commands, command{
		name: probeCommand, args: "<127.0.0.1:puerto>", hidden: true,
		help: "uso interno de run: prueba el firewall como el agente",
		run:  runProbeFirewall,
	})
}

const probeCommand = "probe-firewall"

// What the probe exits with. Refused is curl's code for the same thing; any
// other end, 0 included, is not an answer run takes.
const (
	probeConnected = 3
	probeRefused   = 7
)

var (
	// probeDial bounds the probe's connection: the rule rejects, and a reject
	// answers at once.
	probeDial = 2 * time.Second
	// probeWait bounds the whole probe, sudo included.
	probeWait = 10 * time.Second
)

// probeKill ends a probe that took too long. It may not: sudo runs as root and
// the human cannot signal it, so run does not wait for it to die.
var probeKill = func(p *os.Process) { p.Kill() }

// witness is the listener the probe has to fail to reach.
type witness interface {
	Accept() (net.Conn, error)
	SetDeadline(time.Time) error
	Addr() net.Addr
	Close() error
}

var listenWitness = func() (witness, error) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	return ln, nil
}

// probeEnv is the probe's whole environment. sudo needs one name to preserve,
// and nothing of the human's or of the proxy goes to the probe.
var probeEnv = []string{"LC_ALL=C"}

// runProbeFirewall runs as the agent: it tries one connection and says how it
// ended with its exit code. It only connects to 127.0.0.1, which is where run
// listens.
func runProbeFirewall(_ *app, args []string) error {
	rest, err := parseFlags(probeCommand, args, 1, 1, nil)
	if err != nil {
		return err
	}
	addr, err := netip.ParseAddrPort(rest[0])
	if err != nil || addr.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) || addr.Port() == 0 {
		return fmt.Errorf("%w: probe address is not 127.0.0.1:port", ErrUsage)
	}
	c, err := net.DialTimeout("tcp4", addr.String(), probeDial)
	switch {
	case err == nil:
		c.Close()
		return ExitError{Code: probeConnected}
	case errors.Is(err, syscall.ECONNREFUSED):
		return ExitError{Code: probeRefused}
	}
	return fmt.Errorf("probe: %w", err)
}

// checkFirewall makes sure the rule of setup is loaded: as the agent, a
// connection to anything but the proxy has to be refused. run listens on
// another port of 127.0.0.1, the witness, and has the agent connect there. The
// probe has to say "refused", and the witness must not have been reached: a
// connection that got there means the rule is not there, whatever the probe
// says.
//
// It is checked for 127.0.0.1 only, and it finds a rule that is missing, not an
// agent that is already running and fakes the probe.
func (a *app) checkFirewall() error {
	ln, err := listenWitness()
	if err != nil {
		return fmt.Errorf("listen for the firewall probe: %w", err)
	}
	defer ln.Close()
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("%w: find bitgote: %w", ErrFirewallUnchecked, err)
	}
	launch, err := isolate.NewLaunch(isolate.SudoPath, isolate.AgentUser, probeEnv,
		[]string{self, probeCommand, ln.Addr().String()})
	if err != nil {
		return fmt.Errorf("probe launch: %w", err)
	}
	code, why := a.runProbe(launch)

	// The connection, if there was one, is queued by now: the probe made it
	// before it ended. Only a timeout says that nothing came: any other error
	// says nothing.
	if err := ln.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		return fmt.Errorf("%w: witness: %w", ErrFirewallUnchecked, err)
	}
	c, err := ln.Accept()
	if err == nil {
		c.Close()
		return ErrFirewallOpen
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		return fmt.Errorf("%w: witness: %w", ErrFirewallUnchecked, err)
	}
	switch code {
	case probeRefused:
		return nil
	case probeConnected:
		return ErrFirewallOpen
	}
	return fmt.Errorf("%w: %s", ErrFirewallUnchecked, why)
}

// runProbe launches the probe and returns its exit code, or -1 and why it did
// not end on its own.
func (a *app) runProbe(l isolate.Launch) (int, string) {
	cmd := a.newCmd(l)
	var out bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, &out, &out
	// A probe left behind by a killed sudo keeps the output open until its own
	// dial ends; Wait does not wait for it longer than this.
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		return -1, fmt.Sprintf("start %s: %v", cmd.Path, err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case err = <-done:
	case <-time.After(probeWait):
		// Left behind if the kill does not take: run fails now either way.
		probeKill(cmd.Process)
		return -1, "the probe did not end in time"
	}
	if err == nil {
		return 0, "the probe exited with 0"
	}
	var ee interface{ ExitCode() int }
	if !errors.As(err, &ee) || ee.ExitCode() < 0 {
		return -1, err.Error()
	}
	// What sudo said, when it said something: a password it asked for, a
	// command it could not execute.
	why := fmt.Sprintf("exit code %d", ee.ExitCode())
	said, _, _ := strings.Cut(strings.TrimSpace(out.String()), "\n")
	if len(said) > 200 {
		said = strings.ToValidUTF8(said[:200], "")
	}
	if said != "" {
		why += ": " + said
	}
	return ee.ExitCode(), why
}
