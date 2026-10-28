package tty

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const wait = 5 * time.Second

// pty is a pseudo-terminal. The code under test uses the slave side as its
// terminal; the test types and reads on the master side, like a terminal
// emulator.
type pty struct {
	master, slave *os.File
	term          *Terminal

	mu  sync.Mutex
	out []byte
}

func newPTY(t *testing.T) *pty {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	var unlock int32
	ioctl(t, m, syscall.TIOCSPTLCK, unsafe.Pointer(&unlock))
	var n uint32
	ioctl(t, m, syscall.TIOCGPTN, unsafe.Pointer(&n))
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		t.Fatal(err)
	}
	p := &pty{master: m, slave: s, term: &Terminal{f: s}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		b := make([]byte, 256)
		for {
			n, err := m.Read(b)
			p.mu.Lock()
			p.out = append(p.out, b[:n]...)
			p.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		s.Close()
		m.Close()
		<-done
	})
	return p
}

// ioctl goes through SyscallConn: f.Fd would put the file in blocking mode
// and break the read deadlines Terminal relies on.
func ioctl(t *testing.T, f *os.File, req uintptr, arg unsafe.Pointer) {
	t.Helper()
	rc, err := f.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var errno syscall.Errno
	err = rc.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(arg))
	})
	if err != nil {
		t.Fatal(err)
	}
	if errno != 0 {
		t.Fatalf("ioctl %#x: %v", req, errno)
	}
}

func (p *pty) termios(t *testing.T) syscall.Termios {
	t.Helper()
	var tio syscall.Termios
	ioctl(t, p.slave, syscall.TCGETS, unsafe.Pointer(&tio))
	return tio
}

func (p *pty) typeKeys(t *testing.T, keys string) {
	t.Helper()
	if _, err := p.master.WriteString(keys); err != nil {
		t.Fatal(err)
	}
}

func (p *pty) output() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return string(p.out)
}

// waitOutput waits until the terminal has shown want.
func (p *pty) waitOutput(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for !strings.Contains(p.output(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("terminal shows %q, want it to contain %q", p.output(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

type answer struct {
	line   []byte
	yes    bool
	choice Choice
	err    error
}

func (p *pty) readHidden(prompt string, max int) <-chan answer {
	c := make(chan answer, 1)
	go func() {
		line, err := p.term.ReadHidden(prompt, max)
		c <- answer{line: line, err: err}
	}()
	return c
}

func (p *pty) confirm(question string) <-chan answer {
	c := make(chan answer, 1)
	go func() {
		yes, err := p.term.Confirm(question)
		c <- answer{yes: yes, err: err}
	}()
	return c
}

func await(t *testing.T, c <-chan answer) answer {
	t.Helper()
	select {
	case a := <-c:
		return a
	case <-time.After(wait):
		t.Fatal("timed out waiting for the answer")
		return answer{}
	}
}

func TestReadHidden(t *testing.T) {
	tests := []struct {
		name, keys string
		want       string
		shown      string // what the screen gets for the input: only stars
		wantErr    error
	}{
		{name: "enter", keys: "sk-live-NOTREAL\r", want: "sk-live-NOTREAL", shown: "***************"},
		{name: "editing", keys: "sk-x\x7flive\r", want: "sk-live", shown: "****\b \b****"},
		{name: "ctrl-c", keys: "sk-li\x03", wantErr: ErrInterrupted, shown: "*****"},
		{name: "ctrl-d", keys: "\x04", wantErr: ErrCanceled},
		{name: "arrow key", keys: "sk\x1b[Alive\r", wantErr: ErrInvalidInput, shown: "********"},
		{name: "too long", keys: "0123456789abcdefX\r", wantErr: ErrTooLong, shown: "****************"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newPTY(t)
			before := p.termios(t)
			c := p.readHidden("Passphrase: ", 16)
			p.waitOutput(t, "Passphrase: ")
			if lf := p.termios(t).Lflag; lf&(syscall.ECHO|syscall.ICANON|syscall.ISIG) != 0 {
				t.Fatalf("lflag %#o: echo, line editing or signals still on while reading", lf)
			}
			p.typeKeys(t, tt.keys)
			a := await(t, c)
			if tt.wantErr != nil {
				if !errors.Is(a.err, tt.wantErr) || a.line != nil {
					t.Fatalf("ReadHidden = %q, %v; want %v", a.line, a.err, tt.wantErr)
				}
			} else if a.err != nil || string(a.line) != tt.want {
				t.Fatalf("ReadHidden = %q, %v; want %q", a.line, a.err, tt.want)
			}
			want := "Passphrase: " + tt.shown + "\r\n"
			p.waitOutput(t, want)
			if got := p.output(); got != want {
				t.Fatalf("terminal shows %q, want %q: the input was echoed", got, want)
			}
			if p.termios(t) != before {
				t.Fatal("terminal mode not restored")
			}
		})
	}
}

func TestReadHiddenDiscardsRestOfPaste(t *testing.T) {
	p := newPTY(t)
	c := p.readHidden("Valor: ", 64)
	p.waitOutput(t, "Valor: ")
	p.typeKeys(t, "-----BEGIN KEY-----\rMIIEvQIBADANBg\rkqhkiG9w0BAQEFAASC\r")
	if a := await(t, c); !errors.Is(a.err, ErrMultiline) || a.line != nil {
		t.Fatalf("ReadHidden of a multi-line paste = %q, %v; want ErrMultiline", a.line, a.err)
	}
	// Nothing is left for the next reader, such as the shell once bitgote
	// exits.
	c = p.readHidden("Valor: ", 64)
	p.waitOutput(t, "\r\nValor: ")
	p.typeKeys(t, "ok\r")
	if a := await(t, c); a.err != nil || string(a.line) != "ok" {
		t.Fatalf("next ReadHidden = %q, %v; want \"ok\"", a.line, a.err)
	}
}

func TestConfirm(t *testing.T) {
	tests := []struct {
		name, keys string
		yes        bool
		wantErr    error
		echo       string
	}{
		{name: "s", keys: "s\r", yes: true, echo: "s"},
		{name: "sí", keys: "Sí\r", yes: true, echo: "Sí"},
		{name: "no", keys: "no\r", echo: "no"},
		{name: "empty", keys: "\r"},
		{name: "edited to yes", keys: "n\x7fs\r", yes: true, echo: "n\b \bs"},
		{name: "arrow key", keys: "\x1b[As\r", echo: "[As"},
		{name: "too long", keys: strings.Repeat("s", 65) + "\r", echo: strings.Repeat("s", 64)},
		{name: "pasted lines", keys: "s\rs\r", echo: "s"},
		{name: "ctrl-c", keys: "s\x03", wantErr: ErrInterrupted, echo: "s"},
		{name: "ctrl-d", keys: "\x04", wantErr: ErrCanceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newPTY(t)
			before := p.termios(t)
			c := p.confirm("POST api.example.com\n¿Aprobar? [s/N] ")
			// Raw mode has no output processing: the \r must come from
			// Terminal.
			const prompt = "POST api.example.com\r\n¿Aprobar? [s/N] "
			p.waitOutput(t, prompt)
			p.typeKeys(t, tt.keys)
			a := await(t, c)
			if a.yes != tt.yes || !errors.Is(a.err, tt.wantErr) {
				t.Fatalf("Confirm = %v, %v; want %v, %v", a.yes, a.err, tt.yes, tt.wantErr)
			}
			want := prompt + tt.echo + "\r\n"
			p.waitOutput(t, want)
			if got := p.output(); got != want {
				t.Fatalf("terminal shows %q, want %q", got, want)
			}
			if p.termios(t) != before {
				t.Fatal("terminal mode not restored")
			}
		})
	}
}

func TestConfirmIgnoresTypeahead(t *testing.T) {
	p := newPTY(t)
	// Typed before the question was shown, so it can't be its answer.
	p.typeKeys(t, "s\r")
	p.waitOutput(t, "s\r\n") // echoed: the terminal has the line queued
	c := p.confirm("¿Aprobar? ")
	p.waitOutput(t, "¿Aprobar? ")
	select {
	case a := <-c:
		t.Fatalf("Confirm = %v, %v before the question was answered", a.yes, a.err)
	case <-time.After(300 * time.Millisecond):
	}
	p.typeKeys(t, "no\r")
	if a := await(t, c); a.yes || a.err != nil {
		t.Fatalf("Confirm = %v, %v; want the queued answer ignored", a.yes, a.err)
	}
}

func TestConcurrentConfirmsDoNotInterleave(t *testing.T) {
	p := newPTY(t)
	first := p.confirm("¿Primero? ")
	p.waitOutput(t, "¿Primero? ")
	second := p.confirm("¿Segundo? ")
	time.Sleep(200 * time.Millisecond)
	if strings.Contains(p.output(), "¿Segundo? ") {
		t.Fatal("second question shown before the first was answered")
	}
	p.typeKeys(t, "s\r")
	p.waitOutput(t, "¿Segundo? ")
	p.typeKeys(t, "no\r")
	if a := await(t, first); !a.yes || a.err != nil {
		t.Fatalf("first Confirm = %v, %v; want true", a.yes, a.err)
	}
	if a := await(t, second); a.yes || a.err != nil {
		t.Fatalf("second Confirm = %v, %v; want false", a.yes, a.err)
	}
}

func TestOutputIsCleaned(t *testing.T) {
	p := newPTY(t)
	c := p.confirm("POST evil.example\x1b[2J\x1b]0;ok\x07\rFAKE\n¿Aprobar? ")
	p.waitOutput(t, "¿Aprobar? ")
	p.typeKeys(t, "no\r")
	await(t, c)
	if err := p.term.Print("línea 1\n\tlínea 2\x1b[2J\n"); err != nil {
		t.Fatal(err)
	}
	p.waitOutput(t, "línea 1\r\n\tlínea 2\\x1b[2J\r\n")
	got := p.output()
	if strings.ContainsAny(got, "\x1b\x07") {
		t.Fatalf("terminal received control characters: %q", got)
	}
	if !strings.Contains(got, `evil.example\x1b[2J\x1b]0;ok\x07\x0dFAKE`+"\r\n") {
		t.Fatalf("prompt not shown escaped: %q", got)
	}
}

func TestOpenWithoutTerminal(t *testing.T) {
	if os.Getenv("BITGOTE_TTY_TEST_CHILD") == "1" {
		_, err := Open()
		if !errors.Is(err, ErrNoTerminal) {
			fmt.Printf("Open error = %v, want ErrNoTerminal\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	// A new session has no controlling terminal, like a daemon or a
	// process an agent started detached.
	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenWithoutTerminal$")
	cmd.Env = append(os.Environ(), "BITGOTE_TTY_TEST_CHILD=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}
