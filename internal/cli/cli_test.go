package cli

import (
	"errors"
	"flag"
	"fmt"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/dotenv"
	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/vault"
)

// withCommands swaps the command list for the test.
func withCommands(t *testing.T, cmds []command) {
	t.Helper()
	old := commands
	commands = cmds
	t.Cleanup(func() { commands = old })
}

func TestRun(t *testing.T) {
	var got []string
	withCommands(t, []command{
		{name: "secret", run: func(a *app, args []string) error { got = append([]string{"secret"}, args...); return nil }},
		{name: "secret set", args: "<ref>", run: func(a *app, args []string) error { got = append([]string{"secret set"}, args...); return nil }},
		{name: "bad", args: "<x>", run: func(a *app, args []string) error { return fmt.Errorf("%w: wrong number of arguments", ErrUsage) }},
		{name: "fail", run: func(a *app, args []string) error { return fmt.Errorf("open vault: %w", vault.ErrNoVault) }},
		{name: "evilflag", run: func(a *app, args []string) error {
			_, err := parseFlags("evilflag", args, 0, 0, nil)
			return err
		}},
		{name: "evil", run: func(a *app, args []string) error { return errors.New("x\x1b]0;owned\x07y") }},
	})

	tests := []struct {
		name       string
		args       []string
		code       int
		want       []string
		stdout     string
		stderr     string
		noStderrOf string
	}{
		{name: "no args", args: nil, code: exitUsage, stderr: "uso: bitgote"},
		{name: "unknown", args: []string{"nope"}, code: exitUsage, stderr: "uso: bitgote"},
		{name: "help", args: []string{"help"}, code: exitOK, stdout: "secret set <ref>"},
		{name: "--help", args: []string{"--help"}, code: exitOK, stdout: "uso: bitgote"},
		{name: "two words win", args: []string{"secret", "set", "a/b/C"}, code: exitOK, want: []string{"secret set", "a/b/C"}},
		{name: "one word", args: []string{"secret", "ls"}, code: exitOK, want: []string{"secret", "ls"}},
		{name: "usage error", args: []string{"bad"}, code: exitUsage, stderr: "uso: bitgote bad <x>"},
		{name: "error in spanish", args: []string{"fail"}, code: exitErr, stderr: "no hay bóveda; creala con bitgote init (open vault: "},
		{name: "error is cleaned", args: []string{"evil"}, code: exitErr, noStderrOf: "\x1b"},
		{name: "usage error is cleaned", args: []string{"evilflag", "-\x1b]0;owned\x07"}, code: exitUsage, noStderrOf: "\x1b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got = nil
			a, stdout, stderr := newTestApp(&fakeTerminal{})
			if code := a.run(tt.args); code != tt.code {
				t.Errorf("exit code = %d, want %d", code, tt.code)
			}
			if tt.want != nil && strings.Join(got, "|") != strings.Join(tt.want, "|") {
				t.Errorf("ran %q, want %q", got, tt.want)
			}
			if !strings.Contains(stdout.String(), tt.stdout) {
				t.Errorf("stdout = %q, want %q", stdout, tt.stdout)
			}
			if !strings.Contains(stderr.String(), tt.stderr) {
				t.Errorf("stderr = %q, want %q", stderr, tt.stderr)
			}
			if tt.noStderrOf != "" && strings.Contains(stderr.String(), tt.noStderrOf) {
				t.Errorf("stderr = %q has %q", stderr, tt.noStderrOf)
			}
		})
	}
}

func TestParseFlags(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		min, max int
		wantErr  bool
		wantRest []string
		wantLen  int
	}{
		{name: "ok", args: []string{"-n", "32", "a/b/C"}, min: 1, max: 1, wantRest: []string{"a/b/C"}, wantLen: 32},
		{name: "too few", args: nil, min: 1, max: 1, wantErr: true},
		{name: "too many", args: []string{"a", "b"}, min: 1, max: 1, wantErr: true},
		{name: "unknown flag", args: []string{"-x", "a"}, min: 1, max: 1, wantErr: true},
		{name: "bad value", args: []string{"-n", "muchos", "a"}, min: 1, max: 1, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var n int
			rest, err := parseFlags("test", tt.args, tt.min, tt.max, func(fs *flag.FlagSet) {
				fs.IntVar(&n, "n", 0, "length")
			})
			if tt.wantErr {
				if !errors.Is(err, ErrUsage) {
					t.Fatalf("error = %v, want ErrUsage", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if strings.Join(rest, "|") != strings.Join(tt.wantRest, "|") || n != tt.wantLen {
				t.Errorf("got %q, n=%d; want %q, n=%d", rest, n, tt.wantRest, tt.wantLen)
			}
		})
	}
}

func TestWithTerminalCloses(t *testing.T) {
	term := &fakeTerminal{}
	a, _, _ := newTestApp(term)
	want := errors.New("boom")
	if err := a.withTerminal(func(terminal) error { return want }); err != want {
		t.Fatalf("withTerminal error = %v, want %v", err, want)
	}
	if !term.closed {
		t.Error("terminal left open")
	}
}

func TestMessage(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{fmt.Errorf("open vault: %w", vault.ErrWrongPassphrase), "passphrase incorrecta (open vault: wrong passphrase"},
		{fmt.Errorf("proxy: %w", policy.ErrPolicyChanged), "bitgote.yaml cambió"},
		{errors.New("algo raro"), "algo raro"},
		{vault.ErrRefHoldsValue, "una referencia contendría un valor de la bóveda"},
	}
	for _, tt := range tests {
		if got := message(tt.err); !strings.HasPrefix(got, tt.want) {
			t.Errorf("message(%v) = %q, want prefix %q", tt.err, got, tt.want)
		}
	}
}

// Every error of import-env and of its check in run tells the human what to
// do, in Spanish.
func TestMessageForImportedEnvFiles(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{fmt.Errorf("%w: /home/human/app/.env", ErrEnvFileReadable), "chmod o-rwx"},
		{fmt.Errorf("%w: /home/human/app/.env: exit code 1", ErrEnvFileUnchecked), "make install"},
		{fmt.Errorf("%w: /home/human/.local/state/bitgote/envfiles.json: no files", ErrBadEnvFiles), "import-env"},
		// A full list is not broken: deleting it drops the files it has, so
		// the way out keeps a copy and checks them again before run.
		{fmt.Errorf("%w: it would be too large", ErrEnvFilesFull), "copiá la lista"},
		{&dotenv.LineError{Line: 2, Err: dotenv.ErrTextAfterQuote}, "su propia línea"},
		// The list's own explanation wins over the one of the proxy's files.
		{fmt.Errorf("%w: %w", ErrBadEnvFiles, ErrInsecureRunDir), "import-env"},
		{ErrEnvFilePath, "UTF-8"},
		{&dotenv.LineError{Line: 2, Err: dotenv.ErrCarriageReturn}, "dos2unix"},
		{&dotenv.LineError{Line: 2, Err: dotenv.ErrNeedsQuotes}, "comillas simples"},
		{&dotenv.LineError{Line: 2, Err: dotenv.ErrNeedsQuotes}, "o dobles si tiene '"},
		{&dotenv.LineError{Line: 2, Err: dotenv.ErrNeedsQuotes}, "secret set"},
		// Quotes don't fix these: each dotenv library reads them its own way.
		{&dotenv.LineError{Line: 2, Err: dotenv.ErrBacktickQuote}, "secret set"},
		{&dotenv.LineError{Line: 2, Err: dotenv.ErrBadEscape}, "secret set"},
		{fmt.Errorf("%w: NODE_EVN", ErrExceptNotInFile), "--except"},
	}
	for _, tt := range tests {
		if got := message(tt.err); !strings.Contains(got, tt.want) {
			t.Errorf("message(%v) = %q, want it to say %q", tt.err, got, tt.want)
		}
	}
	for _, err := range []error{
		dotenv.ErrTooLarge, dotenv.ErrTooManyEntries, dotenv.ErrEncoding, dotenv.ErrCarriageReturn, dotenv.ErrSyntax,
		dotenv.ErrBadName, dotenv.ErrNeedsQuotes, dotenv.ErrBacktickQuote, dotenv.ErrBadEscape,
		dotenv.ErrUnclosedQuote, dotenv.ErrTextAfterQuote, dotenv.ErrDuplicateName, dotenv.ErrNameHoldsValue,
	} {
		lerr := &dotenv.LineError{Line: 7, Err: err}
		if got := message(lerr); got == lerr.Error() || !strings.Contains(got, "line 7") {
			t.Errorf("message(%v) = %q, want an explanation and the line", lerr, got)
		}
	}
}
