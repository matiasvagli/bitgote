package cli

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/matiasvagli/bitgote/internal/dotenv"
	"github.com/matiasvagli/bitgote/internal/secret"
	"github.com/matiasvagli/bitgote/internal/vault"
)

const (
	importA     = "import-value-for-tests-aaaa"
	importB     = "import-value-for-tests-bbbb"
	importShort = "8080"
	// heldName holds heldValue: the name is never shown.
	heldName  = "HELDVALUE12"
	heldValue = "heldvalue12"
)

// envFile writes a .env in a directory of its own and returns its path, with
// the links of the temp dir resolved, as import-env notes it.
func envFile(t *testing.T, body string) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, ".env")
	write(t, path, body, 0o600)
	return path
}

func notedEnvFiles(t *testing.T) []string {
	t.Helper()
	files, err := importedEnvFiles()
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func importTerminal(confirm bool) *fakeTerminal {
	return &fakeTerminal{hidden: [][]byte{[]byte(testPass)}, confirms: []bool{confirm}}
}

// runImport runs import-env and fails the test if it blocks.
func runImport(t *testing.T, a *app, args ...string) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- runSecretImportEnv(a, args) }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("import-env blocked")
		return nil
	}
}

func checkNotStored(t *testing.T, path string, names ...string) {
	t.Helper()
	v := reopenVault(t, path)
	for _, n := range names {
		if _, err := v.Get(secret.Ref{Project: "app", Env: "prod", Name: n}); !errors.Is(err, vault.ErrNotFound) {
			t.Errorf("app/prod/%s: Get = %v, want ErrNotFound", n, err)
		}
	}
}

// checkNoValues fails if any of outs shows a value of the file.
func checkNoValues(t *testing.T, outs map[string]string) {
	t.Helper()
	for name, out := range outs {
		for _, v := range []string{importA, importB, importShort, heldValue} {
			if strings.Contains(strings.ToLower(out), v) {
				t.Errorf("%s shows a value of the file", name)
			}
		}
	}
}

func TestSecretImportEnv(t *testing.T) {
	testEnv(t)
	path := seedVault(t, map[string]string{"app/prod/B": oldValue})
	file := envFile(t, "# deploy\nA="+importA+"\n\nexport B='"+importB+"'\nPORT="+importShort+"\n"+
		"C=$HOME/"+importB+"\n"+heldName+"="+heldValue+"\n")
	term := importTerminal(true)
	a, stdout, stderr := newTestApp(term)

	if err := runImport(t, a, file, "app/prod"); err != nil {
		t.Fatalf("import-env: %v", err)
	}

	v := reopenVault(t, path)
	if ok, s := storedValue(t, v, "app/prod/A", importA); !ok || s.Origin != secret.OriginFile {
		t.Errorf("A: same value = %v, origin = %q; want the file's value, origin file", ok, s.Origin)
	}
	if ok, s := storedValue(t, v, "app/prod/B", oldValue); !ok || s.Origin != secret.OriginSet {
		t.Error("B was replaced: import-env never replaces")
	}
	checkNotStored(t, path, "PORT", "C", heldName)
	if got := notedEnvFiles(t); !slices.Equal(got, []string{file}) {
		t.Errorf("noted %q, want %q", got, file)
	}
	if len(term.asked) != 2 {
		t.Fatalf("asked %q, want the passphrase and then the confirmation", term.asked)
	}
	for _, want := range []string{file, "app/prod", "A, B", "PORT", "línea 6 (tiene $", "línea 7 (el nombre"} {
		if !strings.Contains(term.asked[1], want) {
			t.Errorf("question %q does not say %q", term.asked[1], want)
		}
	}
	if !wiped(term.given) {
		t.Error("the passphrase buffer was not wiped")
	}
	for _, want := range []string{"Guardé app/prod/A.", "app/prod/B", "bitgote secret set", "PORT", "línea 6 (tiene $", "línea 7 (el nombre", file} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("stdout %q does not say %q", stdout, want)
		}
	}
	if strings.Contains(stdout.String(), "Guardé app/prod/A, app/prod/B") {
		t.Error("stdout says B was saved")
	}
	checkNoValues(t, map[string]string{"stdout": stdout.String(), "stderr": stderr.String(),
		"terminal": term.out.String(), "question": strings.Join(term.asked, "\n")})
}

// A line left out is named by its line only.
func TestSecretImportEnvLeavesOut(t *testing.T) {
	testEnv(t)
	path := seedVault(t, nil)
	file := envFile(t, "C=$HOME/"+importB+"\n"+heldName+"="+heldValue+"\n")
	term := importTerminal(true)
	a, stdout, stderr := newTestApp(term)

	err := runImport(t, a, file, "app/prod")
	if !errors.Is(err, ErrNothingToImport) {
		t.Fatalf("err = %v, want %v", err, ErrNothingToImport)
	}
	if len(term.asked) != 0 || stdout.Len() != 0 {
		t.Errorf("asked %q, stdout %q; want nothing", term.asked, stdout)
	}
	for _, want := range []string{"línea 1 (tiene $", "línea 2 (el nombre", "cambiale el nombre", "si ese valor está en la bóveda", "bitgote secret set"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("stderr %q does not say %q", stderr, want)
		}
	}
	checkNotStored(t, path, "C", heldName)
	checkNoValues(t, map[string]string{"error": err.Error(), "message": message(err), "stderr": stderr.String()})
}

// run checks the file itself: a link or a relative path the human removes
// or moves away from later must not take the check with it.
func TestSecretImportEnvNotesTheRealPath(t *testing.T) {
	tests := []struct {
		name string
		arg  func(t *testing.T, file string) string
	}{
		{"link", func(t *testing.T, file string) string {
			link := filepath.Join(t.TempDir(), "link.env")
			if err := os.Symlink(file, link); err != nil {
				t.Fatal(err)
			}
			return link
		}},
		{"relative", func(t *testing.T, file string) string {
			t.Chdir(filepath.Dir(file))
			return ".env"
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			path := seedVault(t, nil)
			file := envFile(t, "A="+importA+"\n")
			a, stdout, _ := newTestApp(importTerminal(true))
			if err := runImport(t, a, tt.arg(t, file), "app/prod"); err != nil {
				t.Fatalf("import-env: %v", err)
			}
			if got := notedEnvFiles(t); !slices.Equal(got, []string{file}) {
				t.Errorf("noted %q, want %q", got, file)
			}
			if !strings.Contains(stdout.String(), file) {
				t.Errorf("stdout %q does not name %s", stdout, file)
			}
			if ok, _ := storedValue(t, reopenVault(t, path), "app/prod/A", importA); !ok {
				t.Error("A was not stored")
			}
		})
	}
}

// Everything import-env can tell from the arguments, the file and the state
// is checked before the passphrase: nothing is asked, noted or stored.
func TestSecretImportEnvRefusesBeforeThePassphrase(t *testing.T) {
	const good = "A=" + importA + "\n"
	tests := []struct {
		name  string
		setup func(t *testing.T) []string
		want  error
	}{
		{"no arguments", func(t *testing.T) []string { return nil }, ErrUsage},
		{"no scope", func(t *testing.T) []string { return []string{envFile(t, good)} }, ErrUsage},
		{"three arguments", func(t *testing.T) []string { return []string{envFile(t, good), "app/prod", "A"} }, ErrUsage},
		{"scope without env", func(t *testing.T) []string { return []string{envFile(t, good), "app"} }, ErrBadScope},
		{"scope with a name", func(t *testing.T) []string { return []string{envFile(t, good), "app/prod/A"} }, ErrBadScope},
		{"empty env", func(t *testing.T) []string { return []string{envFile(t, good), "app/"} }, ErrBadScope},
		{"empty project", func(t *testing.T) []string { return []string{envFile(t, good), "/prod"} }, ErrBadScope},
		{"upper-case project", func(t *testing.T) []string { return []string{envFile(t, good), "App/prod"} }, ErrBadScope},
		{"missing file", func(t *testing.T) []string {
			return []string{filepath.Join(t.TempDir(), ".env"), "app/prod"}
		}, fs.ErrNotExist},
		{"directory", func(t *testing.T) []string { return []string{t.TempDir(), "app/prod"} }, ErrNotAnEnvFile},
		{"fifo", func(t *testing.T) []string {
			p := filepath.Join(t.TempDir(), ".env")
			if err := syscall.Mkfifo(p, 0o600); err != nil {
				t.Fatal(err)
			}
			return []string{p, "app/prod"}
		}, ErrNotAnEnvFile},
		{"path not utf-8", func(t *testing.T) []string {
			dir := filepath.Join(t.TempDir(), "\xff")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(dir, ".env")
			write(t, p, good, 0o600)
			return []string{p, "app/prod"}
		}, ErrEnvFilePath},
		{"too large", func(t *testing.T) []string {
			return []string{envFile(t, good+strings.Repeat("#", dotenv.MaxFileLen)), "app/prod"}
		}, dotenv.ErrTooLarge},
		{"line it can't read", func(t *testing.T) []string {
			return []string{envFile(t, good+"B=\""+importB+"\\t\"\n"), "app/prod"}
		}, dotenv.ErrBadEscape},
		{"every line left out", func(t *testing.T) []string {
			return []string{envFile(t, "B=$HOME/"+importB+"\n"), "app/prod"}
		}, ErrNothingToImport},
		{"only short values", func(t *testing.T) []string {
			return []string{envFile(t, "PORT="+importShort+"\n"), "app/prod"}
		}, ErrNothingToImport},
		{"empty file", func(t *testing.T) []string { return []string{envFile(t, ""), "app/prod"} }, ErrNothingToImport},
		{"broken list", func(t *testing.T) []string {
			list, err := envFilesPath()
			if err != nil {
				t.Fatal(err)
			}
			writeEnvFiles(t, list, "{broken")
			return []string{envFile(t, good), "app/prod"}
		}, ErrBadEnvFiles},
		{"full list", func(t *testing.T) []string {
			list, err := envFilesPath()
			if err != nil {
				t.Fatal(err)
			}
			empty, _ := encodeEnvFiles([]string{""})
			full, _ := encodeEnvFiles([]string{"/" + strings.Repeat("a", maxEnvFilesLen-len(empty)-1)})
			writeEnvFiles(t, list, string(full))
			return []string{envFile(t, good), "app/prod"}
		}, ErrEnvFilesFull},
		{"proxy open", func(t *testing.T) []string {
			startFakeProxy(t)
			return []string{envFile(t, good), "app/prod"}
		}, ErrProxyOpen},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			path := seedVault(t, nil)
			args := tt.setup(t)
			list, err := envFilesPath()
			if err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(list)
			term := importTerminal(true)
			a, stdout, stderr := newTestApp(term)

			err = runImport(t, a, args...)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if len(term.asked) != 0 {
				t.Errorf("asked %q, want nothing", term.asked)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q", stdout)
			}
			if after, _ := os.ReadFile(list); string(before) != string(after) {
				t.Errorf("the list changed to %s", after)
			}
			checkNotStored(t, path, "A")
			checkNoValues(t, map[string]string{"error": err.Error(), "message": message(err), "stderr": stderr.String()})
		})
	}
}

// The error says which line, never what is on it.
func TestSecretImportEnvNamesTheLine(t *testing.T) {
	testEnv(t)
	seedVault(t, nil)
	file := envFile(t, "A="+importA+"\n# ok\nB=`"+importB+"`\n")
	a, _, _ := newTestApp(importTerminal(true))
	err := runImport(t, a, file, "app/prod")
	var le *dotenv.LineError
	if !errors.As(err, &le) || le.Line != 3 {
		t.Fatalf("err = %v, want a LineError on line 3", err)
	}
	if !strings.Contains(err.Error(), file) {
		t.Errorf("error %q does not name the file", err)
	}
}

// After the passphrase: whatever stops the import leaves the vault as it was.
func TestSecretImportEnvStops(t *testing.T) {
	tests := []struct {
		name      string
		pass      string
		confirm   bool
		onAsk     func(t *testing.T, asked int)
		want      error
		wantNoted bool
	}{
		{"wrong passphrase", "not-the-passphrase", true, nil, vault.ErrWrongPassphrase, false},
		{"human says no", testPass, false, nil, ErrNotConfirmed, false},
		{"proxy opened meanwhile", testPass, true, func(t *testing.T, asked int) {
			if asked == 1 {
				startFakeProxy(t)
			}
		}, ErrProxyOpen, true},
		// The file is noted before the values are saved: values in the
		// vault from a file run doesn't check would reach the agent.
		{"list broken meanwhile", testPass, true, func(t *testing.T, asked int) {
			if asked == 2 {
				list, err := envFilesPath()
				if err != nil {
					t.Fatal(err)
				}
				writeEnvFiles(t, list, "{broken")
			}
		}, ErrBadEnvFiles, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			path := seedVault(t, nil)
			file := envFile(t, "A="+importA+"\nB="+importB+"\n")
			term := &fakeTerminal{hidden: [][]byte{[]byte(tt.pass)}, confirms: []bool{tt.confirm}}
			if tt.onAsk != nil {
				term.onAsk = func() { tt.onAsk(t, len(term.asked)) }
			}
			a, stdout, stderr := newTestApp(term)

			err := runImport(t, a, file, "app/prod")
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			checkNotStored(t, path, "A", "B")
			if tt.want != ErrBadEnvFiles {
				if noted := slices.Contains(notedEnvFiles(t), file); noted != tt.wantNoted {
					t.Errorf("noted = %v, want %v", noted, tt.wantNoted)
				}
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q", stdout)
			}
			checkNoValues(t, map[string]string{"error": err.Error(), "message": message(err), "stderr": stderr.String()})
		})
	}
}

// The scope is checked with the rules of a ref: what import-env stores, any
// other command can name.
func TestParseScope(t *testing.T) {
	got, err := parseScope("my-app/prod_2")
	if err != nil {
		t.Fatal(err)
	}
	if want := (secret.Ref{Project: "my-app", Env: "prod_2"}); got != want {
		t.Errorf("parseScope = %+v, want %+v", got, want)
	}
	for _, bad := range []string{"", "app", "app/", "/prod", "app/prod/", "app/prod/A", "App/prod", "app/Prod", "app/pr od"} {
		if _, err := parseScope(bad); !errors.Is(err, ErrBadScope) {
			t.Errorf("parseScope(%q) err = %v, want ErrBadScope", bad, err)
		}
	}
}
