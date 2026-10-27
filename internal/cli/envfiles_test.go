package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestEnvFilesPath(t *testing.T) {
	home := testEnv(t)
	got, err := envFilesPath()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, "state", "bitgote", "envfiles.json"); got != want {
		t.Errorf("envFilesPath = %q, want %q", got, want)
	}
	t.Setenv("XDG_STATE_HOME", "relative")
	got, err = envFilesPath()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, ".local", "state", "bitgote", "envfiles.json"); got != want {
		t.Errorf("with a relative XDG_STATE_HOME, envFilesPath = %q, want %q", got, want)
	}
}

func envFilesFor(t *testing.T) string {
	t.Helper()
	testEnv(t)
	path, err := envFilesPath()
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// The list keeps each file once, in the order they were imported, private to
// the human.
func TestEnvFilesRoundTrip(t *testing.T) {
	path := envFilesFor(t)
	got, err := readEnvFiles(path)
	if err != nil || got != nil {
		t.Fatalf("missing list = %v, %v; want empty", got, err)
	}
	if fileExists(path) {
		t.Error("reading created the list")
	}
	for _, f := range []string{"/home/human/b/.env", "/home/human/a/.env", "/home/human/b/.env"} {
		if err := addEnvFile(path, f); err != nil {
			t.Fatalf("add %s: %v", f, err)
		}
	}
	got, err = readEnvFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/home/human/b/.env", "/home/human/a/.env"}; !slices.Equal(got, want) {
		t.Errorf("list = %q, want %q", got, want)
	}
	for p, want := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s mode = %v, want %v", p, fi.Mode().Perm(), want)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".envfiles*")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

// writeEnvFiles leaves raw content where the list goes, 0600.
func writeEnvFiles(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Only what addEnvFile writes is read back: a list that was changed by hand or
// broken stops run instead of checking fewer files.
func TestReadEnvFilesRejects(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{"not json", "/home/human/.env\n"},
		{"null", "null\n"},
		{"no files", "{}\n"},
		{"null files", `{"files":null}` + "\n"},
		{"empty files", `{"files":[]}` + "\n"},
		{"cut short", `{"files":["/home/human/.env"`},
		{"unknown field", `{"files":["/home/human/.env"],"skip":true}` + "\n"},
		{"trailing data", `{"files":["/home/human/.env"]}{"files":["/x"]}` + "\n"},
		{"not a list", `{"files":"/home/human/.env"}` + "\n"},
		{"relative", `{"files":["app/.env"]}` + "\n"},
		{"not clean", `{"files":["/home/human/app/../.env"]}` + "\n"},
		{"empty path", `{"files":[""]}` + "\n"},
		{"nul", `{"files":["/home/human/.env\u0000"]}` + "\n"},
		{"repeated path", `{"files":["/home/human/.env","/home/human/.env"]}` + "\n"},
		// json reads these as the list addEnvFile writes, but they aren't
		// its bytes: someone else wrote them.
		{"key in capitals", `{"FILES":["/home/human/.env"]}` + "\n"},
		{"repeated key", `{"files":["/x/.env"],"files":["/home/human/.env"]}` + "\n"},
		{"spaces", `{ "files": ["/home/human/.env"] }` + "\n"},
		{"escaped slash", `{"files":["\/home/human/.env"]}` + "\n"},
		{"no final newline", `{"files":["/home/human/.env"]}`},
		// Valid JSON one byte over the limit: only the size check stops it.
		{"too large", `{"files":["/` + strings.Repeat("a", maxEnvFilesLen-15) + `"]}` + "\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := envFilesFor(t)
			writeEnvFiles(t, path, tt.content)
			if got, err := readEnvFiles(path); !errors.Is(err, ErrBadEnvFiles) || got != nil {
				t.Errorf("read = %q, %v; want ErrBadEnvFiles", got, err)
			}
		})
	}
}

// Whoever else can write in the state dir can delete the list, and no list
// reads as an empty one: the dir has to be private too.
func TestReadEnvFilesRejectsTheFile(t *testing.T) {
	const valid = `{"files":["/home/human/.env"]}` + "\n"
	tests := []struct {
		name  string
		setup func(t *testing.T, path string)
	}{
		{"others can write in the dir", func(t *testing.T, path string) {
			writeEnvFiles(t, path, valid)
			os.Chmod(filepath.Dir(path), 0o777)
		}},
		{"others can write in the dir, no list", func(t *testing.T, path string) {
			os.MkdirAll(filepath.Dir(path), 0o700)
			os.Chmod(filepath.Dir(path), 0o777)
		}},
		{"group can read the dir", func(t *testing.T, path string) {
			os.MkdirAll(filepath.Dir(path), 0o700)
			os.Chmod(filepath.Dir(path), 0o750)
		}},
		{"dir is a link", func(t *testing.T, path string) {
			target := filepath.Join(t.TempDir(), "state")
			writeEnvFiles(t, filepath.Join(target, filepath.Base(path)), valid)
			os.MkdirAll(filepath.Dir(filepath.Dir(path)), 0o700)
			if err := os.Symlink(target, filepath.Dir(path)); err != nil {
				t.Fatal(err)
			}
		}},
		{"dir is a file", func(t *testing.T, path string) {
			writeEnvFiles(t, filepath.Dir(path)+".x", valid)
			if err := os.Rename(filepath.Dir(path)+".x", filepath.Dir(path)); err != nil {
				t.Fatal(err)
			}
		}},
		{"group can read", func(t *testing.T, path string) {
			writeEnvFiles(t, path, valid)
			os.Chmod(path, 0o640)
		}},
		{"link", func(t *testing.T, path string) {
			target := filepath.Join(t.TempDir(), "list.json")
			writeEnvFiles(t, target, valid)
			os.MkdirAll(filepath.Dir(path), 0o700)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}},
		{"directory", func(t *testing.T, path string) {
			if err := os.MkdirAll(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"fifo", func(t *testing.T, path string) {
			os.MkdirAll(filepath.Dir(path), 0o700)
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := envFilesFor(t)
			tt.setup(t, path)
			done := make(chan error, 1)
			go func() {
				_, err := readEnvFiles(path)
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, ErrBadEnvFiles) {
					t.Errorf("err = %v, want ErrBadEnvFiles", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("reading the list blocked")
			}
		})
	}
}

// Only a dir that is not there means no list: a dir that can't be looked at
// stops run too.
func TestReadEnvFilesNeedsToSeeTheDir(t *testing.T) {
	path := envFilesFor(t)
	if err := os.WriteFile(filepath.Dir(filepath.Dir(path)), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readEnvFiles(path); err == nil {
		t.Errorf("read = %q, nil; want an error", got)
	}
}

// A broken list is not replaced: that would drop the files it had.
func TestAddEnvFileLeavesABrokenListAlone(t *testing.T) {
	path := envFilesFor(t)
	const broken = `{"files":["/home/human/.env"`
	writeEnvFiles(t, path, broken)
	if err := addEnvFile(path, "/home/human/other/.env"); !errors.Is(err, ErrBadEnvFiles) {
		t.Errorf("err = %v, want ErrBadEnvFiles", err)
	}
	if got, _ := os.ReadFile(path); string(got) != broken {
		t.Errorf("the broken list was rewritten: %s", got)
	}
}

// What can't be read back is not written.
func TestAddEnvFileRefuses(t *testing.T) {
	tests := []struct {
		name    string
		file    string
		wantErr error
	}{
		{"relative", "app/.env", ErrEnvFilePath},
		{"not clean", "/home/human/./.env", ErrEnvFilePath},
		{"empty", "", ErrEnvFilePath},
		{"nul", "/home/human/.env\x00", ErrEnvFilePath},
		{"invalid utf-8", "/home/human/\xff/.env", ErrEnvFilePath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := envFilesFor(t)
			if err := addEnvFile(path, "/home/human/first/.env"); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(path)
			if err := addEnvFile(path, tt.file); !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
				t.Errorf("list changed to %s", after)
			}
		})
	}
}

// The longest list addEnvFile writes is one readEnvFiles reads back: one
// byte more is refused, not written for run to reject.
func TestAddEnvFileUpToTheLimit(t *testing.T) {
	const first = "/home/human/first/.env"
	empty, err := encodeEnvFiles([]string{first, ""})
	if err != nil {
		t.Fatal(err)
	}
	fits := "/" + strings.Repeat("a", maxEnvFilesLen-len(empty)-1)
	tests := []struct {
		name    string
		file    string
		wantErr error
	}{
		{"fits", fits, nil},
		{"one byte over", fits + "a", ErrEnvFilesFull},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := envFilesFor(t)
			if err := addEnvFile(path, first); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(path)
			if err := addEnvFile(path, tt.file); !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			got, err := readEnvFiles(path)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{first, tt.file}
			if tt.wantErr != nil {
				if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
					t.Errorf("list changed to %d bytes", len(after))
				}
				want = want[:1]
			}
			if !slices.Equal(got, want) {
				t.Errorf("list has %d files, want %d", len(got), len(want))
			}
		})
	}
}

// The list goes in a directory only the human can enter.
func TestAddEnvFileWantsAPrivateDir(t *testing.T) {
	path := envFilesFor(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	err := addEnvFile(path, "/home/human/.env")
	if !errors.Is(err, ErrBadEnvFiles) {
		t.Errorf("err = %v, want ErrBadEnvFiles", err)
	}
	if err != nil && strings.Contains(err.Error(), "proxy") {
		t.Errorf("error %q talks about the proxy", err)
	}
	if fileExists(path) {
		t.Error("wrote the list in an open directory")
	}
}

// A link where the list goes is not followed when writing either.
func TestAddEnvFileDoesNotFollowALink(t *testing.T) {
	path := envFilesFor(t)
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	os.MkdirAll(filepath.Dir(path), 0o700)
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := addEnvFile(path, "/home/human/.env"); !errors.Is(err, ErrBadEnvFiles) {
		t.Errorf("err = %v, want ErrBadEnvFiles", err)
	}
	if fileExists(target) {
		t.Error("wrote through the link")
	}
}

// Two imports at once both end up in the list: the lock keeps one from
// replacing the list with a copy that lacks the other's file.
func TestAddEnvFileKeepsConcurrentImports(t *testing.T) {
	path := envFilesFor(t)
	var want []string
	for i := range 16 {
		want = append(want, fmt.Sprintf("/home/human/app%d/.env", i))
	}
	errs := make([]error, len(want))
	var wg sync.WaitGroup
	for i, file := range want {
		wg.Go(func() { errs[i] = addEnvFile(path, file) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	got, err := readEnvFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("list has %d of %d files: %q", len(got), len(want), got)
	}
}

// A replace that fails leaves no temp file behind.
func TestReplaceFileCleansUpOnFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "envfiles.json")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := replaceFile(path, []byte(`{"files":["/home/human/.env"]}`)); err == nil {
		t.Fatal("renamed a file over a directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "envfiles.json" {
			t.Errorf("left %s behind", e.Name())
		}
	}
}
