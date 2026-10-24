package vault

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestCreatePermissions(t *testing.T) {
	path := testPath(t)
	v := mustCreate(t, path)
	mustPut(t, v, mustSecret(t, "p/e/X", testVal))
	mustSave(t, v)
	if m := mode(t, path); m != 0o600 {
		t.Fatalf("vault file mode = %v, want 0600", m)
	}
	if m := mode(t, filepath.Dir(path)); m != os.ModeDir|0o700 {
		t.Fatalf("vault dir mode = %v, want 0700", m)
	}
}

func TestPermissiveUmaskDoesNotWidenModes(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	path := testPath(t)
	v := mustCreate(t, path)
	mustSave(t, v)
	if m := mode(t, path); m != 0o600 {
		t.Fatalf("vault file mode = %v, want 0600", m)
	}
	if m := mode(t, filepath.Dir(path)); m != os.ModeDir|0o700 {
		t.Fatalf("vault dir mode = %v, want 0700", m)
	}
}

func TestNoTempFilesLeft(t *testing.T) {
	path := testPath(t)
	v := mustCreate(t, path)
	mustPut(t, v, mustSecret(t, "p/e/X", testVal))
	mustSave(t, v)
	mustSave(t, v)
	if names := dirEntries(t, filepath.Dir(path)); len(names) != 1 || names[0] != "vault.age" {
		t.Fatalf("vault dir holds %v, want only vault.age", names)
	}
}

func TestFileIsEncrypted(t *testing.T) {
	path := testPath(t)
	v := mustCreate(t, path)
	mustPut(t, v, mustSecret(t, "zona/prod/API_KEY", testVal))
	mustSave(t, v)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{
		testVal,
		base64.StdEncoding.EncodeToString([]byte(testVal)),
		testPass,
		"zona/prod/API_KEY", // even the refs are private
	} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Fatalf("vault file contains %q in clear", leak)
		}
	}
}

func TestOpenRejectsInsecureFiles(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, path string)
	}{
		{"file readable by group", func(t *testing.T, path string) { chmod(t, path, 0o640) }},
		{"file readable by others", func(t *testing.T, path string) { chmod(t, path, 0o604) }},
		{"dir writable by group", func(t *testing.T, path string) { chmod(t, filepath.Dir(path), 0o770) }},
		{"dir writable by others", func(t *testing.T, path string) { chmod(t, filepath.Dir(path), 0o703) }},
		{"file is a symlink", func(t *testing.T, path string) {
			real := filepath.Join(filepath.Dir(path), "real.age")
			if err := os.Rename(path, real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, path); err != nil {
				t.Fatal(err)
			}
		}},
		{"dir is a symlink", func(t *testing.T, path string) {
			dir := filepath.Dir(path)
			real := dir + "-real"
			if err := os.Rename(dir, real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, dir); err != nil {
				t.Fatal(err)
			}
		}},
		{"file is a directory", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"file is a fifo", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := testPath(t)
			mustCreate(t, path).Close()
			tt.setup(t, path)
			if _, err := Open(path, []byte(testPass)); !errors.Is(err, ErrInsecure) {
				t.Fatalf("Open error = %v, want ErrInsecure", err)
			}
		})
	}
}

func TestCreateRejectsInsecureDir(t *testing.T) {
	path := testPath(t)
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	chmod(t, filepath.Dir(path), 0o777)
	if _, err := Create(path, []byte(testPass)); !errors.Is(err, ErrInsecure) {
		t.Fatalf("Create error = %v, want ErrInsecure", err)
	}
	if names := dirEntries(t, filepath.Dir(path)); len(names) != 0 {
		t.Fatalf("Create left %v in an insecure dir", names)
	}
}

func TestSaveFailureKeepsOriginal(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	path := testPath(t)
	v := mustCreate(t, path)
	mustPut(t, v, mustSecret(t, "p/e/KEPT", testVal))
	mustSave(t, v)

	dir := filepath.Dir(path)
	chmod(t, dir, 0o500)
	mustPut(t, v, mustSecret(t, "p/e/LOST", testVal))
	err := v.Save()
	chmod(t, dir, 0o700)
	if err == nil {
		t.Fatal("Save into a read-only dir succeeded")
	}

	got := mustOpen(t, path)
	if _, err := got.Get(mustRef(t, "p/e/KEPT")); err != nil {
		t.Fatalf("original content lost: %v", err)
	}
	if names := dirEntries(t, dir); len(names) != 1 {
		t.Fatalf("failed Save left %v", names)
	}
	// The handle is still usable once the problem is fixed.
	mustSave(t, v)
}

func TestSaveAfterFileRemoved(t *testing.T) {
	path := testPath(t)
	v := mustCreate(t, path)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	mustPut(t, v, mustSecret(t, "p/e/X", testVal))
	if err := v.Save(); !errors.Is(err, ErrConflict) {
		t.Fatalf("Save after the file vanished: error = %v, want ErrConflict", err)
	}
}

func chmod(t *testing.T, path string, m os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, m); err != nil {
		t.Fatal(err)
	}
}
