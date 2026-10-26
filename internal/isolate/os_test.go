package isolate

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestOSCurrent(t *testing.T) {
	a, err := OS{}.Current()
	if err != nil {
		t.Fatal(err)
	}
	if a.UID != os.Getuid() || a.Name == "" || !filepath.IsAbs(a.Home) {
		t.Errorf("Current = %+v", a)
	}
	if !slices.Contains(a.Groups, os.Getgid()) {
		t.Errorf("groups %v lack the primary group %d", a.Groups, os.Getgid())
	}
}

func TestOSLookup(t *testing.T) {
	if _, err := (OS{}).Lookup("bitgote-no-such-user-xyz"); !errors.Is(err, ErrUserMissing) {
		t.Errorf("err = %v, want ErrUserMissing", err)
	}
	cur, _ := OS{}.Current()
	got, err := OS{}.Lookup(cur.Name)
	if err != nil || got.UID != cur.UID {
		t.Errorf("Lookup(%s) = %+v, %v", cur.Name, got, err)
	}
}

func TestOSStat(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}

	fi, err := OS{}.Stat(link)
	if err != nil || !fi.Mode.IsDir() || fi.Mode.Perm() != 0o750 || fi.UID != os.Getuid() {
		t.Errorf("Stat through a link = %+v, %v", fi, err)
	}
	fi, err = OS{}.Lstat(link)
	if err != nil || fi.Mode&fs.ModeSymlink == 0 {
		t.Errorf("Lstat of a link = %+v, %v", fi, err)
	}
	if _, err := (OS{}).Stat(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Stat of a missing path = %v, want ErrNotExist", err)
	}
}
