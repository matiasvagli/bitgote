package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/matiasvagli/bitgote/internal/secret"
)

func TestCreateOpenRoundTrip(t *testing.T) {
	path := testPath(t)
	v := mustCreate(t, path)

	rotated := mustSecret(t, "zona/prod/API_KEY", testVal)
	v2, _ := secret.NewValue([]byte(testVal2))
	if err := rotated.Rotate(v2, secret.OriginGenerated, t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	mustPut(t, v, rotated)
	mustPut(t, v, mustSecret(t, "zona/dev/DB_URL", "postgres://u:p@h/db"))
	if err := v.SetSeal("zona", testSeal); err != nil {
		t.Fatal(err)
	}
	mustSave(t, v)
	v.Close()

	got := mustOpen(t, path)
	s, err := got.Get(rotated.Ref)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Value.Equal(rotated.Value) || !s.Previous.Equal(rotated.Previous) {
		t.Fatal("value or previous did not survive the round trip")
	}
	if s.Ref != rotated.Ref || s.Origin != secret.OriginGenerated ||
		!s.CreatedAt.Equal(t0) || !s.UpdatedAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("metadata changed: %+v", s)
	}
	db, err := got.Get(mustRef(t, "zona/dev/DB_URL"))
	if err != nil || !db.Previous.IsZero() || db.Origin != secret.OriginSet {
		t.Fatalf("Get(DB_URL) = %+v, %v", db, err)
	}
	if seal, err := got.Seal("zona"); err != nil || seal != testSeal {
		t.Fatalf("Seal = %q, %v", seal, err)
	}
}

func TestCreateCopiesPassphrase(t *testing.T) {
	path := testPath(t)
	pass := []byte(testPass)
	v, err := Create(path, pass)
	if err != nil {
		t.Fatal(err)
	}
	clear(pass) // the caller wipes its buffer right after
	mustPut(t, v, mustSecret(t, "p/e/X", testVal))
	mustSave(t, v)
	v.Close()
	mustOpen(t, path)
}

func TestOpenWrongPassphrase(t *testing.T) {
	path := testPath(t)
	mustCreate(t, path)
	const wrong = "incorrect horse battery staple"
	_, err := Open(path, []byte(wrong))
	if !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("Open error = %v, want ErrWrongPassphrase", err)
	}
	assertNoLeak(t, err, wrong, testPass)
}

func TestCreatePassphraseRules(t *testing.T) {
	tests := []struct {
		name string
		pass string
		want error
	}{
		{"empty", "", ErrWeakPassphrase},
		{"eleven chars", "abcdefghijk", ErrWeakPassphrase},
		{"eleven runes in 22 bytes", strings.Repeat("ñ", 11), ErrWeakPassphrase},
		{"too long", strings.Repeat("a", maxPassLen+1), ErrInvalidPassphrase},
		{"invalid utf-8", "abcdefghijkl\xff", ErrInvalidPassphrase},
		{"escape sequence", "abcdefghijkl\x1b[A", ErrInvalidPassphrase},
		{"newline", "abcdefghijkl\n", ErrInvalidPassphrase},
		{"twelve chars", "abcdefghijkl", nil},
		{"twelve runes", strings.Repeat("ñ", 12), nil},
		{"spaces allowed", "mi bitgote es largo", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := testPath(t)
			v, err := Create(path, []byte(tt.pass))
			if tt.want == nil {
				if err != nil {
					t.Fatalf("Create unexpected error: %v", err)
				}
				v.Close()
				return
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("Create error = %v, want %v", err, tt.want)
			}
			if tt.pass != "" {
				assertNoLeak(t, err, tt.pass)
			}
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a rejected passphrase left a file behind: %v", err)
			}
		})
	}
}

func TestOpenPassphraseLimits(t *testing.T) {
	path := testPath(t)
	mustCreate(t, path)
	for _, pass := range []string{"", strings.Repeat("a", maxPassLen+1)} {
		if _, err := Open(path, []byte(pass)); !errors.Is(err, ErrInvalidPassphrase) {
			t.Fatalf("Open with %d-byte passphrase: error = %v, want ErrInvalidPassphrase", len(pass), err)
		}
	}
}

func TestCreateDoesNotOverwrite(t *testing.T) {
	path := testPath(t)
	v := mustCreate(t, path)
	mustPut(t, v, mustSecret(t, "p/e/X", testVal))
	mustSave(t, v)

	if _, err := Create(path, []byte("another long passphrase")); !errors.Is(err, ErrExists) {
		t.Fatalf("second Create error = %v, want ErrExists", err)
	}
	if _, err := mustOpen(t, path).Get(mustRef(t, "p/e/X")); err != nil {
		t.Fatalf("original vault was damaged: %v", err)
	}
}

func TestOpenMissing(t *testing.T) {
	missingDir := testPath(t)
	dir := filepath.Join(t.TempDir(), "bitgote")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	existingDir := filepath.Join(dir, "vault.age")
	for _, path := range []string{missingDir, existingDir} {
		if _, err := Open(path, []byte(testPass)); !errors.Is(err, ErrNoVault) {
			t.Fatalf("Open(%s) error = %v, want ErrNoVault", path, err)
		}
	}
}

func TestSaveConflict(t *testing.T) {
	path := testPath(t)
	mustCreate(t, path).Close()

	first := mustOpen(t, path)
	second := mustOpen(t, path)
	mustPut(t, first, mustSecret(t, "p/e/FIRST", testVal))
	mustSave(t, first)

	mustPut(t, second, mustSecret(t, "p/e/SECOND", testVal))
	if err := second.Save(); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale Save error = %v, want ErrConflict", err)
	}

	// The first handle saw its own write, so it can keep saving.
	mustPut(t, first, mustSecret(t, "p/e/THIRD", testVal))
	mustSave(t, first)

	got := mustOpen(t, path)
	for name, want := range map[string]bool{"FIRST": true, "SECOND": false, "THIRD": true} {
		_, err := got.Get(mustRef(t, "p/e/"+name))
		if (err == nil) != want {
			t.Fatalf("Get(%s) error = %v, want present=%v", name, err, want)
		}
	}
}

func TestDefaultPath(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/xdg/config")
	got, err := DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	if want := "/xdg/config/bitgote/vault.age"; got != want {
		t.Fatalf("DefaultPath = %q, want %q", got, want)
	}
}
