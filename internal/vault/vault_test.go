package vault

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/matiasvagli/bitgote/internal/secret"
)

const (
	testPass = "correct horse battery staple"
	testVal  = "sk-live-NOTAREALSECRET-0123456789"
	testVal2 = "sk-live-ROTATEDSECRET-9876543210"
	testSeal = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

var t0 = time.Date(2026, 10, 23, 12, 0, 0, 123456789, time.UTC)

func TestMain(m *testing.M) {
	// Real vaults use 2^18; tests would take minutes with it.
	scryptWorkFactor = 10
	os.Exit(m.Run())
}

func testPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "bitgote", "vault.age")
}

func mustRef(t *testing.T, s string) secret.Ref {
	t.Helper()
	r, err := secret.ParseRef(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func mustSecret(t *testing.T, ref, val string) secret.Secret {
	t.Helper()
	v, err := secret.NewValue([]byte(val))
	if err != nil {
		t.Fatal(err)
	}
	s, err := secret.New(mustRef(t, ref), v, secret.OriginSet, t0)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustCreate(t *testing.T, path string) *Vault {
	t.Helper()
	v, err := Create(path, []byte(testPass))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Cleanup(func() { v.Close() })
	return v
}

func mustOpen(t *testing.T, path string) *Vault {
	t.Helper()
	v, err := Open(path, []byte(testPass))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { v.Close() })
	return v
}

func mustPut(t *testing.T, v *Vault, s secret.Secret) {
	t.Helper()
	if err := v.Put(s); err != nil {
		t.Fatalf("Put(%s): %v", s.Ref, err)
	}
}

func mustSave(t *testing.T, v *Vault) {
	t.Helper()
	if err := v.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
}

// assertNoLeak fails if err's text contains any of the given strings.
func assertNoLeak(t *testing.T, err error, secrets ...string) {
	t.Helper()
	if err == nil {
		return
	}
	for _, s := range secrets {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error leaks %q: %v", s, err)
		}
	}
}

func TestGetDelete(t *testing.T) {
	path := testPath(t)
	v := mustCreate(t, path)
	ref := mustRef(t, "p/e/X")
	if _, err := v.Get(ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get on empty vault error = %v, want ErrNotFound", err)
	}
	if err := v.Delete(ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete of missing ref error = %v, want ErrNotFound", err)
	}
	mustPut(t, v, mustSecret(t, "p/e/X", testVal))
	mustPut(t, v, mustSecret(t, "p/e/Y", testVal))
	if err := v.Delete(ref); err != nil {
		t.Fatal(err)
	}
	mustSave(t, v)
	v.Close()

	got := mustOpen(t, path)
	if _, err := got.Get(ref); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted secret came back: %v", err)
	}
	if _, err := got.Get(mustRef(t, "p/e/Y")); err != nil {
		t.Fatalf("Delete removed the wrong secret: %v", err)
	}
}

func TestPutRejectsInvalid(t *testing.T) {
	v := mustCreate(t, testPath(t))
	valid := func() secret.Secret { return mustSecret(t, "p/e/X", testVal) }
	tests := []struct {
		name   string
		mutate func(*secret.Secret)
	}{
		{"bad ref", func(s *secret.Secret) { s.Ref.Name = "1X" }},
		{"zero value", func(s *secret.Secret) { s.Value = secret.Value{} }},
		{"bad origin", func(s *secret.Secret) { s.Origin = "pasted" }},
		{"zero created_at", func(s *secret.Secret) { s.CreatedAt = time.Time{} }},
		{"updated before created", func(s *secret.Secret) { s.UpdatedAt = t0.Add(-time.Second) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := valid()
			tt.mutate(&s)
			if err := v.Put(s); err == nil {
				t.Fatal("Put accepted an invalid secret")
			}
			if _, err := v.Get(valid().Ref); !errors.Is(err, ErrNotFound) {
				t.Fatal("a rejected Put changed the vault")
			}
		})
	}
}

func TestList(t *testing.T) {
	v := mustCreate(t, testPath(t))
	rotated := mustSecret(t, "a/prod/TOKEN", testVal)
	nv, _ := secret.NewValue([]byte(testVal2))
	if err := rotated.Rotate(nv, secret.OriginSet, t0); err != nil {
		t.Fatal(err)
	}
	for _, s := range []secret.Secret{
		mustSecret(t, "b/prod/X", testVal),
		rotated,
		mustSecret(t, "a/dev/TOKEN", testVal),
		mustSecret(t, "ab/prod/X", testVal),
	} {
		mustPut(t, v, s)
	}

	refs := func(infos []Info) string {
		var out []string
		for _, i := range infos {
			out = append(out, i.Ref.String())
		}
		return strings.Join(out, " ")
	}
	got, err := v.List("a")
	if err != nil {
		t.Fatal(err)
	}
	if want := "a/dev/TOKEN a/prod/TOKEN"; refs(got) != want {
		t.Fatalf("List(a) = %s, want %s", refs(got), want)
	}
	if got[0].HasPrevious || !got[1].HasPrevious {
		t.Fatalf("HasPrevious wrong: %+v", got)
	}
	all, err := v.List("")
	if err != nil {
		t.Fatal(err)
	}
	if want := "a/dev/TOKEN a/prod/TOKEN ab/prod/X b/prod/X"; refs(all) != want {
		t.Fatalf("List() = %s, want %s", refs(all), want)
	}
	if _, err := v.List("Bad!"); !errors.Is(err, secret.ErrInvalidRef) {
		t.Fatalf("List(Bad!) error = %v, want ErrInvalidRef", err)
	}
}

func TestSeals(t *testing.T) {
	v := mustCreate(t, testPath(t))
	if seal, err := v.Seal("zona"); err != nil || seal != "" {
		t.Fatalf("Seal of unsealed project = %q, %v", seal, err)
	}
	for _, fp := range []string{
		"",
		testSeal[:63],
		testSeal + "0",
		strings.ToUpper(testSeal),
		"g" + testSeal[1:],
	} {
		if err := v.SetSeal("zona", fp); !errors.Is(err, ErrInvalidSeal) {
			t.Fatalf("SetSeal(%q) error = %v, want ErrInvalidSeal", fp, err)
		}
	}
	if err := v.SetSeal("Zona", testSeal); !errors.Is(err, secret.ErrInvalidRef) {
		t.Fatalf("SetSeal on invalid project error = %v, want ErrInvalidRef", err)
	}
	if _, err := v.Seal("Zona"); !errors.Is(err, secret.ErrInvalidRef) {
		t.Fatalf("Seal on invalid project error = %v, want ErrInvalidRef", err)
	}
	if err := v.SetSeal("zona", testSeal); err != nil {
		t.Fatal(err)
	}
	if seal, _ := v.Seal("zona"); seal != testSeal {
		t.Fatalf("Seal = %q", seal)
	}
}

func TestClosed(t *testing.T) {
	v := mustCreate(t, testPath(t))
	s := mustSecret(t, "p/e/X", testVal)
	mustPut(t, v, s)
	key := v.key.b
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if strings.Trim(string(key), "\x00") != "" {
		t.Error("Close did not wipe the passphrase")
	}
	if err := v.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	_, getErr := v.Get(s.Ref)
	_, listErr := v.List("p")
	_, sealErr := v.Seal("p")
	for name, err := range map[string]error{
		"Get":     getErr,
		"Put":     v.Put(s),
		"Delete":  v.Delete(s.Ref),
		"List":    listErr,
		"Seal":    sealErr,
		"SetSeal": v.SetSeal("p", testSeal),
		"Save":    v.Save(),
	} {
		if !errors.Is(err, ErrClosed) {
			t.Errorf("%s after Close error = %v, want ErrClosed", name, err)
		}
	}
}

func TestVaultDoesNotPrintSecrets(t *testing.T) {
	v := mustCreate(t, testPath(t))
	mustPut(t, v, mustSecret(t, "p/e/X", testVal))
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q"} {
		out := fmt.Sprintf(verb, v)
		for _, leak := range []string{testVal, testPass, fmt.Sprintf("%x", testVal), fmt.Sprintf("%x", testPass)} {
			if strings.Contains(out, leak) {
				t.Fatalf("fmt %s of *Vault leaks: %s", verb, out)
			}
		}
	}
}
