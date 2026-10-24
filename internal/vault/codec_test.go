package vault

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"
)

// writeAgeFile stores plaintext encrypted to r, the way a buggy or foreign
// writer could have left it.
func writeAgeFile(t *testing.T, path string, plaintext []byte, r age.Recipient) {
	t.Helper()
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func scryptRecipient(t *testing.T, pass string) *age.ScryptRecipient {
	t.Helper()
	r, err := age.NewScryptRecipient(pass)
	if err != nil {
		t.Fatal(err)
	}
	r.SetWorkFactor(scryptWorkFactor)
	return r
}

func TestOpenRejectsBadPlaintext(t *testing.T) {
	const marker = "SUPERSECRETMARKER"
	b64 := base64.StdEncoding.EncodeToString([]byte(testVal))
	entry := func(fields string) string {
		return `{"version":1,"secrets":{"p/e/X":{` + fields + `}}}`
	}
	good := `"value":"` + b64 + `","origin":"set","created_at":"2026-10-23T12:00:00Z","updated_at":"2026-10-23T12:00:00Z"`
	tests := []struct {
		name      string
		plaintext string
	}{
		{"not json", marker},
		{"empty", ""},
		{"version 2", `{"version":2,"secrets":{}}`},
		{"missing version", `{"secrets":{}}`},
		{"unknown top field", `{"version":1,"secrets":{},"` + marker + `":1}`},
		{"unknown entry field", entry(good + `,"` + marker + `":1}`)},
		{"trailing data", `{"version":1}{"version":1}`},
		{"bad ref", `{"version":1,"secrets":{"` + marker + `/e/X":{` + good + `}}}`},
		{"value is a number", entry(`"value":12345678901234567,"origin":"set"`)},
		{"value is not base64", entry(`"value":"` + marker + `!!","origin":"set"`)},
		{"value too short", entry(strings.Replace(good, b64, base64.StdEncoding.EncodeToString([]byte("short")), 1))},
		{"missing value", entry(`"origin":"set","created_at":"2026-10-23T12:00:00Z","updated_at":"2026-10-23T12:00:00Z"`)},
		{"previous too short", entry(good + `,"previous":"` + base64.StdEncoding.EncodeToString([]byte("short")) + `"`)},
		{"bad origin", entry(strings.Replace(good, `"set"`, `"pasted"`, 1))},
		{"missing created_at", entry(strings.Replace(good, `"created_at":"2026-10-23T12:00:00Z",`, "", 1))},
		{"updated before created", entry(strings.Replace(good, `"updated_at":"2026-10-23T12:00:00Z"`, `"updated_at":"2026-10-22T12:00:00Z"`, 1))},
		{"bad seal", `{"version":1,"secrets":{},"seals":{"p":"` + marker + `"}}`},
		{"bad seal project", `{"version":1,"secrets":{},"seals":{"P":"` + testSeal + `"}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := testPath(t)
			writeAgeFile(t, path, []byte(tt.plaintext), scryptRecipient(t, testPass))
			_, err := Open(path, []byte(testPass))
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Open error = %v, want ErrCorrupt", err)
			}
			assertNoLeak(t, err, marker, testVal, b64, "12345678901234567", "'"+marker[:1]+"'")
		})
	}
}

func TestOpenAcceptsMinimalFile(t *testing.T) {
	path := testPath(t)
	writeAgeFile(t, path, []byte(`{"version":1,"secrets":null}`), scryptRecipient(t, testPass))
	v := mustOpen(t, path)
	if infos, err := v.List(""); err != nil || len(infos) != 0 {
		t.Fatalf("List = %v, %v", infos, err)
	}
}

func TestOpenRejectsDamagedCiphertext(t *testing.T) {
	path := testPath(t)
	v := mustCreate(t, path)
	mustPut(t, v, mustSecret(t, "p/e/X", testVal))
	mustSave(t, v)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	flipped := bytes.Clone(good)
	flipped[len(flipped)-20] ^= 1

	tests := map[string][]byte{
		"empty":       {},
		"garbage":     []byte("this is not an age file at all\n"),
		"truncated":   good[:len(good)-10],
		"flipped bit": flipped,
		"header only": good[:bytes.Index(good, []byte("\n---"))+1],
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Open(path, []byte(testPass))
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("Open error = %v, want ErrCorrupt", err)
			}
		})
	}
}

func TestOpenRejectsNonPassphraseFile(t *testing.T) {
	path := testPath(t)
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	writeAgeFile(t, path, []byte(`{"version":1,"secrets":{}}`), id.Recipient())
	_, err = Open(path, []byte(testPass))
	if !errors.Is(err, ErrCorrupt) || errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("Open error = %v, want ErrCorrupt (not a passphrase problem)", err)
	}
}

func TestOpenEnforcesMaxWorkFactor(t *testing.T) {
	path := testPath(t)
	mustCreate(t, path).Close()
	old := maxScryptWorkFactor
	maxScryptWorkFactor = scryptWorkFactor - 1
	defer func() { maxScryptWorkFactor = old }()
	_, err := Open(path, []byte(testPass))
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Open error = %v, want ErrCorrupt", err)
	}
}

func TestFileUsesConfiguredWorkFactor(t *testing.T) {
	path := testPath(t)
	mustCreate(t, path).Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Header stanza: "-> scrypt <salt> <logN>".
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) == 4 && f[0] == "->" && f[1] == "scrypt" {
			if f[3] != strconv.Itoa(scryptWorkFactor) {
				t.Fatalf("work factor = %s, want %d", f[3], scryptWorkFactor)
			}
			return
		}
	}
	t.Fatal("no scrypt stanza in the header")
}

func TestSizeLimits(t *testing.T) {
	old := maxFileSize
	defer func() { maxFileSize = old }()

	path := testPath(t)
	v := mustCreate(t, path)
	mustPut(t, v, mustSecret(t, "p/e/X", strings.Repeat("x", 2048)))
	mustSave(t, v)

	maxFileSize = 1024
	mustPut(t, v, mustSecret(t, "p/e/Y", testVal))
	if err := v.Save(); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Save error = %v, want ErrTooLarge", err)
	}
	_, err := Open(path, []byte(testPass))
	if !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("Open of an oversized file: error = %v, want ErrCorrupt for the size", err)
	}
}
