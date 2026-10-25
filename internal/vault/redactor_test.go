package vault

import (
	"errors"
	"sync"
	"testing"

	"github.com/matiasvagli/bitgote/internal/secret"
)

// The redactor knows every value in the vault: every project, and the
// previous value of a rotated secret, which may still work somewhere.
func TestRedactor(t *testing.T) {
	const otherVal = "ghp_OTHERPROJECTSECRET-55555"
	v := mustCreate(t, testPath(t))
	s := mustSecret(t, "zona/prod/TOKEN", testVal)
	rotated, err := secret.NewValue([]byte(testVal2))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Rotate(rotated, secret.OriginSet, t0); err != nil {
		t.Fatal(err)
	}
	mustPut(t, v, s)
	mustPut(t, v, mustSecret(t, "otro/dev/KEY", otherVal))

	r, err := v.Redactor()
	if err != nil {
		t.Fatalf("Redactor: %v", err)
	}
	for _, val := range []string{testVal, testVal2, otherVal} {
		if got := string(r.Redact([]byte("x " + val + " y"))); got != "x "+secret.Placeholder+" y" {
			t.Errorf("Redact left %q", got)
		}
	}
}

func TestRedactorEmpty(t *testing.T) {
	r, err := mustCreate(t, testPath(t)).Redactor()
	if err != nil {
		t.Fatalf("Redactor: %v", err)
	}
	if got := string(r.Redact([]byte("hola"))); got != "hola" {
		t.Errorf("Redact = %q, want hola", got)
	}
}

// Redactor reads the secrets map while Put writes it; only the lock keeps
// that safe, and only -race notices when it is missing.
func TestRedactorConcurrentPut(t *testing.T) {
	v := mustCreate(t, testPath(t))
	s := mustSecret(t, "zona/prod/TOKEN", testVal)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := v.Put(s); err != nil {
				t.Errorf("Put: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := v.Redactor(); err != nil {
				t.Errorf("Redactor: %v", err)
			}
		}()
	}
	wg.Wait()
}

func TestRedactorClosed(t *testing.T) {
	v := mustCreate(t, testPath(t))
	mustPut(t, v, mustSecret(t, "zona/prod/TOKEN", testVal))
	v.Close()
	if _, err := v.Redactor(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Redactor on closed vault error = %v, want ErrClosed", err)
	}
}
