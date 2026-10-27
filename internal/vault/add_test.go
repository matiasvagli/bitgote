package vault

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"sync"
	"testing"

	"github.com/matiasvagli/bitgote/internal/secret"
)

func TestAddNew(t *testing.T) {
	path := testPath(t)
	v := mustCreate(t, path)
	old := mustSecret(t, "p/e/KEPT", testVal)
	mustPut(t, v, old)
	mustSave(t, v)

	kept, err := v.AddNew([]secret.Secret{
		mustSecret(t, "p/e/NEW", testVal2),
		mustSecret(t, "p/e/KEPT", testVal2),
		mustSecret(t, "p/e/ALSO_NEW", testVal),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(kept, []secret.Ref{mustRef(t, "p/e/KEPT")}) {
		t.Errorf("kept = %v, want p/e/KEPT", kept)
	}
	// AddNew saved: another process sees the new ones and the old value.
	got := mustOpen(t, path)
	for ref, val := range map[string]string{"p/e/NEW": testVal2, "p/e/ALSO_NEW": testVal, "p/e/KEPT": testVal} {
		s, err := got.Get(mustRef(t, ref))
		if err != nil {
			t.Fatalf("%s: %v", ref, err)
		}
		if !s.Value.Equal(mustSecret(t, ref, val).Value) {
			t.Errorf("%s: wrong value", ref)
		}
	}
	if s, _ := got.Get(mustRef(t, "p/e/KEPT")); !s.Previous.IsZero() {
		t.Error("AddNew rotated an existing secret")
	}
}

func TestAddNewRejectsWhole(t *testing.T) {
	bad := mustSecret(t, "p/e/BAD", testVal)
	bad.Origin = "pasted"
	tests := []struct {
		name string
		ss   []secret.Secret
		want error
	}{
		{"invalid secret", []secret.Secret{mustSecret(t, "p/e/NEW", testVal), bad}, nil},
		{"same ref twice", []secret.Secret{mustSecret(t, "p/e/NEW", testVal), mustSecret(t, "p/e/NEW", testVal2)}, ErrInvalidSecret},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := testPath(t)
			v := mustCreate(t, path)
			_, err := v.AddNew(tt.ss)
			if err == nil || tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			assertNoLeak(t, err, testVal, testVal2)
			if _, err := v.Get(mustRef(t, "p/e/NEW")); !errors.Is(err, ErrNotFound) {
				t.Errorf("a rejected AddNew left p/e/NEW in memory: %v", err)
			}
		})
	}
}

func TestAddNewRollsBackOnConflict(t *testing.T) {
	path := testPath(t)
	v := mustCreate(t, path)
	other := mustOpen(t, path)
	mustPut(t, other, mustSecret(t, "p/e/OTHER", testVal))
	mustSave(t, other)

	_, err := v.AddNew([]secret.Secret{mustSecret(t, "p/e/NEW", testVal)})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("err = %v, want ErrConflict", err)
	}
	if _, err := v.Get(mustRef(t, "p/e/NEW")); !errors.Is(err, ErrNotFound) {
		t.Errorf("a failed save left p/e/NEW in memory: %v", err)
	}
}

func TestAddNewClosed(t *testing.T) {
	v := mustCreate(t, testPath(t))
	v.Close()
	if _, err := v.AddNew([]secret.Secret{mustSecret(t, "p/e/NEW", testVal)}); !errors.Is(err, ErrClosed) {
		t.Fatalf("err = %v, want ErrClosed", err)
	}
}

// With nothing new AddNew leaves the file alone: there's nothing to save.
func TestAddNewAllKept(t *testing.T) {
	path := testPath(t)
	v := mustCreate(t, path)
	mustPut(t, v, mustSecret(t, "p/e/KEPT", testVal))
	mustSave(t, v)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	kept, err := v.AddNew([]secret.Secret{mustSecret(t, "p/e/KEPT", testVal2)})
	if err != nil || len(kept) != 1 {
		t.Fatalf("kept = %v, err = %v", kept, err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, before) {
		t.Errorf("AddNew wrote the vault with nothing new (err %v)", err)
	}
}

// CheckNew reads the secrets map while AddNew writes it; only the lock
// keeps that safe, and only -race notices when it is missing.
func TestCheckNewConcurrentAddNew(t *testing.T) {
	v := mustCreate(t, testPath(t))
	var wg sync.WaitGroup
	for i := range 4 {
		s := mustSecret(t, "p/e/S"+string(rune('A'+i)), testVal)
		wg.Go(func() {
			if _, err := v.AddNew([]secret.Secret{s}); err != nil {
				t.Errorf("AddNew: %v", err)
			}
		})
		wg.Go(func() {
			if err := v.CheckNew([]secret.Secret{mustSecret(t, "p/e/OTHER", testVal2)}); err != nil {
				t.Errorf("CheckNew: %v", err)
			}
		})
	}
	wg.Wait()
}
