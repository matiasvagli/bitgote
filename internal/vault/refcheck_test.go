package vault

import (
	"errors"
	"testing"

	"github.com/matiasvagli/bitgote/internal/secret"
)

const heldVal = "hunter2hunter2"

func rotated(t *testing.T, ref, from, to string) secret.Secret {
	t.Helper()
	s := mustSecret(t, ref, from)
	if err := s.Rotate(mustSecret(t, ref, to).Value, secret.OriginSet, t0); err != nil {
		t.Fatal(err)
	}
	return s
}

// References are shown uncovered, in ls, errors and the audit log: none may
// hold a value of the vault, in any form the proxy hides, whichever secret
// came first.
func TestRefHoldsValue(t *testing.T) {
	tests := []struct {
		name string
		seed []secret.Secret
		add  secret.Secret
		want error
	}{
		{"name holds its own value", nil, mustSecret(t, "p/e/POSTGRES_USER", "postgres"), ErrRefHoldsValue},
		{"project is its value", nil, mustSecret(t, "postgres/prod/USER", "postgres"), ErrRefHoldsValue},
		{"environment is its value", nil, mustSecret(t, "app/stagingx/USER", "stagingx"), ErrRefHoldsValue},
		{"across environment and name", nil, mustSecret(t, "app/prod/USER", "prod/user"), ErrRefHoldsValue},
		{"in base64", nil, mustSecret(t, "p/e/X_aHVudGVyMmh1bnRlcjI", heldVal), ErrRefHoldsValue},
		{"in hex", nil, mustSecret(t, "p/e/X_68756e7465723268756e74657232", heldVal), ErrRefHoldsValue},
		{"name holds another's value",
			[]secret.Secret{mustSecret(t, "p/e/DB_PASS", heldVal)},
			mustSecret(t, "q/e/HUNTER2HUNTER2", testVal), ErrRefHoldsValue},
		{"name holds another's previous value",
			[]secret.Secret{rotated(t, "p/e/DB_PASS", heldVal, testVal2)},
			mustSecret(t, "q/e/HUNTER2HUNTER2", testVal), ErrRefHoldsValue},
		{"value is in another's name",
			[]secret.Secret{mustSecret(t, "p/e/HUNTER2HUNTER2", testVal)},
			mustSecret(t, "q/e/DB_PASS", heldVal), ErrRefHoldsValue},
		{"rotated into a value another's name holds",
			[]secret.Secret{mustSecret(t, "p/e/HUNTER2HUNTER2", testVal), mustSecret(t, "p/e/DB_PASS", testVal2)},
			rotated(t, "p/e/DB_PASS", testVal2, heldVal), ErrRefHoldsValue},
		{"unrelated", []secret.Secret{mustSecret(t, "p/e/A", testVal)}, mustSecret(t, "p/e/B", testVal2), nil},
		{"rotated", []secret.Secret{mustSecret(t, "p/e/A", testVal)}, rotated(t, "p/e/A", testVal, testVal2), nil},
	}
	ops := map[string]func(*Vault, secret.Secret) error{
		"Put": func(v *Vault, s secret.Secret) error { return v.Put(s) },
		"AddNew": func(v *Vault, s secret.Secret) error {
			_, err := v.AddNew([]secret.Secret{s})
			return err
		},
		"CheckNew": func(v *Vault, s secret.Secret) error { return v.CheckNew([]secret.Secret{s}) },
	}
	for _, tt := range tests {
		for op, do := range ops {
			t.Run(op+"/"+tt.name, func(t *testing.T) {
				path := testPath(t)
				v := mustCreate(t, path)
				for _, s := range tt.seed {
					mustPut(t, v, s)
				}
				mustSave(t, v)
				before, _ := v.Get(tt.add.Ref)
				if op != "Put" && !before.Value.IsZero() {
					t.Skip("AddNew keeps a secret already in the vault")
				}

				err := do(v, tt.add)
				if !errors.Is(err, tt.want) || (err == nil) != (tt.want == nil) {
					t.Fatalf("err = %v, want %v", err, tt.want)
				}
				if err == nil {
					return
				}
				assertNoLeak(t, err, heldVal, "hunter2", "postgres", "stagingx", "prod/user", testVal, testVal2, "HUNTER2", "DB_PASS", "USER")
				for name, got := range map[string]*Vault{"in memory": v, "on disk": mustOpen(t, path)} {
					s, err := got.Get(tt.add.Ref)
					switch {
					case before.Value.IsZero() && !errors.Is(err, ErrNotFound):
						t.Errorf("%s: a refused secret is there: %v", name, err)
					case !before.Value.IsZero() && !s.Value.Equal(before.Value):
						t.Errorf("%s: a refused secret replaced the old one", name)
					}
				}
			})
		}
	}
}

// Only what AddNew adds counts: a secret it keeps is not stored, so its
// value can't show up in a name.
func TestAddNewRefHoldsValue(t *testing.T) {
	tests := []struct {
		name string
		ss   []secret.Secret
		want error
	}{
		{"one name holds another's value",
			[]secret.Secret{mustSecret(t, "p/e/DB_PASS", heldVal), mustSecret(t, "p/e/HUNTER2HUNTER2", testVal)}, ErrRefHoldsValue},
		{"the other way around",
			[]secret.Secret{mustSecret(t, "p/e/HUNTER2HUNTER2", testVal), mustSecret(t, "p/e/DB_PASS", heldVal)}, ErrRefHoldsValue},
		// Names are checked one by one: a value only across two is in none.
		{"a value only across two names",
			[]secret.Secret{mustSecret(t, "p/e/X_HUNTER", "hunterp/e/y"), mustSecret(t, "p/e/Y", testVal2)}, nil},
		{"the value of one kept",
			[]secret.Secret{mustSecret(t, "p/e/KEPT", heldVal), mustSecret(t, "p/e/HUNTER2HUNTER2", testVal2)}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := testPath(t)
			v := mustCreate(t, path)
			mustPut(t, v, mustSecret(t, "p/e/KEPT", testVal))
			mustSave(t, v)

			_, err := v.AddNew(tt.ss)
			if !errors.Is(err, tt.want) || (err == nil) != (tt.want == nil) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if err == nil {
				return
			}
			assertNoLeak(t, err, heldVal, "HUNTER2", "DB_PASS")
			for _, ref := range []string{"p/e/DB_PASS", "p/e/HUNTER2HUNTER2"} {
				if _, err := mustOpen(t, path).Get(mustRef(t, ref)); !errors.Is(err, ErrNotFound) {
					t.Errorf("%s was saved: %v", ref, err)
				}
			}
		})
	}
}

// A reference let in before the check, or from an older vault, blocks only
// the secrets it involves, so the rest of the vault still works and it can
// be removed.
func TestRefHoldsValueOnlyNewPairs(t *testing.T) {
	v := mustCreate(t, testPath(t))
	bad := mustSecret(t, "p/e/HUNTER2HUNTER2", heldVal)
	v.secrets[bad.Ref] = bad

	if err := v.Put(mustSecret(t, "p/e/OTHER", testVal)); err != nil {
		t.Errorf("Put of an unrelated secret: %v", err)
	}
	if _, err := v.AddNew([]secret.Secret{mustSecret(t, "p/e/ANOTHER", testVal2)}); err != nil {
		t.Errorf("AddNew of an unrelated secret: %v", err)
	}
	// Rotating keeps the value it held as the previous one, which the proxy
	// still hides.
	if err := v.Put(rotated(t, bad.Ref.String(), heldVal, testVal)); !errors.Is(err, ErrRefHoldsValue) {
		t.Errorf("Put of it rotated: %v, want ErrRefHoldsValue", err)
	}
	// Replacing drops the value it held.
	if err := v.Put(mustSecret(t, bad.Ref.String(), testVal)); err != nil {
		t.Errorf("Put of it replaced: %v", err)
	}
	if err := v.Delete(bad.Ref); err != nil {
		t.Errorf("Delete: %v", err)
	}
}

// A secret whose value can't be checked, as one with no value, refuses
// every new one.
func TestRefHoldsValueFailsClosed(t *testing.T) {
	v := mustCreate(t, testPath(t))
	empty := mustSecret(t, "p/e/EMPTY", testVal)
	empty.Value = secret.Value{}
	v.secrets[empty.Ref] = empty

	if err := v.Put(mustSecret(t, "p/e/OTHER", testVal2)); err == nil {
		t.Error("Put went on without checking the references")
	}
}

// CheckNew answers what AddNew would, before asking the human, and stores
// nothing.
func TestCheckNew(t *testing.T) {
	path := testPath(t)
	v := mustCreate(t, path)
	mustPut(t, v, mustSecret(t, "p/e/KEPT", heldVal))
	mustSave(t, v)

	tests := []struct {
		name string
		ss   []secret.Secret
		want error
	}{
		{"new and kept", []secret.Secret{mustSecret(t, "p/e/NEW", testVal), mustSecret(t, "p/e/KEPT", testVal2)}, nil},
		{"a name holds a value of the vault", []secret.Secret{mustSecret(t, "p/e/X_HUNTER2HUNTER2", testVal)}, ErrRefHoldsValue},
		{"two new ones clash", []secret.Secret{mustSecret(t, "p/e/DB", "abcdefghij"), mustSecret(t, "p/e/X_ABCDEFGHIJ", testVal)}, ErrRefHoldsValue},
		{"given twice", []secret.Secret{mustSecret(t, "p/e/NEW", testVal), mustSecret(t, "p/e/NEW", testVal2)}, ErrInvalidSecret},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := v.CheckNew(tt.ss)
			if !errors.Is(err, tt.want) || (err == nil) != (tt.want == nil) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if err != nil {
				assertNoLeak(t, err, heldVal, "HUNTER2", "abcdefghij", "ABCDEFGHIJ")
			}
			for name, got := range map[string]*Vault{"in memory": v, "on disk": mustOpen(t, path)} {
				for _, ref := range []string{"p/e/NEW", "p/e/DB", "p/e/X_HUNTER2HUNTER2", "p/e/X_ABCDEFGHIJ"} {
					if _, err := got.Get(mustRef(t, ref)); !errors.Is(err, ErrNotFound) {
						t.Errorf("%s: CheckNew stored %s", name, ref)
					}
				}
				if s, _ := got.Get(mustRef(t, "p/e/KEPT")); !s.Value.Equal(mustSecret(t, "p/e/KEPT", heldVal).Value) {
					t.Errorf("%s: CheckNew replaced a kept secret", name)
				}
			}
		})
	}

	if err := v.CheckNew([]secret.Secret{{Ref: mustRef(t, "p/e/NEW")}}); err == nil {
		t.Error("a secret with no value passed")
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if err := v.CheckNew([]secret.Secret{mustSecret(t, "p/e/NEW", testVal)}); !errors.Is(err, ErrClosed) {
		t.Errorf("closed: err = %v, want ErrClosed", err)
	}
}

// The caller also shows names it doesn't store, as a .env's short variables:
// CheckNew checks them against every value the vault would hold.
func TestCheckNewShown(t *testing.T) {
	path := testPath(t)
	v := mustCreate(t, path)
	mustPut(t, v, rotated(t, "p/e/KEPT", testVal2, heldVal))
	mustSave(t, v)
	ss := []secret.Secret{mustSecret(t, "p/e/NEW", "abcdefghij")}

	tests := []struct {
		name  string
		shown []string
		want  error
	}{
		{"none", nil, nil},
		{"unrelated", []string{"PORT", "NODE_ENV"}, nil},
		{"holds a value of the vault", []string{"PORT", "X_HUNTER2HUNTER2"}, ErrRefHoldsValue},
		{"in hex", []string{"X_68756e7465723268756e74657232"}, ErrRefHoldsValue},
		{"holds a previous value", []string{"X_" + testVal2}, ErrRefHoldsValue},
		{"holds a new value", []string{"X_ABCDEFGHIJ"}, ErrRefHoldsValue},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := v.CheckNew(ss, tt.shown...)
			if !errors.Is(err, tt.want) || (err == nil) != (tt.want == nil) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if err != nil {
				assertNoLeak(t, err, heldVal, "HUNTER2", "abcdefghij", "ABCDEFGHIJ", "68756e74")
			}
			if _, err := mustOpen(t, path).Get(mustRef(t, "p/e/NEW")); !errors.Is(err, ErrNotFound) {
				t.Errorf("CheckNew stored p/e/NEW: %v", err)
			}
		})
	}
}
