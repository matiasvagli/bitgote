package redact

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestAdd(t *testing.T) {
	r := newRedactor(t, token)
	added := []byte(dbURL)
	if err := r.Add([][]byte{added}); err != nil {
		t.Fatal(err)
	}
	clear(added) // the proxy wipes its copy right after Add
	in := token + " " + dbURL + " " + strings.ReplaceAll(dbURL, "/", `\/`)
	if got := string(r.Redact([]byte(in))); got != P+" "+P+" "+P {
		t.Errorf("Redact after Add = %q", got)
	}
	if !r.ContainsFold([]byte(strings.ToUpper(dbURL))) {
		t.Error("ContainsFold does not see an added value")
	}
}

func TestAddRejectsShortValuesWhole(t *testing.T) {
	r := newRedactor(t, token)
	err := r.Add([][]byte{[]byte(longer), []byte("1234567")})
	if !errors.Is(err, ErrValueTooShort) {
		t.Fatalf("Add error = %v, want ErrValueTooShort", err)
	}
	// Only the value from New is hidden: longer did not get in.
	if got := string(r.Redact([]byte(longer))); got != P+"-extended" {
		t.Errorf("a failed Add kept part of its values: %q", got)
	}
}

func TestAddWhileRedacting(t *testing.T) {
	r := newRedactor(t, token)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			v := []byte(strings.Repeat("v", 8) + string(rune('a'+i)))
			if err := r.Add([][]byte{v}); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			r.Redact([]byte(token))
			r.ContainsFold([]byte(token))
		}()
	}
	wg.Wait()
	if got := string(r.Redact([]byte("vvvvvvvvc"))); got != P {
		t.Errorf("Redact = %q", got)
	}
}
