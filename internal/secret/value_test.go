package secret

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

const testSecret = "sk_live_51HxQe2SuperSecret"

func mustValue(t *testing.T, s string) Value {
	t.Helper()
	v, err := NewValue([]byte(s))
	if err != nil {
		t.Fatalf("NewValue: %v", err)
	}
	return v
}

func TestNewValue(t *testing.T) {
	tests := []struct {
		name    string
		in      []byte
		wantErr error
	}{
		{name: "valid", in: []byte(testSecret)},
		{name: "multiline pem", in: []byte("-----BEGIN KEY-----\nabc\n-----END KEY-----\n")},
		{name: "exactly min length", in: []byte("12345678")},
		{name: "empty", in: nil, wantErr: ErrValueEmpty},
		{name: "too short", in: []byte("1234567"), wantErr: ErrValueTooShort},
		{name: "too long", in: bytes.Repeat([]byte("a"), MaxValueLen+1), wantErr: ErrValueTooLong},
		{name: "invalid utf8", in: []byte{'a', 'b', 'c', 'd', 'e', 'f', 'g', 0xff}, wantErr: ErrValueInvalid},
		{name: "nul byte", in: []byte("abcd\x00efgh"), wantErr: ErrValueInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := NewValue(tt.in)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !bytes.Equal(v.Reveal(), tt.in) {
				t.Fatal("Reveal does not return the original bytes")
			}
		})
	}
}

func TestValueErrorsDoNotContainInput(t *testing.T) {
	short := "s3cr3t!"
	_, err := NewValue([]byte(short))
	if err == nil || strings.Contains(err.Error(), short) {
		t.Fatalf("error must not echo the value: %v", err)
	}
}

func TestValueIsIsolatedFromCallerBuffers(t *testing.T) {
	in := []byte(testSecret)
	v := mustValue(t, string(in))
	in[0] = 'X'
	out := v.Reveal()
	out[1] = 'Y'
	if string(v.Reveal()) != testSecret {
		t.Fatal("Value must copy its input and Reveal must return a copy")
	}
}

func TestValueEqualAndZero(t *testing.T) {
	a, b, c := mustValue(t, testSecret), mustValue(t, testSecret), mustValue(t, testSecret+"x")
	if !a.Equal(b) || a.Equal(c) {
		t.Fatal("Equal compares content")
	}
	var zero Value
	if !zero.IsZero() || a.IsZero() {
		t.Fatal("IsZero reports only the zero Value")
	}
	if zero.Reveal() != nil {
		t.Fatal("zero Value reveals nothing")
	}
}

// Every way a value could end up printed must show the placeholder instead.
func TestValueNeverPrints(t *testing.T) {
	v := mustValue(t, testSecret)
	type exported struct{ V Value }
	type unexported struct{ v Value }
	type unexportedMap struct{ m map[string]Value }
	byteDump := strings.Trim(fmt.Sprint([]byte(testSecret)), "[]")

	outputs := map[string]string{
		"%v":                  fmt.Sprintf("%v", v),
		"%+v":                 fmt.Sprintf("%+v", v),
		"%#v":                 fmt.Sprintf("%#v", v),
		"%s":                  fmt.Sprintf("%s", v),
		"%q":                  fmt.Sprintf("%q", v),
		"%x":                  fmt.Sprintf("%x", v),
		"%d":                  fmt.Sprintf("%d", v),
		"pointer":             fmt.Sprintf("%v", &v),
		"String":              v.String(),
		"slice":               fmt.Sprintf("%v", []Value{v}),
		"map":                 fmt.Sprintf("%v", map[string]Value{"k": v}),
		"exported field":      fmt.Sprintf("%+v", exported{v}),
		"exported field #v":   fmt.Sprintf("%#v", exported{v}),
		"unexported field":    fmt.Sprintf("%+v", unexported{v}),
		"unexported field #v": fmt.Sprintf("%#v", unexported{v}),
		"unexported pointer":  fmt.Sprintf("%+v", &unexported{v}),
		"unexported map":      fmt.Sprintf("%+v", unexportedMap{map[string]Value{"k": v}}),
		"wrapped error":       fmt.Errorf("push failed for %v", v).Error(),
		"slog text":           logOutput(false, "value", v),
		"slog json":           logOutput(true, "value", v),
		"slog text group":     logOutput(false, slog.Group("secret", "value", v)),
		"slog text struct":    logOutput(false, "x", exported{v}),
		"slog json struct":    logOutput(true, "x", exported{v}),
	}
	for name, out := range outputs {
		if strings.Contains(out, testSecret) || strings.Contains(out, byteDump) {
			t.Errorf("%s leaks the value: %s", name, out)
		}
	}
}

func logOutput(asJSON bool, args ...any) string {
	var buf bytes.Buffer
	var h slog.Handler = slog.NewTextHandler(&buf, nil)
	if asJSON {
		h = slog.NewJSONHandler(&buf, nil)
	}
	slog.New(h).Info("pushing", args...)
	return buf.String()
}

func TestValueRefusesSerialization(t *testing.T) {
	v := mustValue(t, testSecret)
	if _, err := json.Marshal(v); !errors.Is(err, ErrNotSerializable) {
		t.Fatalf("json.Marshal error = %v, want ErrNotSerializable", err)
	}
	out, err := json.Marshal(struct{ V Value }{v})
	if err == nil || strings.Contains(string(out), testSecret) {
		t.Fatalf("json.Marshal of a struct must fail, got %s", out)
	}
	if _, err := v.MarshalText(); !errors.Is(err, ErrNotSerializable) {
		t.Fatalf("MarshalText error = %v, want ErrNotSerializable", err)
	}
}
