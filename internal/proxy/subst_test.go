package proxy

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/secret"
)

func ref(t *testing.T, s string) secret.Ref {
	t.Helper()
	r, err := secret.ParseRef(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

const (
	substToken = "s3cr3t-T0ken_value"
	weirdValue = "a\"b\\c\n\t\x01ñ<>&+ %/=?#🔑"
	pemValue   = "-----BEGIN KEY-----\r\nMIIabc\n-----END KEY-----"
	delValue   = "almost\x7fclean"
	tabValue   = "with\ttab-is-fine"
	usValue    = "almost\x1fclean"
	edgeValue  = "AZaz09-._~@[`{/: ñ"
	refValue   = "{{bitgote:p/e/TOKEN}}"
)

func testValues(t *testing.T) map[secret.Ref][]byte {
	return map[secret.Ref][]byte{
		ref(t, "p/e/TOKEN"): []byte(substToken),
		ref(t, "p/e/WEIRD"): []byte(weirdValue),
		ref(t, "p/e/PEM"):   []byte(pemValue),
		ref(t, "p/e/DEL"):   []byte(delValue),
		ref(t, "p/e/TAB"):   []byte(tabValue),
		ref(t, "p/e/US"):    []byte(usValue),
		ref(t, "p/e/EDGE"):  []byte(edgeValue),
		ref(t, "p/e/REF"):   []byte(refValue),
	}
}

func TestFindRefs(t *testing.T) {
	tests := []struct {
		name, in string
		want     []string
		wantErr  error
	}{
		{name: "none", in: `{"a":1}`},
		{name: "once each, in order", in: "{{bitgote:p/e/B}} {{bitgote:p/e/A}}{{bitgote:p/e/B}}", want: []string{"p/e/B", "p/e/A"}},
		{name: "look-alikes", in: "{{ bitgote:p/e/A}} {{BITGOTE:p/e/A}} {bitgote:p/e/A} {{bitgote p/e/A}}"},
		{name: "unclosed", in: `{"v":"{{bitgote:p/e/A"}`, wantErr: ErrUnclosedRef},
		{name: "closed too late", in: `{"v":"{{bitgote:p/e/A"}, "w":{"x":1}}`, wantErr: secret.ErrInvalidRef},
		{name: "invalid name", in: "{{bitgote:p/e/bad name}}", wantErr: secret.ErrInvalidRef},
		{name: "empty", in: "{{bitgote:}}", wantErr: secret.ErrInvalidRef},
		{name: "nested", in: "{{bitgote:{{bitgote:p/e/A}}", wantErr: secret.ErrInvalidRef},
		{name: "valid, then invalid", in: "{{bitgote:p/e/A}} {{bitgote:x}}", wantErr: secret.ErrInvalidRef},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			refs, err := FindRefs([]byte(tt.in))
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("FindRefs(%q) error = %v, want %v", tt.in, err, tt.wantErr)
			}
			var got []string
			for _, r := range refs {
				got = append(got, r.String())
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("FindRefs(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestSubstituteHeader(t *testing.T) {
	tests := []struct {
		in, want string
		wantErr  error
	}{
		{in: "Bearer {{bitgote:p/e/TOKEN}}", want: "Bearer " + substToken},
		{in: "{{bitgote:p/e/TAB}}", want: tabValue},
		{in: "Bearer {{bitgote:p/e/PEM}}", wantErr: ErrHeaderUnsafe},
		{in: "{{bitgote:p/e/DEL}}", wantErr: ErrHeaderUnsafe},
		{in: "{{bitgote:p/e/US}}", wantErr: ErrHeaderUnsafe},
		{in: "{{bitgote:p/e/EDGE}}", want: edgeValue},
		{in: "{{bitgote:p/e/TOKEN}} {{bitgote:p/e/WEIRD}}", wantErr: ErrHeaderUnsafe},
	}
	for _, tt := range tests {
		got, err := Substitute([]byte(tt.in), FormatHeader, testValues(t))
		if !errors.Is(err, tt.wantErr) || string(got) != tt.want {
			t.Errorf("Substitute(%q, header) = %q, %v; want %q, %v", tt.in, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestSubstituteJSON(t *testing.T) {
	tests := []struct {
		name, in string
		want     map[string]any
	}{
		{"whole string", `{"v":"{{bitgote:p/e/WEIRD}}"}`, map[string]any{"v": weirdValue}},
		{"inside a string", `{"auth":"Bearer {{bitgote:p/e/TOKEN}}","n":1}`, map[string]any{"auth": "Bearer " + substToken, "n": 1.0}},
		{"two", `["{{bitgote:p/e/PEM}}","{{bitgote:p/e/WEIRD}}{{bitgote:p/e/TOKEN}}"]`, nil},
		{"after an escaped backslash", `{"a":"\\","v":"{{bitgote:p/e/TOKEN}}"}`, map[string]any{"a": `\`, "v": substToken}},
		{"as a key", `{"{{bitgote:p/e/WEIRD}}":true}`, map[string]any{weirdValue: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := Substitute([]byte(tt.in), FormatJSON, testValues(t))
			if err != nil {
				t.Fatal(err)
			}
			if tt.want == nil {
				var got []string
				if err := json.Unmarshal(out, &got); err != nil || !slices.Equal(got, []string{pemValue, weirdValue + substToken}) {
					t.Fatalf("Substitute gave %q (%v)", out, err)
				}
				return
			}
			var got map[string]any
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatalf("Substitute gave invalid json %q: %v", out, err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("Substitute changed the json structure: %q", out)
			}
			for k, v := range tt.want {
				if got[k] != v {
					t.Fatalf("Substitute: %q = %#v, want %#v (json %q)", k, got[k], v, out)
				}
			}
		})
	}
}

func TestSubstituteExact(t *testing.T) {
	tests := []struct {
		f       Format
		in, out string
	}{
		{FormatJSON, `"{{bitgote:p/e/WEIRD}}"`, `"a\"b\\c\u000A\u0009\u0001ñ<>&+ %/=?#🔑"`},
		{FormatJSON, `"{{bitgote:p/e/US}}"`, `"almost\u001Fclean"`},
		{FormatJSON, `"{{bitgote:p/e/EDGE}}"`, `"` + edgeValue + `"`},
		{FormatForm, "v={{bitgote:p/e/WEIRD}}", "v=a%22b%5Cc%0A%09%01%C3%B1%3C%3E%26%2B%20%25%2F%3D%3F%23%F0%9F%94%91"},
		{FormatForm, "v={{bitgote:p/e/EDGE}}", "v=AZaz09-._~%40%5B%60%7B%2F%3A%20%C3%B1"},
		// Values are never searched for references.
		{FormatHeader, "{{bitgote:p/e/REF}}", refValue},
	}
	for _, tt := range tests {
		got, err := Substitute([]byte(tt.in), tt.f, testValues(t))
		if err != nil || string(got) != tt.out {
			t.Errorf("Substitute(%q, %d) = %q, %v; want %q", tt.in, tt.f, got, err, tt.out)
		}
	}
}

// The output is sized up front: growing it would leave copies of the
// values behind in memory nobody can wipe.
func TestSubstituteAllocatesOnce(t *testing.T) {
	for f, in := range map[Format]string{
		FormatHeader: "x {{bitgote:p/e/TOKEN}} {{bitgote:p/e/EDGE}} y",
		FormatJSON:   `{"a":"{{bitgote:p/e/WEIRD}}","b":"{{bitgote:p/e/PEM}}{{bitgote:p/e/US}}"}`,
		FormatForm:   "a={{bitgote:p/e/WEIRD}}&b={{bitgote:p/e/EDGE}}",
	} {
		out, err := Substitute([]byte(in), f, testValues(t))
		if err != nil || len(out) != cap(out) {
			t.Errorf("Substitute(%q, %d): len %d, cap %d, error %v", in, f, len(out), cap(out), err)
		}
	}
}

// A value written outside a string, or right after a backslash, could
// change the structure of the json instead of being a string.
func TestSubstituteJSONOutsideString(t *testing.T) {
	for _, in := range []string{
		`{"v":{{bitgote:p/e/TOKEN}}}`,
		`{"a":"\"","v":{{bitgote:p/e/TOKEN}}}`,
		`{"v":"\{{bitgote:p/e/TOKEN}}"}`,
		`{"v":"x"}{{bitgote:p/e/TOKEN}}`,
		`{"v":"{{bitgote:p/e/TOKEN}}"} {{bitgote:p/e/TOKEN}}`,
	} {
		if out, err := Substitute([]byte(in), FormatJSON, testValues(t)); !errors.Is(err, ErrJSONPosition) || out != nil {
			t.Errorf("Substitute(%q, json) = %q, %v; want ErrJSONPosition", in, out, err)
		}
	}
}

func TestSubstituteForm(t *testing.T) {
	in := "a=1&v={{bitgote:p/e/WEIRD}}&t=x{{bitgote:p/e/TOKEN}}"
	out, err := Substitute([]byte(in), FormatForm, testValues(t))
	if err != nil {
		t.Fatal(err)
	}
	q, err := url.ParseQuery(string(out))
	if err != nil {
		t.Fatalf("Substitute gave an invalid form %q: %v", out, err)
	}
	want := url.Values{"a": {"1"}, "v": {weirdValue}, "t": {"x" + substToken}}
	if len(q) != len(want) || q.Get("a") != "1" || q.Get("v") != weirdValue || q.Get("t") != "x"+substToken {
		t.Fatalf("Substitute gave %v, want %v", q, want)
	}
}

func TestSubstituteNoRefsReturnsInput(t *testing.T) {
	in := []byte(`{"v":"{{ bitgote:p/e/TOKEN}}"}`)
	out, err := Substitute(in, FormatJSON, testValues(t))
	if err != nil || &out[0] != &in[0] {
		t.Fatalf("Substitute without references = %q, %v; want its input", out, err)
	}
}

func TestSubstituteErrors(t *testing.T) {
	tests := []struct {
		name, in string
		f        Format
		wantErr  error
	}{
		{"no value", `"{{bitgote:p/e/OTHER}}"`, FormatJSON, ErrNoValue},
		{"invalid ref", `"{{bitgote:p/e/x y}}"`, FormatJSON, secret.ErrInvalidRef},
		{"unclosed", `"{{bitgote:p/e/TOKEN"`, FormatForm, ErrUnclosedRef},
		{"zero format", "{{bitgote:p/e/TOKEN}}", 0, ErrUnknownFormat},
		{"unknown format", "{{bitgote:p/e/TOKEN}}", FormatForm + 1, ErrUnknownFormat},
	}
	for _, tt := range tests {
		out, err := Substitute([]byte(tt.in), tt.f, testValues(t))
		if !errors.Is(err, tt.wantErr) || out != nil {
			t.Errorf("%s: Substitute = %q, %v; want nil, %v", tt.name, out, err, tt.wantErr)
		}
	}
}

// Errors name the reference, never the value.
func TestSubstituteErrorsDoNotShowValues(t *testing.T) {
	_, err := Substitute([]byte("{{bitgote:p/e/PEM}}"), FormatHeader, testValues(t))
	if err == nil || !strings.Contains(err.Error(), "p/e/PEM") || strings.Contains(err.Error(), "BEGIN") {
		t.Fatalf("error = %v, want it to name p/e/PEM without its value", err)
	}
}

func TestBodyFormat(t *testing.T) {
	tests := []struct {
		ct   string
		want Format
	}{
		{"application/json", FormatJSON},
		{"Application/JSON; charset=utf-8", FormatJSON},
		{"application/vnd.api+json", FormatJSON},
		{"application/x-www-form-urlencoded", FormatForm},
		{"application/x-www-form-urlencoded; charset=UTF-8", FormatForm},
		{"text/plain", 0},
		{"multipart/form-data; boundary=x", 0},
		{"application/jsonx", 0},
		{"", 0},
		{"application/json; charset", 0},
		{"text/vnd+json", 0},
		{"application/notjson", 0},
	}
	for _, tt := range tests {
		got, err := BodyFormat(tt.ct)
		if got != tt.want || (tt.want == 0) != errors.Is(err, ErrBodyFormat) {
			t.Errorf("BodyFormat(%q) = %v, %v; want %v", tt.ct, got, err, tt.want)
		}
	}
}
