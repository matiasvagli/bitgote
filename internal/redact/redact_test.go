package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/matiasvagli/bitgote/internal/secret"
)

const P = secret.Placeholder

const (
	token   = "s3cr3t-T0ken_value"
	weird   = `p@ss/w"rd <ñandú>+%25\🔑`
	b64ish  = "???~~~ab?" // its base64, Pz8/fn5+YWI/, has / and +
	dbURL   = "postgres://app:p%25ss@db:5432/prod"
	escapes = `line\none\t` // literal backslashes, not a newline and a tab
	longer  = token + "-extended"
	wrapped = "<<" + token + ">>"
)

func newRedactor(t *testing.T, values ...string) *Redactor {
	t.Helper()
	var bs [][]byte
	for _, v := range values {
		bs = append(bs, []byte(v))
	}
	r, err := New(bs)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// u writes a JSON \u escape. Built at run time so the source stays ASCII.
func u(hexDigits string) string { return `\` + "u" + hexDigits }

func goJSON(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b[1 : len(b)-1])
}

// jsonASCII escapes s as Python's json.dumps does by default: everything
// past ASCII as \uXXXX, with surrogate pairs. php also escapes / as PHP's
// json_encode does.
func jsonASCII(s, hexFmt string, php bool) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteString(`\` + string(r))
		case r == '/' && php:
			b.WriteString(`\/`)
		case r < 0x20 || r > 0x7e:
			for _, c := range utf16.Encode([]rune{r}) {
				b.WriteString(u(fmt.Sprintf(hexFmt, c)))
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

var pctRe = regexp.MustCompile(`%[0-9A-F]{2}`)

func lowerPct(s string) string { return pctRe.ReplaceAllStringFunc(s, strings.ToLower) }

func pctAll(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%%%02X", s[i])
	}
	return b.String()
}

func TestRedact(t *testing.T) {
	r := newRedactor(t, token, weird, b64ish, dbURL, escapes, longer, wrapped)
	tests := []struct {
		name, in, want string
	}{
		{"raw in json", `{"value":"` + token + `"}`, `{"value":"` + P + `"}`},
		{"raw in a header", "Bearer " + token, "Bearer " + P},
		{"raw with special characters", "x " + weird + " y", "x " + P + " y"},
		{"raw with a percent sign", "url=" + dbURL, "url=" + P},
		{"raw with literal backslashes", escapes + "!", P + "!"},
		{"twice", token + token, P + P},
		{"a value inside a longer one", "[" + longer + "]", "[" + P + "]"},
		{"a value in the middle of a longer one", "[" + wrapped + "]", "[" + P + "]"},
		{"found in another order than written", token + " " + weird, P + " " + P},
		{"nothing to hide", `{"ok":true}`, `{"ok":true}`},

		{"json, go", `{"v":"` + goJSON(weird) + `"}`, `{"v":"` + P + `"}`},
		{"json, ascii only (python)", `{"v":"` + jsonASCII(weird, "%04x", false) + `"}`, `{"v":"` + P + `"}`},
		{"json, escaped slashes (php)", `{"v":"` + jsonASCII(weird, "%04x", true) + `"}`, `{"v":"` + P + `"}`},
		{"json, upper case hex", `{"v":"` + jsonASCII(weird, "%04X", false) + `"}`, `{"v":"` + P + `"}`},
		{"json, literal backslashes", `{"v":"` + goJSON(escapes) + `"}`, `{"v":"` + P + `"}`},
		{"json, percent sign and slashes", `{"v":"` + jsonASCII(dbURL, "%04x", true) + `"}`, `{"v":"` + P + `"}`},

		{"url query", "/cb?t=" + url.QueryEscape(weird) + "&a=1", "/cb?t=" + P + "&a=1"},
		{"url path", "/v1/" + url.PathEscape(weird) + "/x", "/v1/" + P + "/x"},
		{"url, lower case hex", "?t=" + lowerPct(url.QueryEscape(weird)), "?t=" + P},
		{"url, every byte encoded", pctAll(token), P},
		{"url, value with a percent sign", "?db=" + url.QueryEscape(dbURL), "?db=" + P},

		{"base64", "Basic " + base64.StdEncoding.EncodeToString([]byte(token)), "Basic " + P},
		{"base64 with / and +", `{"k":"` + base64.StdEncoding.EncodeToString([]byte(b64ish)) + `"}`, `{"k":"` + P + `"}`},
		{"base64 in json with escaped slashes", `{"k":"Pz8\/fn5+YWI\/"}`, `{"k":"` + P + `"}`},
		{"base64, url-encoded", "?k=" + url.QueryEscape("Pz8/fn5+YWI/"), "?k=" + P},
		{"base64, url alphabet", base64.RawURLEncoding.EncodeToString([]byte(b64ish)), P},
		{"hex", hex.EncodeToString([]byte(token)), P},
		{"hex, upper case", strings.ToUpper(hex.EncodeToString([]byte(token))), P},

		{"lone surrogate", `"` + u("d83d") + `x"`, `"` + u("d83d") + `x"`},
		{"invalid escapes", `\x %zz %4 ` + u("12"), `\x %zz %4 ` + u("12")},
		{"escape cut at the end", `abc\`, `abc\`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := []byte(tt.in)
			got := r.Redact(in)
			if string(got) != tt.want {
				t.Fatalf("Redact(%q)\n got %q\nwant %q", tt.in, got, tt.want)
			}
			if string(in) != tt.in {
				t.Fatalf("Redact changed its input to %q", in)
			}
		})
	}
}

// A value inside a longer base64 string, as in Basic auth (user:password),
// is found at any offset. Only the characters that also carry bits of its
// neighbors can't be told apart.
func TestRedactBase64AnyAlignment(t *testing.T) {
	r := newRedactor(t, token, weird)
	encs := map[string]*base64.Encoding{
		"std": base64.StdEncoding, "raw std": base64.RawStdEncoding,
		"url": base64.URLEncoding, "raw url": base64.RawURLEncoding,
	}
	for name, enc := range encs {
		for _, prefix := range []string{"", "a", "ab", "bob:", "user1:"} {
			for _, suffix := range []string{"", "!", "?x"} {
				for _, v := range []string{token, weird} {
					in := enc.EncodeToString([]byte(prefix + v + suffix))
					a, b := (8*len(prefix)+5)/6, 8*(len(prefix)+len(v))/6
					want := in[:a] + P + in[b:]
					if got := r.Redact([]byte(in)); string(got) != want {
						t.Errorf("%s(%q + value + %q): got %q, want %q", name, prefix, suffix, got, want)
					}
				}
			}
		}
	}
}

func TestRedactNothingFoundReturnsInput(t *testing.T) {
	r := newRedactor(t, token)
	in := []byte(`{"key":"API_URL","value":"[BITGOTE:REDACTED]"} %41 \n`)
	if got := r.Redact(in); &got[0] != &in[0] {
		t.Fatal("Redact copied an input with nothing to hide")
	}
}

func TestNewRejectsShortValues(t *testing.T) {
	if _, err := New([][]byte{bytes.Repeat([]byte{'x'}, secret.MinValueLen)}); err != nil {
		t.Fatalf("New with a value of exactly MinValueLen bytes: %v", err)
	}
	_, err := New([][]byte{[]byte(token), []byte("1234567")})
	if !errors.Is(err, ErrValueTooShort) {
		t.Fatalf("New with a 7-byte value: error = %v, want ErrValueTooShort", err)
	}
	if strings.Contains(err.Error(), "1234567") {
		t.Fatalf("error %q shows the value", err)
	}
}

func TestNewCopiesValues(t *testing.T) {
	v := []byte(token)
	r, err := New([][]byte{v})
	if err != nil {
		t.Fatal(err)
	}
	clear(v) // the proxy wipes its copy right after New
	if got := r.Redact([]byte(token)); string(got) != P {
		t.Fatalf("Redact after wiping the caller's copy = %q, want %q", got, P)
	}
}

// What a Redactor searches for is as secret as the values.
func TestRedactorDoesNotPrint(t *testing.T) {
	r := newRedactor(t, token)
	leaks := []string{
		token,
		hex.EncodeToString([]byte(token)),
		base64.RawStdEncoding.EncodeToString([]byte(token))[:12],
	}
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q"} {
		for _, x := range []any{r, *r} {
			out := fmt.Sprintf(f, x)
			for _, leak := range leaks {
				if strings.Contains(out, leak) || bytes.Contains([]byte(out), []byte(hex.EncodeToString([]byte(leak)))) {
					t.Fatalf("Sprintf(%q, %T) = %q leaks %q", f, x, out, leak)
				}
			}
		}
	}
}

func TestRedactMaxInput(t *testing.T) {
	r := newRedactor(t, token)
	at := bytes.Repeat([]byte{'.'}, MaxInput)
	copy(at[MaxInput-len(token):], token)
	if got := r.Redact(at); !bytes.HasSuffix(got, []byte("."+P)) || len(got) != MaxInput-len(token)+len(P) {
		t.Fatalf("Redact of exactly MaxInput bytes didn't hide the value at the end (%d bytes back)", len(got))
	}
	over := append(at, '.')
	if got := r.Redact(over); string(got) != P {
		t.Fatalf("Redact of MaxInput+1 bytes returned %d bytes, want only the placeholder", len(got))
	}
}

// Header names come back re-cased: Go canonicalizes them.
func TestContainsFold(t *testing.T) {
	r := newRedactor(t, token)
	hexUp := strings.ToUpper(hex.EncodeToString([]byte(token)))
	b64 := base64.RawStdEncoding.EncodeToString([]byte(token))
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"as is", "X-" + token, true},
		{"canonical", "X-S3cr3t-T0ken_value", true},
		{"upper", strings.ToUpper(token), true},
		{"lower hex as upper", "X-" + hexUp, true},
		{"base64 re-cased", "X-" + strings.ToLower(b64), true},
		{"url-escaped and re-cased", "X-S3CR3T%2DT0KEN_VALUE", true},
		{"json-escaped", `x-s3cr3t-t0ken_value`, true},
		{"plus as space", "X-" + strings.ReplaceAll(token, "-", "+"), false},
		{"part of the value", "X-S3cr3t-T0ken", false},
		{"nothing", "Content-Type", false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := r.ContainsFold([]byte(tt.in)); got != tt.want {
				t.Errorf("ContainsFold = %v, want %v", got, tt.want)
			}
		})
	}
	if !r.ContainsFold(bytes.Repeat([]byte{'.'}, MaxInput+1)) {
		t.Error("ContainsFold of MaxInput+1 bytes = false, want true: what can't be checked counts as found")
	}
}
