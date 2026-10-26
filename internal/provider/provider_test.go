package provider

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/secret"
)

// reply is one canned provider response.
type reply struct {
	status int
	ctype  string
	cenc   string
	body   string
}

func okJSON(body string) reply {
	return reply{status: 200, ctype: "application/json; charset=utf-8", body: body}
}

func fromFile(t *testing.T, name string) reply {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return okJSON(string(b))
}

// fakeDoer answers with the replies in order and keeps what it was sent.
type fakeDoer struct {
	replies []reply
	reqs    []*http.Request
	bodies  []string
	err     error
}

func (f *fakeDoer) do(r *http.Request) (*http.Response, error) {
	f.reqs = append(f.reqs, r)
	var body string
	if r.Body != nil {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		body = string(b)
	}
	f.bodies = append(f.bodies, body)
	if f.err != nil {
		return nil, f.err
	}
	if len(f.replies) == 0 {
		return nil, errors.New("fake: no more replies")
	}
	rp := f.replies[0]
	f.replies = f.replies[1:]
	h := http.Header{}
	if rp.ctype != "" {
		h.Set("Content-Type", rp.ctype)
	}
	if rp.cenc != "" {
		h.Set("Content-Encoding", rp.cenc)
	}
	return &http.Response{StatusCode: rp.status, Header: h, Body: io.NopCloser(strings.NewReader(rp.body))}, nil
}

func mustValue(t *testing.T, s string) secret.Value {
	t.Helper()
	v, err := secret.NewValue([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// want is what a test expects of one entry; value is only for Readable.
type want struct {
	name  string
	state State
	value string
}

func checkEntries(t *testing.T, got []Entry, wants []want) {
	t.Helper()
	if len(got) != len(wants) {
		names := make([]string, len(got))
		for i, e := range got {
			names[i] = e.Name
		}
		t.Fatalf("got %d entries %v, want %d", len(got), names, len(wants))
	}
	for i, w := range wants {
		e := got[i]
		if e.Name != w.name || e.State != w.state {
			t.Errorf("entry %d = %s/%v, want %s/%v", i, e.Name, e.State, w.name, w.state)
			continue
		}
		switch {
		case w.state == Readable && !e.Value.Equal(mustValue(t, w.value)):
			t.Errorf("entry %s: wrong value", w.name)
		case w.state != Readable && !e.Value.IsZero():
			t.Errorf("entry %s: state %v carries a value", w.name, w.state)
		}
	}
}

// noLeak fails if err says anything of the provider's body.
func noLeak(t *testing.T, err error, body string) {
	t.Helper()
	if err == nil {
		return
	}
	// The decoder's own messages can quote the body.
	for _, frag := range []string{"fake-", "postgresql://", "invalid character", "cannot unmarshal", body} {
		if frag != "" && strings.Contains(err.Error(), frag) {
			t.Errorf("error leaks the response: %v", err)
		}
	}
}

var railwaySrc = Railway{Project: "p1", Environment: "e1", Service: "s1"}

func TestReadJSONRules(t *testing.T) {
	const good = `{"data":{"variables":{"A":"fake-value-123"}}}`
	tests := []struct {
		name  string
		reply reply
	}{
		{"status 401", reply{status: 401, ctype: "application/json", body: `{"error":"fake-unauthorized-detail"}`}},
		{"status 500", reply{status: 500, ctype: "application/json", body: good}},
		{"html", reply{status: 200, ctype: "text/html", body: good}},
		{"no content type", reply{status: 200, body: good}},
		{"gzip", reply{status: 200, ctype: "application/json", cenc: "gzip", body: good}},
		{"too large", okJSON(`{"data":{"variables":{"A":"` + strings.Repeat("x", maxResponse) + `"}}}`)},
		{"not json", okJSON(`{"data": fake-broken`)},
		{"trailing data", okJSON(good + `{"data":{}}`)},
		{"too large, valid json", okJSON(good + strings.Repeat(" ", maxResponse))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakeDoer{replies: []reply{tt.reply}}
			_, err := Fetch(context.Background(), railwaySrc, d.do, nil)
			if !errors.Is(err, ErrBadResponse) {
				t.Fatalf("err = %v, want ErrBadResponse", err)
			}
			noLeak(t, err, tt.reply.body)
		})
	}
}

func TestFetchTransportError(t *testing.T) {
	d := &fakeDoer{err: errors.New("dial: refused")}
	if _, err := Fetch(context.Background(), railwaySrc, d.do, nil); err == nil {
		t.Fatal("want an error")
	}
}

func TestFetchSendsOnlyToTheFixedHost(t *testing.T) {
	for _, src := range []Source{railwaySrc, Vercel{Project: "web", Target: "production"}} {
		d := &fakeDoer{replies: []reply{okJSON(`{}`)}}
		Fetch(context.Background(), src, d.do, nil)
		if len(d.reqs) == 0 {
			t.Fatalf("%T sent nothing", src)
		}
		for _, r := range d.reqs {
			if r.URL.Scheme != "https" || r.URL.Host != src.Host() || r.Host != "" && r.Host != src.Host() {
				t.Errorf("%T sent to %s://%s (Host %q), want https://%s", src, r.URL.Scheme, r.URL.Host, r.Host, src.Host())
			}
			if r.Header.Get("Authorization") != "" || r.Header.Get(src.Auth().Header) != "" {
				t.Errorf("%T set the token header itself: the proxy does", src)
			}
			if r.Header.Get("Accept-Encoding") != "identity" {
				t.Errorf("%T Accept-Encoding = %q, want identity", src, r.Header.Get("Accept-Encoding"))
			}
		}
	}
}

func TestFetchRename(t *testing.T) {
	body := `{"data":{"variables":{"db-url":"fake-db-url-value","OK":"fake-ok-value-1"}}}`
	tests := []struct {
		name    string
		rename  map[string]string
		wants   []want
		wantErr error
		inErr   string
	}{
		{name: "invalid name without rename", wantErr: ErrBadName, inErr: `"db-url"`},
		{
			name:   "renamed",
			rename: map[string]string{"db-url": "DB_URL"},
			wants:  []want{{"DB_URL", Readable, "fake-db-url-value"}, {"OK", Readable, "fake-ok-value-1"}},
		},
		{name: "rename not in the response", rename: map[string]string{"db-url": "DB_URL", "GONE": "X"}, wantErr: ErrBadName, inErr: `"GONE"`},
		{name: "rename to an invalid name", rename: map[string]string{"db-url": "db.url"}, wantErr: ErrBadName},
		{name: "rename onto an existing name", rename: map[string]string{"db-url": "OK"}, wantErr: ErrDuplicateName, inErr: "OK"},
		{name: "two renamed to one", rename: map[string]string{"db-url": "X", "OK": "X"}, wantErr: ErrDuplicateName},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakeDoer{replies: []reply{okJSON(body)}}
			got, err := Fetch(context.Background(), railwaySrc, d.do, tt.rename)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				if got != nil {
					t.Error("entries returned with an error")
				}
				if !strings.Contains(err.Error(), tt.inErr) {
					t.Errorf("err = %v, want it to name %s", err, tt.inErr)
				}
				noLeak(t, err, body)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			checkEntries(t, got, tt.wants)
		})
	}
}

func TestFetchBadNameDoesNotEchoControlChars(t *testing.T) {
	body := `{"data":{"variables":{"A\u001b[2Jx":"fake-value-123"}}}`
	d := &fakeDoer{replies: []reply{okJSON(body)}}
	_, err := Fetch(context.Background(), railwaySrc, d.do, nil)
	if !errors.Is(err, ErrBadName) {
		t.Fatalf("err = %v, want ErrBadName", err)
	}
	if strings.ContainsRune(err.Error(), 0x1b) {
		t.Errorf("error carries a raw escape: %q", err)
	}
}

func TestFetchValues(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		state   State
		wantErr error
	}{
		{"empty", ``, Short, nil},
		{"shorter than a secret", `1234567`, Short, nil},
		{"shortest secret", `12345678`, Readable, nil},
		{"nul", `fake\u0000value-xx`, 0, ErrBadValue},
		{"nul in a short value", `a\u0000b`, 0, ErrBadValue},
		{"only nul", `\u0000`, 0, ErrBadValue},
		{"too long", strings.Repeat("y", secret.MaxValueLen+1), 0, ErrBadValue},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := `{"data":{"variables":{"V":"` + tt.value + `"}}}`
			d := &fakeDoer{replies: []reply{okJSON(body)}}
			got, err := Fetch(context.Background(), railwaySrc, d.do, nil)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) || !strings.Contains(err.Error(), "V") {
					t.Fatalf("err = %v, want %v naming V", err, tt.wantErr)
				}
				noLeak(t, err, tt.value)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			w := want{"V", tt.state, ""}
			if tt.state == Readable {
				w.value = tt.value
			}
			checkEntries(t, got, []want{w})
		})
	}
}

// stray is an adapter gone wrong: it sends somewhere else.
type stray struct{ url, host string }

func (stray) Host() string { return "api.vercel.com" }
func (stray) Auth() Auth   { return Auth{Header: "Authorization", Prefix: "Bearer "} }
func (s stray) fetch(ctx context.Context, do Doer) ([]Entry, error) {
	r, err := newRequest(ctx, "GET", s.url, nil)
	if err != nil {
		return nil, err
	}
	r.Host = s.host
	return nil, readJSON(do, r, new(struct{}))
}

func TestFetchRefusesAnotherHost(t *testing.T) {
	for _, s := range []stray{
		{url: "https://evil.example/v10/projects/x/env"},
		{url: "http://api.vercel.com/v10/projects/x/env"},
		{url: "https://api.vercel.com:8443/v10/projects/x/env"},
		{url: "https://api.vercel.com/v10/projects/x/env", host: "evil.example"},
	} {
		d := &fakeDoer{replies: []reply{okJSON(`{}`)}}
		if _, err := Fetch(context.Background(), s, d.do, nil); err == nil || len(d.reqs) != 0 {
			t.Errorf("%s (Host %q): err = %v, sent %d", s.url, s.host, err, len(d.reqs))
		}
	}
}

func TestFetchBadNameIsCut(t *testing.T) {
	body := `{"data":{"variables":{"-` + strings.Repeat("N", 5000) + `":"fake-value-123"}}}`
	d := &fakeDoer{replies: []reply{okJSON(body)}}
	_, err := Fetch(context.Background(), railwaySrc, d.do, nil)
	if !errors.Is(err, ErrBadName) || len(err.Error()) > 300 {
		t.Fatalf("err = %.400v (%d bytes), want a short ErrBadName", err, len(err.Error()))
	}
}
