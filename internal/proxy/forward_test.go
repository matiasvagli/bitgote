package proxy

import (
	"encoding/base64"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/secret"
)

// rawResponse answers with raw bytes and closes the connection.
func rawResponse(raw string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		c, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			panic(err)
		}
		defer c.Close()
		_, _ = brw.WriteString(raw)
		_ = brw.Flush()
	}
}

func TestForwardResponse(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte(tokenValue))
	tests := []struct {
		name        string
		method      string // GET by default, to /public/x
		maxBody     int
		respond     http.HandlerFunc
		want        int
		wantBody    string
		wantHeader  http.Header // these values, at least
		wantMissing []string    // header names that must not reach the agent
		noLength    bool
		sent        int // on a 502: the request reached the server, which answered this
	}{
		{name: "redacts the body and header values",
			respond: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Echo", "v="+tokenValue)
				w.Header().Set("Content-Type", "text/plain")
				_, _ = io.WriteString(w, "you sent "+tokenValue+" and "+b64)
			},
			want: 200, wantBody: "you sent " + secret.Placeholder + " and " + secret.Placeholder,
			wantHeader: http.Header{"X-Echo": {"v=" + secret.Placeholder}, "Content-Type": {"text/plain"}}},
		{name: "drops a header named with a value",
			respond: func(w http.ResponseWriter, _ *http.Request) {
				w.Header()["X-"+tokenValue] = []string{"1"}
				_, _ = io.WriteString(w, "hola")
			},
			want: 200, wantBody: "hola", wantMissing: []string{"X-" + tokenValue}},
		{name: "identity encoding",
			respond: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Encoding", "identity")
				_, _ = io.WriteString(w, "hola")
			},
			want: 200, wantBody: "hola"},
		{name: "compressed", respond: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = io.WriteString(w, "\x1f\x8b")
		}, want: 502, wantBody: ErrCompressed.Error()},
		{name: "switching protocols",
			respond: rawResponse("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n"),
			want:    502, wantBody: ErrUpstream.Error()},
		{name: "status under 100", respond: rawResponse("HTTP/1.1 099 Odd\r\nContent-Length: 0\r\n\r\n"),
			want: 502, wantBody: ErrUpstream.Error()},
		{name: "upstream closes", respond: rawResponse(""), want: 502, wantBody: ErrUpstream.Error()},
		// A success with an unusable body would look like it worked; the
		// error says the request may have taken effect, so it isn't retried
		// blindly.
		{name: "body too large to check", maxBody: 10,
			respond: func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "0123456789a") },
			want:    502, wantBody: ErrResponseTooLarge.Error()},
		// The audit says which request reached the server, and none of the
		// upstream's headers get through.
		{name: "body too large keeps the upstream status in the error", maxBody: 10,
			respond: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Echo", "v="+tokenValue)
				w.Header().Set("X-Keep", "3")
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, "0123456789a")
			},
			want: 502, wantBody: "may have taken effect: status 201", sent: 201, wantMissing: []string{"X-Echo", "X-Keep"}},
		{name: "large body keeps its length",
			respond: func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, strings.Repeat("a", 64<<10)) },
			want:    200, wantBody: strings.Repeat("a", 64<<10)},
		{name: "body at the limit", maxBody: 10,
			respond: func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "0123456789") },
			want:    200, wantBody: "0123456789"},
		{name: "redirect is passed on, redacted",
			respond: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", "https://evil.com/?t="+tokenValue)
				w.WriteHeader(http.StatusFound)
			},
			want:       302,
			wantHeader: http.Header{"Location": {"https://evil.com/?t=" + secret.Placeholder}}},
		{name: "no sniffing without a content type",
			respond: func(w http.ResponseWriter, _ *http.Request) {
				w.Header()["Content-Type"] = nil
				_, _ = io.WriteString(w, "<html><script>x</script>")
			},
			want: 200, wantBody: "<html><script>x</script>", wantMissing: []string{"Content-Type"}},
		{name: "no content",
			respond: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) },
			want:    204, noLength: true},
		{name: "not modified",
			respond: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotModified) },
			want:    304, noLength: true},
		{name: "head", method: "HEAD", want: 200, noLength: true},
		{name: "hop headers",
			respond: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Connection", "X-Up")
				w.Header().Set("X-Up", "1")
				w.Header().Set("Keep-Alive", "timeout=5")
				w.Header().Set("Proxy-Foo", "2")
				w.Header().Set("X-Keep", "3")
				_, _ = io.WriteString(w, "hola")
			},
			want: 200, wantBody: "hola", wantHeader: http.Header{"X-Keep": {"3"}},
			wantMissing: []string{"X-Up", "Keep-Alive", "Proxy-Foo"}},
		{name: "other statuses pass",
			respond: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusTeapot)
				_, _ = io.WriteString(w, tokenValue)
			},
			want: 418, wantBody: secret.Placeholder},
		{name: "trailers are dropped",
			respond: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Trailer", "X-T")
				_, _ = io.WriteString(w, "hola")
				w.Header().Set("X-T", "t")
			},
			want: 200, wantBody: "hola", wantMissing: []string{"X-T", "Trailer"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, testPolicy)
			if tt.maxBody > 0 {
				h.srv.maxBody = tt.maxBody
			}
			h.setRespond(tt.respond)
			req := rawReq("GET", "/public/x", "")
			if tt.method == "HEAD" {
				h.approver.answers = []Answer{AnswerOnce}
				req = rawReq("HEAD", "/v1/me", "", "Authorization: "+tokenRefText)
			}
			resp, body := dialAgent(t, h).do(t, req)
			if resp.StatusCode != tt.want {
				t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, tt.want, body)
			}
			if strings.Contains(body, tokenValue) {
				t.Fatalf("body %q has the value", body)
			}
			for name, vs := range resp.Header {
				if strings.Contains(name+strings.Join(vs, ""), tokenValue) {
					t.Fatalf("header %s %q has the value", name, vs)
				}
			}
			for _, k := range tt.wantMissing {
				for name := range resp.Header {
					if strings.EqualFold(name, k) {
						t.Errorf("header %s reached the agent", name)
					}
				}
			}
			e := lastEvent(t, h)
			if tt.want == http.StatusBadGateway {
				if !resp.Close || !strings.Contains(body, tt.wantBody) || e.Kind != EventDenied || !strings.Contains(e.Reason, tt.wantBody) {
					t.Errorf("rejection = %q, close %v, event %+v", body, resp.Close, e)
				}
				if tt.sent != 0 {
					want := Event{Kind: EventRequest, Host: "api.secret.com", Method: "GET", Path: "/public/x", Status: tt.sent}
					if !slices.Contains(h.events.got(), want) {
						t.Errorf("events %+v lack %+v", h.events.got(), want)
					}
				}
				return
			}
			if body != tt.wantBody {
				t.Errorf("body = %q, want %q", body, tt.wantBody)
			}
			for k, v := range tt.wantHeader {
				if got := resp.Header.Values(k); !slices.Equal(got, v) {
					t.Errorf("header %s = %q, want %q", k, got, v)
				}
			}
			if len(resp.Trailer) != 0 {
				t.Errorf("trailers = %v", resp.Trailer)
			}
			wantLength := strconv.Itoa(len(body))
			if tt.noLength {
				wantLength = ""
			}
			if got := resp.Header.Get("Content-Length"); got != wantLength {
				t.Errorf("Content-Length = %q, want %q", got, wantLength)
			}
			want := Event{Kind: EventRequest, Host: "api.secret.com", Method: "GET", Path: "/public/x", Status: tt.want}
			if tt.method == "HEAD" {
				want.Method, want.Path = "HEAD", "/v1/me"
			}
			if e != want {
				t.Errorf("event = %+v, want %+v", e, want)
			}
		})
	}
}

func TestCompressed(t *testing.T) {
	tests := []struct {
		encodings []string
		want      bool
	}{
		{nil, false},
		{[]string{""}, false},
		{[]string{"identity"}, false},
		{[]string{"Identity"}, false},
		{[]string{"identity, identity"}, false},
		{[]string{"identity,"}, false},
		{[]string{"gzip"}, true},
		{[]string{"identity, gzip"}, true},
		{[]string{"identity", "br"}, true},
	}
	for _, tt := range tests {
		if got := compressed(http.Header{"Content-Encoding": tt.encodings}); got != tt.want {
			t.Errorf("compressed(%q) = %v, want %v", tt.encodings, got, tt.want)
		}
	}
}
