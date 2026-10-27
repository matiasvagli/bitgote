package proxy

import (
	"bufio"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/secret"
)

const (
	tokenRefText  = "{{bitgote:demo/prod/TOKEN}}"
	alwaysRefText = "{{bitgote:demo/prod/ALWAYS}}"
)

func prompt(r secret.Ref, method, path string, always bool) SecretPrompt {
	return SecretPrompt{Ref: r, Host: "api.secret.com", Method: method, Path: path, Always: always}
}

func TestInterceptSecrets(t *testing.T) {
	jsonCT := "Content-Type: application/json"
	tests := []struct {
		name        string
		raw         string
		answers     []Answer
		approverErr error
		want        int
		wantErr     error // nil: sent upstream
		wantPrompts []SecretPrompt
		wantHeader  http.Header // checked when the request goes out
		wantBody    string
	}{
		{name: "header", raw: rawReq("GET", "/v1/me", "", "Authorization: Bearer "+tokenRefText),
			answers: []Answer{AnswerOnce}, want: 200,
			wantPrompts: []SecretPrompt{prompt(tokenRef, "GET", "/v1/me", false)},
			wantHeader:  http.Header{"Authorization": {"Bearer " + tokenValue}, "Accept-Encoding": {"identity"}}},
		{name: "header name in lowercase", raw: rawReq("GET", "/v1/me", "", "authorization: "+tokenRefText),
			answers: []Answer{AnswerOnce}, want: 200,
			wantPrompts: []SecretPrompt{prompt(tokenRef, "GET", "/v1/me", false)},
			wantHeader:  http.Header{"Authorization": {tokenValue}, "Accept-Encoding": {"identity"}}},
		{name: "json body", raw: rawReq("POST", "/v1/login", `{"t":"`+tokenRefText+`"}`, jsonCT),
			answers: []Answer{AnswerOnce}, want: 200,
			wantPrompts: []SecretPrompt{prompt(tokenRef, "POST", "/v1/login", false)},
			wantBody:    `{"t":"` + tokenValue + `"}`},
		{name: "form body", raw: rawReq("POST", "/v1/login", "t="+tokenRefText, "Content-Type: application/x-www-form-urlencoded"),
			answers: []Answer{AnswerOnce}, want: 200,
			wantPrompts: []SecretPrompt{prompt(tokenRef, "POST", "/v1/login", false)},
			wantBody:    "t=" + tokenValue},
		{name: "text body", raw: rawReq("POST", "/v1/login", tokenRefText, "Content-Type: text/plain"),
			want: 400, wantErr: ErrBodyFormat},
		{name: "body without content type", raw: rawReq("POST", "/v1/login", tokenRefText),
			want: 400, wantErr: ErrBodyFormat},
		{name: "two content types", raw: rawReq("POST", "/v1/login", `"`+tokenRefText+`"`, jsonCT, jsonCT),
			want: 400, wantErr: ErrBodyFormat},
		{name: "header not allowed", raw: rawReq("GET", "/v1/me", "", "X-Other: "+tokenRefText),
			want: 403, wantErr: policy.ErrNotAllowed},
		{name: "body with the wrong method", raw: rawReq("PUT", "/v1/login", `"`+tokenRefText+`"`, jsonCT),
			want: 403, wantErr: policy.ErrNotAllowed},
		{name: "unknown secret", raw: rawReq("GET", "/v1/me", "", "Authorization: {{bitgote:demo/prod/NOPE}}"),
			want: 403, wantErr: policy.ErrUnknownSecret},
		{name: "other project", raw: rawReq("GET", "/v1/me", "", "Authorization: {{bitgote:other/prod/TOKEN}}"),
			want: 403, wantErr: policy.ErrUnknownSecret},
		{name: "human says no", raw: rawReq("GET", "/v1/me", "", "Authorization: "+tokenRefText),
			want: 403, wantErr: ErrNotApproved,
			wantPrompts: []SecretPrompt{prompt(tokenRef, "GET", "/v1/me", false)}},
		{name: "approver fails", raw: rawReq("GET", "/v1/me", "", "Authorization: "+tokenRefText),
			approverErr: errors.New("no tty"), want: 403, wantErr: ErrNotApproved,
			wantPrompts: []SecretPrompt{prompt(tokenRef, "GET", "/v1/me", false)}},
		{name: "not in the vault", raw: rawReq("GET", "/v1/me", "", "X-Gone: {{bitgote:demo/prod/GONE}}"),
			answers: []Answer{AnswerOnce}, want: 403, wantErr: ErrNoValue},
		{name: "unclosed reference", raw: rawReq("GET", "/v1/me", "", "Authorization: {{bitgote:demo/prod/TOKEN"),
			want: 400, wantErr: ErrUnclosedRef},
		{name: "invalid reference", raw: rawReq("GET", "/v1/me", "", "Authorization: {{bitgote:demo/TOKEN}}"),
			want: 400, wantErr: secret.ErrInvalidRef},
		{name: "outside a json string", raw: rawReq("POST", "/v1/login", `{"t":`+tokenRefText+`}`, jsonCT),
			answers: []Answer{AnswerOnce}, want: 400, wantErr: ErrJSONPosition},
		{name: "value unsafe in a header", raw: rawReq("GET", "/v1/me", "", "X-Multi: {{bitgote:demo/prod/MULTILINE}}"),
			answers: []Answer{AnswerOnce}, want: 400, wantErr: ErrHeaderUnsafe},
		{name: "suspicious path", raw: rawReq("GET", "/v1/../me", "", "Authorization: "+tokenRefText),
			answers: []Answer{AnswerOnce}, want: 403, wantErr: policy.ErrSuspiciousPath},
		{name: "always", raw: rawReq("GET", "/v1/me", "", "X-Api-Key: "+alwaysRefText),
			answers: []Answer{AnswerSession}, want: 200,
			wantPrompts: []SecretPrompt{prompt(alwaysRef, "GET", "/v1/me", true)},
			wantHeader:  http.Header{"X-Api-Key": {alwaysValue}, "Accept-Encoding": {"identity"}}},
		{name: "headers by name, then the body",
			raw:     rawReq("POST", "/v1/login", `"`+tokenRefText+`"`, "X-Api-Key: "+alwaysRefText, "Authorization: "+tokenRefText, jsonCT),
			answers: []Answer{AnswerOnce, AnswerOnce}, want: 200,
			wantPrompts: []SecretPrompt{prompt(tokenRef, "POST", "/v1/login", false), prompt(alwaysRef, "POST", "/v1/login", true)},
			wantHeader: http.Header{"Authorization": {tokenValue}, "X-Api-Key": {alwaysValue}, "Accept-Encoding": {"identity"},
				"Content-Type": {"application/json"}, "Content-Length": {strconv.Itoa(len(tokenValue) + 2)}},
			wantBody: `"` + tokenValue + `"`},
		{name: "second one refused",
			raw:     rawReq("GET", "/v1/me", "", "X-Api-Key: "+alwaysRefText, "Authorization: "+tokenRefText),
			answers: []Answer{AnswerOnce}, want: 403, wantErr: ErrNotApproved,
			wantPrompts: []SecretPrompt{prompt(tokenRef, "GET", "/v1/me", false), prompt(alwaysRef, "GET", "/v1/me", true)}},
		{name: "prompt without the query", raw: rawReq("GET", "/v1/me?q=1", "", "Authorization: "+tokenRefText),
			answers: []Answer{AnswerOnce}, want: 200,
			wantPrompts: []SecretPrompt{prompt(tokenRef, "GET", "/v1/me", false)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, testPolicy)
			h.approver.answers = tt.answers
			h.approver.err = tt.approverErr
			resp, body := dialAgent(t, h).do(t, tt.raw)
			if got := h.approver.got(); !slices.Equal(got, tt.wantPrompts) {
				t.Errorf("prompts = %+v, want %+v", got, tt.wantPrompts)
			}
			if tt.wantErr != nil {
				checkDenied(t, h, resp, body, tt.want, tt.wantErr)
				return
			}
			if resp.StatusCode != tt.want || body != "hola" {
				t.Fatalf("response = %d %q", resp.StatusCode, body)
			}
			s := h.gotSeen()[0]
			if tt.wantHeader != nil && !equalHeader(s.Header, tt.wantHeader) {
				t.Errorf("upstream header = %v, want %v", s.Header, tt.wantHeader)
			}
			if tt.wantBody != "" && (s.Body != tt.wantBody || s.Length != int64(len(tt.wantBody))) {
				t.Errorf("upstream body = %q (length %d), want %q", s.Body, s.Length, tt.wantBody)
			}
			// Between intercept and request, every answer and then one
			// secret event per reference.
			events := h.events.got()
			checkNoToken(t, events)
			var want, secrets []Event
			for i, p := range tt.wantPrompts {
				reason := "once"
				if tt.answers[i] == AnswerSession && !p.Always {
					reason = "session"
				}
				e := Event{Kind: EventApproval, Host: p.Host, Ref: p.Ref.String(), Method: p.Method, Path: p.Path, Reason: reason}
				want = append(want, e)
				e.Kind, e.Reason = EventSecret, ""
				secrets = append(secrets, e)
			}
			want = append(want, secrets...)
			if got := events[1 : len(events)-1]; !slices.Equal(got, want) {
				t.Errorf("events = %+v, want %+v", got, want)
			}
		})
	}
}

// An error that quotes a value doesn't take it to the agent or the audit.
func TestFailRedacts(t *testing.T) {
	h := newHarness(t, testPolicy)
	rec := httptest.NewRecorder()
	h.srv.fail(rec, "api.secret.com", withStatus(http.StatusBadGateway, errors.New("upstream said "+tokenValue)))
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", rec.Code)
	}
	if body := rec.Body.String(); strings.Contains(body, tokenValue) || !strings.Contains(body, secret.Placeholder) {
		t.Errorf("body = %q, want the value redacted", body)
	}
	if e := lastEvent(t, h); !strings.Contains(e.Reason, secret.Placeholder) {
		t.Errorf("event = %+v, want the value redacted", e)
	}
}

// The body with the values is wiped once the transport closes it.
func TestOutgoingWipesBody(t *testing.T) {
	h := newHarness(t, testPolicy)
	h.approver.answers = []Answer{AnswerOnce}
	raw := rawReq("POST", "/v1/login", `"`+tokenRefText+`"`, "Content-Type: application/json")
	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatalf("ReadRequest: %v", err)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	out, err := h.srv.outgoing(r, "api.secret.com", body)
	if err != nil {
		t.Fatalf("outgoing: %v", err)
	}
	wb, ok := out.Body.(*wipeBody)
	if !ok {
		t.Fatalf("body is a %T, want *wipeBody", out.Body)
	}
	b := wb.b
	if got, _ := io.ReadAll(out.Body); string(got) != `"`+tokenValue+`"` {
		t.Fatalf("body = %q", got)
	}
	if err := out.Body.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if strings.Trim(string(b), "\x00") != "" {
		t.Errorf("body after Close = %q, want zeros", b)
	}
}

// A request that fails after the body was prepared leaves nothing of it
// behind: the body that would have been sent is wiped, not just dropped.
func TestOutgoingWipesBodyOnFailure(t *testing.T) {
	h := newHarness(t, testPolicy)
	h.approver.answers = []Answer{AnswerNo}
	raw := rawReq("GET", "/v1/me", `{"a":"plain"}`, "Authorization: "+tokenRefText)
	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatalf("ReadRequest: %v", err)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if _, err := h.srv.outgoing(r, "api.secret.com", body); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("outgoing error = %v, want %v", err, ErrNotApproved)
	}
	if strings.Trim(string(body), "\x00") != "" {
		t.Errorf("body after the failure = %q, want zeros", body)
	}
}

// A session answer covers later requests, on other connections too.
func TestInterceptSessionGrant(t *testing.T) {
	h := newHarness(t, testPolicy)
	h.approver.answers = []Answer{AnswerSession}
	req := rawReq("GET", "/v1/me", "", "Authorization: "+tokenRefText)
	a := dialAgent(t, h)
	for _, a := range []*agentConn{a, a, dialAgent(t, h)} {
		if resp, _ := a.do(t, req); resp.StatusCode != 200 {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
	}
	if n := len(h.approver.got()); n != 1 {
		t.Errorf("asked %d times, want 1", n)
	}
	if n := h.hits.Load(); n != 3 {
		t.Errorf("upstream hits = %d, want 3", n)
	}
}

func TestInterceptAlwaysAsks(t *testing.T) {
	h := newHarness(t, testPolicy)
	h.approver.answers = []Answer{AnswerSession, AnswerSession}
	a := dialAgent(t, h)
	req := rawReq("GET", "/v1/me", "", "X-Api-Key: "+alwaysRefText)
	for range 2 {
		if resp, _ := a.do(t, req); resp.StatusCode != 200 {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
	}
	if resp, _ := a.do(t, req); resp.StatusCode != 403 {
		t.Fatalf("third request: status = %d, want 403 once the answers ran out", resp.StatusCode)
	}
	if n := len(h.approver.got()); n != 3 {
		t.Errorf("asked %d times, want 3", n)
	}
}
