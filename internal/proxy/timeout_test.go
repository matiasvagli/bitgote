package proxy

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// A body that doesn't arrive in time is refused before anything is asked:
// an agent that sends half a request doesn't hold the proxy.
func TestSlowRequestBody(t *testing.T) {
	h := newHarness(t, testPolicy)
	h.srv.bodyTimeout = 100 * time.Millisecond
	h.approver.answers = []Answer{AnswerOnce}
	a := dialAgent(t, h)
	_ = a.tc.SetDeadline(time.Now().Add(5 * time.Second))
	// 40 bytes promised, fewer sent.
	raw := "POST /v1/login HTTP/1.1\r\nHost: api.secret.com\r\nContent-Type: application/json\r\n" +
		"Content-Length: 40\r\n\r\n\"" + tokenRefText
	resp, body := a.do(t, raw)
	checkDenied(t, h, resp, body, http.StatusRequestTimeout, ErrSlowBody)
	if n := len(h.approver.got()); n != 0 {
		t.Errorf("asked %d times about a request that never arrived", n)
	}
}

// An upstream that doesn't give its whole response in time is cut, with or
// without headers sent.
func TestSlowUpstream(t *testing.T) {
	tests := []struct {
		name    string
		respond func(w http.ResponseWriter, stop <-chan struct{})
	}{
		{name: "no headers", respond: func(w http.ResponseWriter, stop <-chan struct{}) { <-stop }},
		{name: "body never ends", respond: func(w http.ResponseWriter, stop <-chan struct{}) {
			w.Header().Set("Content-Length", "10")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("hol"))
			w.(http.Flusher).Flush()
			<-stop
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, testPolicy)
			h.srv.upstreamTimeout = 100 * time.Millisecond
			stop := make(chan struct{})
			t.Cleanup(func() { close(stop) }) // before the upstream closes
			h.respond = func(w http.ResponseWriter, r *http.Request) { tt.respond(w, stop) }
			a := dialAgent(t, h)
			_ = a.tc.SetDeadline(time.Now().Add(5 * time.Second))

			resp, body := a.do(t, rawReq("GET", "/public/x", ""))
			if resp.StatusCode != http.StatusGatewayTimeout {
				t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, http.StatusGatewayTimeout, body)
			}
			if strings.Contains(body, "hol") {
				t.Errorf("body = %q, want nothing of the partial response", body)
			}
			e := lastEvent(t, h)
			if e.Kind != EventDenied || !strings.Contains(e.Reason, ErrUpstreamSlow.Error()) {
				t.Errorf("event = %+v, want denied with %q", e, ErrUpstreamSlow)
			}
		})
	}
}

// Neither limit counts the human's time: a yes that takes longer than both
// still goes through, with the value in the body or in a header.
func TestTimeoutsSkipTheHuman(t *testing.T) {
	tests := []struct{ name, req string }{
		{"in the body", rawReq("POST", "/v1/login", `"`+tokenRefText+`"`, "Content-Type: application/json")},
		// No body: the server is already reading the connection when the
		// handler starts, so the body's limit reaches that read too.
		{"in a header", rawReq("GET", "/v1/me", "", "Authorization: "+tokenRefText)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, testPolicy)
			h.srv.bodyTimeout = 100 * time.Millisecond
			h.srv.upstreamTimeout = 100 * time.Millisecond
			h.approver.answers = []Answer{AnswerOnce}
			h.approver.delay = 300 * time.Millisecond
			a := dialAgent(t, h)
			_ = a.tc.SetDeadline(time.Now().Add(5 * time.Second))

			resp, body := a.do(t, tt.req)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body %q)", resp.StatusCode, body)
			}
			if n := h.hits.Load(); n != 1 {
				t.Errorf("upstream hits = %d, want 1", n)
			}
		})
	}
}

// New sets both limits: a zero one would cut every body or answer that isn't
// already there.
func TestNewSetsTimeouts(t *testing.T) {
	h := newHarness(t, testPolicy)
	if h.srv.bodyTimeout != bodyTimeout || h.srv.upstreamTimeout != upstreamTimeout {
		t.Errorf("timeouts = %v, %v; want %v, %v", h.srv.bodyTimeout, h.srv.upstreamTimeout, bodyTimeout, upstreamTimeout)
	}
}
