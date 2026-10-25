package proxy

import (
	"io"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"
)

func TestAskSession(t *testing.T) {
	tests := []struct {
		name       string
		answers    []Answer
		wantAsks   []string
		wantEvents []Event
	}{
		{name: "session asks once", answers: []Answer{AnswerSession},
			wantAsks: []string{"ask.secret.com"},
			wantEvents: []Event{
				{Kind: EventApproval, Host: "ask.secret.com", Reason: "session"},
				{Kind: EventTunnel, Host: "ask.secret.com"},
				{Kind: EventTunnel, Host: "ask.secret.com"},
			}},
		{name: "once asks every time", answers: []Answer{AnswerOnce, AnswerOnce},
			wantAsks: []string{"ask.secret.com", "ask.secret.com"},
			wantEvents: []Event{
				{Kind: EventApproval, Host: "ask.secret.com", Reason: "once"},
				{Kind: EventTunnel, Host: "ask.secret.com"},
				{Kind: EventApproval, Host: "ask.secret.com", Reason: "once"},
				{Kind: EventTunnel, Host: "ask.secret.com"},
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, askPolicy)
			h.approver.answers = tt.answers
			// A client each time, so each request opens its own CONNECT.
			for range 2 {
				if got := get(t, proxyClient(t, h, h.srv.upstreamRoots), "https://ask.secret.com/"); got != "hola" {
					t.Fatalf("body = %q, want hola", got)
				}
			}
			if got := h.approver.gotHosts(); !slices.Equal(got, tt.wantAsks) {
				t.Errorf("asked about %v, want %v", got, tt.wantAsks)
			}
			events := h.events.got()
			checkNoToken(t, events)
			if !slices.Equal(events, tt.wantEvents) {
				t.Errorf("events = %+v, want %+v", events, tt.wantEvents)
			}
		})
	}
}

// A session yes covers that host and port only.
func TestAskSessionOtherPort(t *testing.T) {
	h := newHarness(t, askPolicy)
	h.approver.answers = []Answer{AnswerSession}
	for _, target := range []string{"ask.secret.com:443", "ask.secret.com:443", "ask.secret.com:8443"} {
		h.send(t, connectReq(target, goodAuth))
	}
	want := []string{"ask.secret.com", "ask.secret.com:8443"}
	if got := h.approver.gotHosts(); !slices.Equal(got, want) {
		t.Errorf("asked about %v, want %v", got, want)
	}
}

// An agent that gives up stops waiting for the human: the question is
// withdrawn and nothing is looked up.
func TestAskCanceled(t *testing.T) {
	h := newHarness(t, askPolicy)
	h.approver.hold = make(chan struct{})
	c, err := net.Dial("tcp", h.proxy.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	if _, err := io.WriteString(c, connectReq("ask.secret.com:443", goodAuth)); err != nil {
		t.Fatalf("write: %v", err)
	}
	select {
	case <-h.approver.hold:
	case <-time.After(5 * time.Second):
		t.Fatal("the human was never asked")
	}
	c.Close()

	want := Event{Kind: EventApproval, Host: "ask.secret.com", Reason: "no: context canceled"}
	deadline := time.Now().Add(5 * time.Second)
	for !slices.Contains(h.events.got(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("events = %+v, want %+v", h.events.got(), want)
		}
		time.Sleep(time.Millisecond)
	}
	if len(h.res.got()) != 0 || len(h.net.got()) != 0 {
		t.Errorf("lookups %v, dials %v after a canceled question", h.res.got(), h.net.got())
	}
}

// What the agent gets when the human says no.
func TestAskDeniedResponse(t *testing.T) {
	h := newHarness(t, askPolicy)
	resp, _ := h.send(t, connectReq("ask.secret.com:443", goodAuth))
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden || string(b) != "bitgote: connection not approved: ask.secret.com\n" {
		t.Errorf("response = %d %q", resp.StatusCode, b)
	}
	want := []Event{
		{Kind: EventApproval, Host: "ask.secret.com", Reason: "no"},
		{Kind: EventDenied, Host: "ask.secret.com", Reason: "connection not approved: ask.secret.com"},
	}
	if got := h.events.got(); !slices.Equal(got, want) {
		t.Errorf("events = %+v, want %+v", got, want)
	}
}
