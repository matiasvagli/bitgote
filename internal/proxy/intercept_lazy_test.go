package proxy

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// The check at CONNECT is not a pass: the name is resolved and checked again
// when the connection is made. A name that was public at CONNECT and points
// to the local network at the first request (DNS rebinding) never connects.
func TestInterceptRebindAfterConnect(t *testing.T) {
	h := newHarness(t, testPolicy)
	a := dialAgent(t, h)
	h.res.mu.Lock()
	h.res.addrs["api.secret.com"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	h.res.mu.Unlock()
	resp, body := a.do(t, rawReq("GET", "/public/x", ""))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %q)", resp.StatusCode, body)
	}
	if d := h.net.got(); len(d) != 0 {
		t.Errorf("dials = %v, want none", d)
	}
	if n := h.hits.Load(); n != 0 {
		t.Errorf("upstream hits = %d, want 0", n)
	}
	e := lastEvent(t, h)
	if e.Kind != EventDenied || !strings.Contains(e.Reason, ErrBlockedAddr.Error()) {
		t.Errorf("event = %+v, want denied with %q", e, ErrBlockedAddr)
	}
}

// A request with a reference connects only after the human said yes: not
// while the question is open, and never after a no.
func TestInterceptDialsAfterApproval(t *testing.T) {
	t.Run("no", func(t *testing.T) {
		h := newHarness(t, testPolicy)
		h.approver.answers = []Answer{AnswerNo}
		a := dialAgent(t, h)
		resp, body := a.do(t, rawReq("GET", "/v1/me", "", "Authorization: "+tokenRefText))
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (body %q)", resp.StatusCode, body)
		}
		if d := h.net.got(); len(d) != 0 {
			t.Errorf("dials = %v, want none", d)
		}
	})
	t.Run("slow yes", func(t *testing.T) {
		h := newHarness(t, testPolicy)
		h.approver.answers = []Answer{AnswerOnce}
		h.approver.delay = 500 * time.Millisecond
		a := dialAgent(t, h)
		if _, err := io.WriteString(a.tc, rawReq("GET", "/v1/me", "", "Authorization: "+tokenRefText)); err != nil {
			t.Fatalf("write: %v", err)
		}
		time.Sleep(100 * time.Millisecond) // the question is open
		if d := h.net.got(); len(d) != 0 {
			t.Fatalf("dials while the question is open = %v, want none", d)
		}
		resp, err := http.ReadResponse(a.br, &http.Request{Method: "GET"})
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if d := h.net.got(); len(d) != 1 {
			t.Errorf("dials after the yes = %v, want one", d)
		}
	})
}

// An address blocked at connection time is a 403, as it is at CONNECT.
func TestUpstreamErrBlockedAddr(t *testing.T) {
	err := upstreamErr(t.Context(), fmt.Errorf("127.0.0.1: %w", ErrBlockedAddr))
	var se *statusError
	if !errors.As(err, &se) || se.code != http.StatusForbidden {
		t.Errorf("err = %v, want status 403", err)
	}
	if !errors.Is(err, ErrBlockedAddr) {
		t.Errorf("err = %v, lost ErrBlockedAddr", err)
	}
}
