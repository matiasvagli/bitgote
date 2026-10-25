package proxy

import (
	"net/http"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/matiasvagli/bitgote/internal/secret"
)

// A secret only goes out while the events are being recorded: otherwise a
// value could leave without a trace.
func TestSecretsNeedAHealthyRecorder(t *testing.T) {
	withRef := rawReq("GET", "/v1/me", "", "Authorization: Bearer "+tokenRefText)
	tests := []struct {
		name        string
		raw         string
		setup       func(*fakeEvents)
		want        int
		wantErr     error // nil: sent upstream
		wantPrompts int
	}{
		{name: "healthy", raw: withRef, want: 200, wantPrompts: 1},
		// Checked before asking the human about something that can't go out.
		{name: "down before the request", raw: withRef, setup: (*fakeEvents).down,
			want: 503, wantErr: ErrAuditDown},
		// The write of the secret event is what fails: the value was already
		// in the request, which must not be sent.
		{name: "fails recording the secret", raw: withRef,
			setup: func(f *fakeEvents) { f.breakOn = EventSecret },
			want:  503, wantErr: ErrAuditDown, wantPrompts: 1},
		// Nothing of the vault goes out without references: not blocked.
		{name: "no references", raw: rawReq("GET", "/public/x", ""), setup: (*fakeEvents).down, want: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, testPolicy)
			h.approver.answers = []Answer{AnswerOnce}
			if tt.setup != nil {
				tt.setup(h.events)
			}
			resp, body := dialAgent(t, h).do(t, tt.raw)
			if got := len(h.approver.got()); got != tt.wantPrompts {
				t.Errorf("prompts = %d, want %d", got, tt.wantPrompts)
			}
			if tt.wantErr != nil {
				checkDenied(t, h, resp, body, tt.want, tt.wantErr)
				return
			}
			if resp.StatusCode != tt.want || body != "hola" {
				t.Fatalf("response = %d %q", resp.StatusCode, body)
			}
		})
	}
}

// When it fails recording the secret, the event is still there, without the
// value, and the upstream saw nothing.
func TestSecretNeverSentIfItsEventFails(t *testing.T) {
	h := newHarness(t, testPolicy)
	h.approver.answers = []Answer{AnswerOnce}
	h.events.breakOn = EventSecret
	resp, body := dialAgent(t, h).do(t, rawReq("GET", "/v1/me", "", "Authorization: "+tokenRefText))
	checkDenied(t, h, resp, body, http.StatusServiceUnavailable, ErrAuditDown)
	if len(h.gotSeen()) != 0 {
		t.Errorf("upstream saw %+v", h.gotSeen())
	}
	kinds := []EventKind{}
	for _, e := range h.events.got() {
		kinds = append(kinds, e.Kind)
	}
	if want := []EventKind{EventIntercept, EventApproval, EventSecret, EventDenied}; !slices.Equal(kinds, want) {
		t.Errorf("events = %v, want %v", kinds, want)
	}
}

// countVault counts the values asked of the vault.
type countVault struct {
	fakeVault
	gets atomic.Int32
}

func (c *countVault) Get(r secret.Ref) (secret.Secret, error) {
	c.gets.Add(1)
	return c.fakeVault.Get(r)
}

// The check comes before any value is taken out of the vault, not just
// before the human is asked.
func TestUnhealthyRecorderNeverReadsTheVault(t *testing.T) {
	h := newHarness(t, testPolicy)
	v := &countVault{fakeVault: testVault()}
	h.srv.secrets = v
	h.events.down()
	resp, body := dialAgent(t, h).do(t, rawReq("GET", "/v1/me", "", "Authorization: "+tokenRefText))
	checkDenied(t, h, resp, body, http.StatusServiceUnavailable, ErrAuditDown)
	if n := v.gets.Load(); n != 0 {
		t.Errorf("vault reads = %d, want 0", n)
	}
}

// A tunnel carries nothing from the vault: it is not stopped by the recorder
// (a failed log stops the whole proxy from outside, see cli).
func TestTunnelIgnoresTheRecorderHealth(t *testing.T) {
	h := newHarness(t, testPolicy)
	h.events.down()
	if got := get(t, upstreamClient(t, h), "https://example.com/"); got != "hola" {
		t.Fatalf("body = %q, want hola", got)
	}
}
