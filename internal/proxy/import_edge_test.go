package proxy

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/provider"
	"github.com/matiasvagli/bitgote/internal/secret"
)

func TestImportReplyIsJSON(t *testing.T) {
	h := newImportHarness(t)
	h.approver.answers = []Answer{AnswerOnce}
	resp, err := agentClient(t, h).Post("https://"+importHost+"/import/rw", "", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
}

// A variable's name can be another variable's value, in any case. The
// name would go to the audit log and the vault as a ref, where nothing
// redacts it: the import is refused, before anything is stored.
func TestImportNameIsAValue(t *testing.T) {
	const name = "SHARED_NAME_AS_VALUE"
	for _, value := range []string{name, strings.ToLower(name)} {
		t.Run(value, func(t *testing.T) {
			h := newImportHarness(t)
			h.approver.answers = []Answer{AnswerOnce}
			h.setRespond(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"data":{"variables":{"`+name+`":"`+dbValue+`","OTHER":"`+value+`"}}}`)
			})
			before := len(h.vault)
			code, body := postImport(t, h, "rw")
			if code != http.StatusBadGateway {
				t.Fatalf("status = %d, body %q", code, body)
			}
			if strings.Contains(strings.ToLower(body), strings.ToLower(name)) {
				t.Errorf("reply %q shows a value", body)
			}
			if len(h.vault) != before {
				t.Errorf("vault grew from %d to %d", before, len(h.vault))
			}
			for _, e := range h.events.got() {
				if e.Kind == EventImport || strings.Contains(strings.ToLower(e.Ref+e.Reason+e.Path), strings.ToLower(name)) {
					t.Errorf("event %+v", e)
				}
			}
		})
	}
}

// A fetch that fails on a variable can't name it if its name holds a value
// of the response: the redactor doesn't have those values yet.
func TestImportFailureNameIsAValue(t *testing.T) {
	const value = "imp_name_value_333"
	upper := "X_" + strings.ToUpper(value)
	for name, vars := range map[string]string{
		"invalid name":  `"x-` + value + `":"fake-value-123","A":"` + value + `"`,
		"not a string":  `"` + upper + `":1,"A":"` + value + `"`,
		"duplicate key": `"` + upper + `":"fake-value-123","` + upper + `":"fake-value-456","A":"` + value + `"`,
	} {
		t.Run(name, func(t *testing.T) {
			h := newImportHarness(t)
			h.approver.answers = []Answer{AnswerOnce}
			h.setRespond(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"data":{"variables":{`+vars+`}}}`)
			})
			code, body := postImport(t, h, "rw")
			if code != http.StatusBadGateway {
				t.Fatalf("status = %d, body %q", code, body)
			}
			for what, s := range map[string]string{"reply": body, "events": fmt.Sprint(h.events.got())} {
				if strings.Contains(strings.ToLower(s), value) {
					t.Errorf("%s shows a value: %q", what, s)
				}
			}
		})
	}
}

func TestImportDoerRefuses(t *testing.T) {
	h := newImportHarness(t)
	src := provider.Railway{Project: "p1", Environment: "e1"}
	u := h.srv.newUpstream(src.Host(), nil, false)
	defer u.close()
	value := func(s string) secret.Value {
		v, err := secret.NewValue([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	tests := []struct {
		name    string
		url     string
		host    string
		token   string
		wantErr error
	}{
		{name: "other host", url: "https://api.secret.com/graphql/v2", token: tokenValue},
		{name: "plain http", url: "http://" + railwayHost + "/graphql/v2", token: tokenValue},
		{name: "other Host header", url: "https://" + railwayHost + "/graphql/v2", host: "api.secret.com", token: tokenValue},
		{name: "token breaks the header", url: "https://" + railwayHost + "/graphql/v2", token: multiValue, wantErr: ErrHeaderUnsafe},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := http.NewRequest(http.MethodPost, tt.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Host = tt.host
			resp, err := h.srv.importDoer(u, src, value(tt.token))(r)
			if resp != nil {
				resp.Body.Close()
			}
			if err == nil || tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
			if strings.Contains(err.Error(), tt.token) || r.Header.Get("Project-Access-Token") != "" {
				t.Error("the token leaked into the error or the request")
			}
			if n := h.hits.Load(); n != 0 {
				t.Errorf("provider got %d requests", n)
			}
		})
	}
}

func TestImportAfterApproval(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(h *harness)
		code    int
		wantErr error
	}{
		// The provider's host is fixed in the code, not listed by the
		// human: it has to be public.
		{name: "provider resolves to loopback", code: 502, wantErr: ErrImportFailed,
			setup: func(h *harness) { h.res.addrs[railwayHost] = addrs("127.0.0.1") }},
		{name: "audit fails on the approval", code: 503, wantErr: ErrAuditDown,
			setup: func(h *harness) { h.events.breakOn = EventApproval }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newImportHarness(t)
			h.approver.answers = []Answer{AnswerOnce}
			tt.setup(h)
			code, body := postImport(t, h, "rw")
			if code != tt.code || !strings.Contains(body, tt.wantErr.Error()) {
				t.Errorf("got %d %q, want %d %v", code, body, tt.code, tt.wantErr)
			}
			if n := h.hits.Load(); n != 0 {
				t.Errorf("provider got %d requests", n)
			}
			if _, ok := h.vault[dbRef]; ok {
				t.Error("DATABASE_URL stored")
			}
		})
	}
}

func TestImportOnlyOnPort443(t *testing.T) {
	h := newImportHarness(t)
	resp, _ := h.send(t, connectReq(importHost+":8443", goodAuth))
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
	if d := h.net.got(); len(d) != 0 {
		t.Errorf("dialed %v", d)
	}
}

func TestImportHostIsNeverDialed(t *testing.T) {
	h := newImportHarness(t)
	for _, target := range []string{importHost + ":443", "BITGOTE.INVALID:443", importHost + ".:443"} {
		resp, _ := h.send(t, connectReq(target, goodAuth))
		if resp.StatusCode != http.StatusOK {
			t.Errorf("CONNECT %s = %d, want 200", target, resp.StatusCode)
		}
	}
	if d, l := h.net.got(), h.res.got(); len(d) != 0 || len(l) != 0 {
		t.Errorf("dialed %v, looked up %v", d, l)
	}
}

func TestImportSessionAnswerCountsOnce(t *testing.T) {
	h := newImportHarness(t)
	h.approver.answers = []Answer{AnswerSession}
	if code, body := postImport(t, h, "rw"); code != http.StatusOK {
		t.Fatalf("first import: %d %q", code, body)
	}
	// The next answer is no: an import is asked every time.
	if code, _ := postImport(t, h, "rw"); code != http.StatusForbidden {
		t.Errorf("second import status = %d, want 403", code)
	}
	if n := len(h.approver.gotImports()); n != 2 {
		t.Errorf("asked %d times, want 2", n)
	}
}

// If the audit log fails while it records the variables, the agent gets no
// refs: nothing it learns from the import is missing from the log.
func TestImportAuditFailsWhileStoring(t *testing.T) {
	h := newImportHarness(t)
	h.approver.answers = []Answer{AnswerOnce}
	h.events.breakOn = EventImport
	code, body := postImport(t, h, "rw")
	if code != http.StatusServiceUnavailable || strings.Contains(body, "DATABASE_URL") {
		t.Fatalf("status = %d, body %q", code, body)
	}
}

func TestImportUnknownState(t *testing.T) {
	// A state store doesn't know is refused, not reported as stored.
	h := newImportHarness(t)
	imp, ok := h.srv.policy.Import("rw")
	if !ok {
		t.Fatal("rw not in the policy")
	}
	v, err := secret.NewValue([]byte("fake-odd-value-123"))
	if err != nil {
		t.Fatal(err)
	}
	before := len(h.vault)
	_, err = h.srv.store(imp, railwayHost, []provider.Entry{{Name: "ODD", State: provider.State(99), Value: v}})
	if !errors.Is(err, ErrImportFailed) {
		t.Fatalf("err = %v, want %v", err, ErrImportFailed)
	}
	// Its value is not in the redactor yet, and its name could hold it.
	if strings.Contains(err.Error(), "ODD") {
		t.Errorf("err %q names the variable", err)
	}
	if len(h.vault) != before {
		t.Error("an entry of unknown state was stored")
	}
	for _, e := range h.events.got() {
		if e.Kind == EventImport {
			t.Errorf("import event %+v", e)
		}
	}
}
