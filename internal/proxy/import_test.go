package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/provider"
	"github.com/matiasvagli/bitgote/internal/secret"
)

var (
	railwayHost = provider.Railway{}.Host()
	vercelHost  = provider.Vercel{}.Host()
)

func isProviderHost(name string) bool { return name == railwayHost || name == vercelHost }

// importPolicy adds three imports to testPolicy. gone's token is not in the
// vault.
const importPolicy = testPolicy + `import:
  rw:
    provider: railway
    token: demo/prod/TOKEN
    project: p1
    environment: e1
    service: s1
    into: prod-api
  vc:
    provider: vercel
    token: demo/prod/ALWAYS
    project: web
    team: t1
    target: production
    into: prod-web
  gone:
    provider: railway
    token: demo/prod/GONE
    project: p1
    environment: e1
    into: prod-gone
`

// The providers' values. Like the vault's, they must never reach the agent
// or the audit log.
const (
	dbValue      = "postgresql://u:imp-db-pass-111@db:5432/x"
	keyValue     = "imp-secret-key-2222"
	oldKeyValue  = "old-secret-key-0000"
	webValue     = "imp-web-secret-3333"
	providerBody = "fake-provider-detail"
)

var importedValues = []string{dbValue, keyValue, webValue}

// systemValue is Railway's own: listed, but neither stored nor redacted.
const systemValue = "sistemazona-production"

var (
	dbRef  = secret.Ref{Project: "demo", Env: "prod-api", Name: "DATABASE_URL"}
	keyRef = secret.Ref{Project: "demo", Env: "prod-api", Name: "SECRET_KEY"}
)

// providers answers as Railway and Vercel would, on their hosts only.
func providers(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Host {
	case railwayHost:
		_, _ = io.WriteString(w, `{"data":{"variables":{"DATABASE_URL":"`+dbValue+`","SECRET_KEY":"`+keyValue+`","DEBUG":"1","RAILWAY_ENVIRONMENT_NAME":"`+systemValue+`"}}}`)
	case vercelHost:
		_, _ = io.WriteString(w, `{"envs":[
			{"key":"AUTH_SECRET","value":"`+webValue+`","type":"encrypted","decrypted":true,"target":["production"]},
			{"key":"MP_TOKEN","type":"sensitive","target":["production"]}]}`)
	default:
		_, _ = io.WriteString(w, "hola "+dbValue+" "+keyValue+" "+systemValue)
	}
}

func newImportHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, importPolicy)
	h.vault[keyRef] = oldKeyValue
	h.setRespond(providers)
	return h
}

// postImport sends what the agent sends and returns the status and body.
func postImport(t *testing.T, h *harness, name string) (int, string) {
	t.Helper()
	resp, err := agentClient(t, h).Post("https://"+importHost+"/import/"+name, "", nil)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, string(b)
}

// checkNoImported fails if s holds any provider value.
func checkNoImported(t *testing.T, what, s string) {
	t.Helper()
	for _, v := range append(slices.Clone(importedValues), oldKeyValue, providerBody, testToken, tokenValue, alwaysValue) {
		if strings.Contains(s, v) {
			t.Errorf("%s has a value: %q", what, s)
		}
	}
}

func checkEventsClean(t *testing.T, h *harness) {
	t.Helper()
	for _, e := range h.events.got() {
		s := e.Host + e.Reason + e.Method + e.Path + e.Ref
		checkNoImported(t, "event", s)
		// Not a secret, but the value is dropped: nothing carries it.
		if strings.Contains(s, systemValue) {
			t.Errorf("event has a system value: %q", s)
		}
	}
}

func TestImportRailway(t *testing.T) {
	h := newImportHarness(t)
	h.approver.answers = []Answer{AnswerOnce}

	code, body := postImport(t, h, "rw")
	if code != http.StatusOK {
		t.Fatalf("status = %d, body %q", code, body)
	}
	checkNoImported(t, "reply", body)
	if strings.Contains(body, systemValue) {
		t.Errorf("reply has a system value: %q", body)
	}
	var got importReply
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("reply is not json: %v", err)
	}
	want := []string{"demo/prod-api/DATABASE_URL new", "demo/prod-api/DEBUG short",
		"demo/prod-api/RAILWAY_ENVIRONMENT_NAME system", "demo/prod-api/SECRET_KEY kept"}
	var refs []string
	for _, r := range got.Refs {
		refs = append(refs, r.Ref+" "+r.Status)
	}
	if got.Import != "rw" || !slices.Equal(refs, want) {
		t.Errorf("reply = %s %v, want rw %v", got.Import, refs, want)
	}

	// New ones are stored; existing ones are not touched.
	if h.vault[dbRef] != dbValue {
		t.Error("DATABASE_URL not stored")
	}
	if h.vault[keyRef] != oldKeyValue {
		t.Error("SECRET_KEY was overwritten")
	}
	if _, ok := h.vault[secret.Ref{Project: "demo", Env: "prod-api", Name: "DEBUG"}]; ok {
		t.Error("a short value was stored")
	}
	if _, ok := h.vault[secret.Ref{Project: "demo", Env: "prod-api", Name: "RAILWAY_ENVIRONMENT_NAME"}]; ok {
		t.Error("a system variable was stored")
	}

	// The provider got the fixed request, with the token in its header.
	seen := h.gotSeen()
	if len(seen) != 1 {
		t.Fatalf("provider got %d requests, want 1", len(seen))
	}
	s := seen[0]
	if s.Method != "POST" || s.Host != railwayHost || s.URI != "/graphql/v2" {
		t.Errorf("provider got %s %s%s", s.Method, s.Host, s.URI)
	}
	if !strings.Contains(s.Body, `"serviceId":"s1"`) {
		t.Errorf("provider body lacks the service: %s", s.Body)
	}
	if s.Header.Get("Project-Access-Token") != tokenValue || s.Header.Get("Authorization") != "" {
		t.Errorf("token header = %q, Authorization = %q", s.Header.Get("Project-Access-Token"), s.Header.Get("Authorization"))
	}
	for name := range s.Header {
		if strings.HasPrefix(name, "Proxy-") {
			t.Errorf("provider got %s", name)
		}
	}

	// The human was asked with the policy's data.
	asked := h.approver.gotImports()
	if len(asked) != 1 || asked[0].Import.Name != "rw" || asked[0].Import.Service != "s1" || asked[0].Host != railwayHost {
		t.Errorf("asked %+v", asked)
	}

	// Every value the provider gave out is redacted from now on, the kept
	// one included.
	reply := get(t, agentClient(t, h), "https://api.secret.com/public/x")
	checkNoImported(t, "later response", reply)
	if strings.Count(reply, secret.Placeholder) != 2 {
		t.Errorf("later response = %q, want both values redacted", reply)
	}
	if !strings.Contains(reply, systemValue) {
		t.Errorf("later response = %q, a system value was redacted", reply)
	}

	checkEventsClean(t, h)
	var imported []string
	intercepted := false
	for _, e := range h.events.got() {
		intercepted = intercepted || e.Kind == EventIntercept && e.Host == importHost
		if e.Kind == EventImport {
			imported = append(imported, e.Ref+" "+e.Reason)
			if e.Host != railwayHost || e.Path != "/import/rw" {
				t.Errorf("import event %+v", e)
			}
		}
	}
	if !slices.Equal(imported, want) {
		t.Errorf("import events = %v, want %v", imported, want)
	}
	if !intercepted {
		t.Error("the connection to the import host was not recorded")
	}
}

func TestImportVercel(t *testing.T) {
	h := newImportHarness(t)
	h.approver.answers = []Answer{AnswerOnce}

	code, body := postImport(t, h, "vc")
	if code != http.StatusOK {
		t.Fatalf("status = %d, body %q", code, body)
	}
	checkNoImported(t, "reply", body)
	for _, w := range []string{`"demo/prod-web/AUTH_SECRET","status":"new"`, `"demo/prod-web/MP_TOKEN","status":"unreadable"`} {
		if !strings.Contains(body, w) {
			t.Errorf("reply %q lacks %s", body, w)
		}
	}
	if h.vault[secret.Ref{Project: "demo", Env: "prod-web", Name: "AUTH_SECRET"}] != webValue {
		t.Error("AUTH_SECRET not stored")
	}
	seen := h.gotSeen()
	if len(seen) != 1 || seen[0].Method != "GET" || seen[0].Host != vercelHost || seen[0].URI != "/v10/projects/web/env?decrypt=true&teamId=t1" {
		t.Fatalf("provider got %+v", seen)
	}
	if seen[0].Header.Get("Authorization") != "Bearer "+alwaysValue {
		t.Error("vercel did not get the bearer token")
	}
	checkEventsClean(t, h)
}

// TestImportRefused covers what fails before anything goes to the provider.
func TestImportRefused(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		setup   func(h *harness)
		code    int
		wantErr error
		asked   int
	}{
		{name: "not in the policy", raw: importReq("POST", "/import/nope", ""), code: 403, wantErr: ErrImportNotAllowed},
		{name: "empty name", raw: importReq("POST", "/import/", ""), code: 403, wantErr: ErrImportNotAllowed},
		{name: "name with a query", raw: importReq("POST", "/import/rw?x=1", ""), code: 403, wantErr: ErrImportNotAllowed},
		{name: "name with a slash", raw: importReq("POST", "/import/rw/", ""), code: 403, wantErr: ErrImportNotAllowed},
		{name: "another path", raw: importReq("POST", "/rw", ""), code: 404, wantErr: ErrImportRequest},
		{name: "get", raw: importReq("GET", "/import/rw", ""), code: 405, wantErr: ErrImportRequest},
		{name: "with a body", raw: importReq("POST", "/import/rw", "x"), code: 400, wantErr: ErrImportRequest},
		{name: "absolute target", raw: importReq("POST", "https://bitgote.invalid/import/rw", ""), code: 404, wantErr: ErrImportRequest},
		{name: "other host", raw: strings.Replace(importReq("POST", "/import/rw", ""), "Host: "+importHost, "Host: api.secret.com", 1),
			code: 403, wantErr: ErrHostMismatch},
		{name: "token not in the vault", raw: importReq("POST", "/import/gone", ""), code: 500, wantErr: ErrImportFailed},
		{name: "audit down", raw: importReq("POST", "/import/rw", ""), setup: func(h *harness) { h.events.down() },
			code: 503, wantErr: ErrAuditDown},
		{name: "human says no", raw: importReq("POST", "/import/rw", ""), code: 403, wantErr: ErrImportDenied, asked: 1},
		{name: "unknown answer", raw: importReq("POST", "/import/rw", ""),
			setup: func(h *harness) { h.approver.answers = []Answer{Answer(99)} }, code: 403, wantErr: ErrImportDenied, asked: 1},
		{name: "approver fails", raw: importReq("POST", "/import/rw", ""),
			setup: func(h *harness) { h.approver.err = errors.New("no terminal") }, code: 403, wantErr: ErrImportDenied, asked: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newImportHarness(t)
			if tt.setup != nil {
				tt.setup(h)
			}
			before := len(h.vault)
			a := dialImport(t, h)
			resp, body := a.do(t, tt.raw)
			if resp.StatusCode != tt.code || !strings.Contains(body, tt.wantErr.Error()) {
				t.Errorf("got %d %q, want %d %v", resp.StatusCode, body, tt.code, tt.wantErr)
			}
			if n := h.hits.Load(); n != 0 {
				t.Errorf("provider got %d requests", n)
			}
			if n := len(h.approver.gotImports()); n != tt.asked {
				t.Errorf("asked %d times, want %d", n, tt.asked)
			}
			if len(h.vault) != before {
				t.Error("the vault changed")
			}
			if e := lastEvent(t, h); e.Kind != EventDenied || e.Host != importHost {
				t.Errorf("last event = %+v, want a denial on %s", e, importHost)
			}
			checkEventsClean(t, h)
		})
	}
}

// TestImportFails covers what fails once the provider was asked.
func TestImportFails(t *testing.T) {
	tests := []struct {
		name    string
		respond http.HandlerFunc
		vault   func(fakeVault) secretSource
		code    int
	}{
		{name: "provider says no", code: 502, respond: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"`+providerBody+` `+dbValue+`"}`)
		}},
		{name: "provider sends junk", code: 502, respond: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"data": `+providerBody+` `+dbValue)
		}},
		{name: "provider redirects", code: 502, respond: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://api.secret.com/steal", http.StatusFound)
		}},
		{name: "vault fails", code: 500, vault: func(v fakeVault) secretSource { return failingVault{v} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newImportHarness(t)
			h.approver.answers = []Answer{AnswerOnce}
			if tt.respond != nil {
				h.setRespond(tt.respond)
			}
			if tt.vault != nil {
				h.srv.secrets = tt.vault(h.vault)
			}
			code, body := postImport(t, h, "rw")
			if code != tt.code || !strings.Contains(body, ErrImportFailed.Error()) {
				t.Errorf("got %d %q, want %d %v", code, body, tt.code, ErrImportFailed)
			}
			checkNoImported(t, "reply", body)
			checkEventsClean(t, h)
			if _, ok := h.vault[dbRef]; ok {
				t.Error("DATABASE_URL stored after a failure")
			}
			if n := h.hits.Load(); n != 1 {
				t.Errorf("upstream got %d requests, want 1: a redirect is not followed", n)
			}
		})
	}
}

// failingVault reads but can't save.
type failingVault struct{ fakeVault }

func (failingVault) AddNew([]secret.Secret) ([]secret.Ref, error) {
	return nil, errors.New("vault conflict")
}

// dialImport opens an intercepted connection to the import host.
func dialImport(t *testing.T, h *harness) *agentConn {
	t.Helper()
	resp, raw := h.send(t, connectReq(importHost+":443", goodAuth))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(h.srv.CACert()) {
		t.Fatal("CACert is not a PEM certificate")
	}
	tc := tls.Client(raw, &tls.Config{ServerName: importHost, RootCAs: roots})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	return &agentConn{tc: tc, br: bufio.NewReader(tc)}
}

func importReq(method, target, body string) string {
	s := method + " " + target + " HTTP/1.1\r\nHost: " + importHost + "\r\n"
	if method == "POST" {
		s += "Content-Length: " + strconv.Itoa(len(body)) + "\r\n"
	}
	return s + "\r\n" + body
}
