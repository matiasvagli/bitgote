package provider

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestRailwayRequest(t *testing.T) {
	tests := []struct {
		name string
		src  Railway
		vars map[string]any
	}{
		{"with service", Railway{Project: "p1", Environment: "e1", Service: "s1"},
			map[string]any{"projectId": "p1", "environmentId": "e1", "serviceId": "s1"}},
		{"shared variables", Railway{Project: "p1", Environment: "e1"},
			map[string]any{"projectId": "p1", "environmentId": "e1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakeDoer{replies: []reply{fromFile(t, "railway.json")}}
			if _, err := Fetch(context.Background(), tt.src, d.do, nil); err != nil {
				t.Fatal(err)
			}
			if len(d.reqs) != 1 {
				t.Fatalf("sent %d requests, want 1", len(d.reqs))
			}
			r := d.reqs[0]
			if r.Method != "POST" || r.URL.String() != "https://backboard.railway.com/graphql/v2" {
				t.Errorf("request = %s %s", r.Method, r.URL)
			}
			if r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("Content-Type = %q", r.Header.Get("Content-Type"))
			}
			var body struct {
				Query     string         `json:"query"`
				Variables map[string]any `json:"variables"`
			}
			if err := json.Unmarshal([]byte(d.bodies[0]), &body); err != nil {
				t.Fatal(err)
			}
			if body.Query != railwayQuery {
				t.Errorf("query = %q", body.Query)
			}
			if len(body.Variables) != len(tt.vars) {
				t.Errorf("variables = %v, want %v", body.Variables, tt.vars)
			}
			for k, v := range tt.vars {
				if body.Variables[k] != v {
					t.Errorf("variables[%s] = %v, want %v", k, body.Variables[k], v)
				}
			}
		})
	}
}

func TestRailwayAuth(t *testing.T) {
	// A project token, scoped to one environment: it goes in its own header.
	if a := (Railway{}).Auth(); a.Header != "Project-Access-Token" || a.Prefix != "" {
		t.Errorf("Auth = %+v", a)
	}
}

func TestRailwayParse(t *testing.T) {
	d := &fakeDoer{replies: []reply{fromFile(t, "railway.json")}}
	got, err := Fetch(context.Background(), railwaySrc, d.do, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkEntries(t, got, []want{
		{"DATABASE_URL", Readable, "postgresql://zona:fake-db-pass-1@postgres.railway.internal:5432/railway"},
		{"DEBUG", Short, ""},
		{"EMPTY_ONE", Short, ""},
		{"SECRET_KEY", Readable, "fake-django-secret-key-0123456789"},
	})
}

func TestRailwaySystemVariables(t *testing.T) {
	// Railway's own variables are not secrets: they are dropped, not
	// redacted. Only the listed names: any other RAILWAY_ one is kept.
	body := `{"data":{"variables":{
		"RAILWAY_PROJECT_NAME":"sistemazona","RAILWAY_ENVIRONMENT_NAME":"production",
		"RAILWAY_PUBLIC_DOMAIN":"api.sistemazona.example","RAILWAY_GIT_COMMIT_SHA":"0123456789abcdef",
		"RAILWAY_SERVICE_ID":"5d2e0000-fake","RAILWAY_DEPLOYMENT_OVERLAP_SECONDS":"30",
		"RAILWAY_API_TOKEN":"fake-railway-token-1","SECRET_KEY":"fake-django-secret-key-0123456789"}}}`
	d := &fakeDoer{replies: []reply{okJSON(body)}}
	got, err := Fetch(context.Background(), railwaySrc, d.do, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkEntries(t, got, []want{
		{"RAILWAY_API_TOKEN", Readable, "fake-railway-token-1"},
		{"RAILWAY_DEPLOYMENT_OVERLAP_SECONDS", Short, ""},
		{"SECRET_KEY", Readable, "fake-django-secret-key-0123456789"},
	})

	// A rename of a dropped variable renames nothing: it fails like any
	// name that didn't come.
	d = &fakeDoer{replies: []reply{okJSON(body)}}
	_, err = Fetch(context.Background(), railwaySrc, d.do, map[string]string{"RAILWAY_PROJECT_NAME": "PROJECT"})
	if !errors.Is(err, ErrBadName) {
		t.Fatalf("rename of a system variable: err = %v, want %v", err, ErrBadName)
	}
}

func TestRailwaySystemListDropped(t *testing.T) {
	// Every name on the list is dropped, not just the ones above.
	for _, name := range railwaySystem {
		t.Run(name, func(t *testing.T) {
			body := `{"data":{"variables":{"` + name + `":"fake-system-value"}}}`
			d := &fakeDoer{replies: []reply{okJSON(body)}}
			got, err := Fetch(context.Background(), railwaySrc, d.do, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 0 {
				t.Errorf("got %d entries, want none", len(got))
			}
		})
	}
}

func TestRailwayBadResponses(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr error
	}{
		{"errors", `{"errors":[{"message":"fake-not-authorized"}],"data":null}`, ErrBadResponse},
		{"errors with data", `{"errors":[{"message":"x"}],"data":{"variables":{"A":"fake-value-123"}}}`, ErrBadResponse},
		{"errors null", `{"errors":null,"data":{"variables":{"A":"fake-value-123"}}}`, ErrBadResponse},
		{"null data", `{"data":null}`, ErrBadResponse},
		{"no data", `{}`, ErrBadResponse},
		{"null variables", `{"data":{"variables":null}}`, ErrBadResponse},
		{"variables not an object", `{"data":{"variables":["fake-value-123"]}}`, ErrBadResponse},
		{"number value", `{"data":{"variables":{"PORT":8000}}}`, ErrBadResponse},
		{"null value", `{"data":{"variables":{"A":null}}}`, ErrBadResponse},
		{"object value", `{"data":{"variables":{"A":{"v":"fake-value-123"}}}}`, ErrBadResponse},
		{"duplicate key", `{"data":{"variables":{"A":"fake-first-value","A":"fake-second-value"}}}`, ErrDuplicateName},
		{"duplicate system key", `{"data":{"variables":{"RAILWAY_PROJECT_NAME":"fake-first-value","RAILWAY_PROJECT_NAME":"fake-second-value"}}}`, ErrDuplicateName},
		{"not an object", `["fake-value-123"]`, ErrBadResponse},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakeDoer{replies: []reply{okJSON(tt.body)}}
			got, err := Fetch(context.Background(), railwaySrc, d.do, nil)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if got != nil {
				t.Error("entries returned with an error")
			}
			noLeak(t, err, tt.body)
		})
	}
}
