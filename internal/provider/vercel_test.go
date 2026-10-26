package provider

import (
	"context"
	"errors"
	"testing"
)

func TestVercelRequest(t *testing.T) {
	tests := []struct {
		name string
		src  Vercel
		url  string
	}{
		{"personal", Vercel{Project: "sistemazona-web", Target: "production"},
			"https://api.vercel.com/v10/projects/sistemazona-web/env?decrypt=true"},
		{"team", Vercel{Project: "prj_AbC", Team: "team_x1", Target: "preview"},
			"https://api.vercel.com/v10/projects/prj_AbC/env?decrypt=true&teamId=team_x1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakeDoer{replies: []reply{fromFile(t, "vercel.json")}}
			if _, err := Fetch(context.Background(), tt.src, d.do, nil); err != nil {
				t.Fatal(err)
			}
			if len(d.reqs) != 1 {
				t.Fatalf("sent %d requests, want 1", len(d.reqs))
			}
			if r := d.reqs[0]; r.Method != "GET" || r.URL.String() != tt.url || d.bodies[0] != "" {
				t.Errorf("request = %s %s, body %q; want GET %s", r.Method, r.URL, d.bodies[0], tt.url)
			}
		})
	}
}

func TestVercelAuth(t *testing.T) {
	if a := (Vercel{}).Auth(); a.Header != "Authorization" || a.Prefix != "Bearer " {
		t.Errorf("Auth = %+v", a)
	}
}

func TestVercelParse(t *testing.T) {
	tests := []struct {
		target string
		wants  []want
	}{
		{"production", []want{
			{"AUTH_SECRET", Readable, "fake-auth-secret-value-42"},
			{"FLAG", Short, ""},
			{"LEGACY_TOKEN", Unreadable, ""},
			{"MP_ACCESS_TOKEN", Unreadable, ""},
			{"NEXT_PUBLIC_API_URL", Readable, "https://api.fake-zona.example/v1"},
			{"OLD_ENCRYPTED", Unreadable, ""},
		}},
		{"preview", []want{
			{"AUTH_SECRET", Readable, "fake-preview-secret-value"},
			{"NEXT_PUBLIC_API_URL", Readable, "https://api.fake-zona.example/v1"},
		}},
		{"development", nil},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			d := &fakeDoer{replies: []reply{fromFile(t, "vercel.json")}}
			got, err := Fetch(context.Background(), Vercel{Project: "web", Target: tt.target}, d.do, nil)
			if err != nil {
				t.Fatal(err)
			}
			checkEntries(t, got, tt.wants)
		})
	}
}

func TestVercelBadResponses(t *testing.T) {
	env := func(fields string) string {
		return `{"envs":[{"key":"A",` + fields + `}],"pagination":{"count":1,"next":null,"prev":null}}`
	}
	tests := []struct {
		name    string
		target  string
		body    string
		wantErr error
	}{
		{"single object", "production", `{"key":"A","value":"fake-value-123","type":"plain","target":["production"]}`, ErrBadResponse},
		{"null envs", "production", `{"envs":null}`, ErrBadResponse},
		{"envs not a list", "production", `{"envs":{"A":"fake-value-123"}}`, ErrBadResponse},
		{"next page", "production", `{"envs":[],"pagination":{"count":100,"next":1700000000000,"prev":null}}`, ErrPaginated},
		{"hidden production variables", "production", `{"envs":[],"hiddenProductionEnvCount":2}`, ErrHidden},
		{"unknown type", "production", env(`"value":"fake-value-123","type":"fancy","target":["production"]`), ErrBadResponse},
		{"no type", "production", env(`"value":"fake-value-123","target":["production"]`), ErrBadResponse},
		{"plain without value", "production", env(`"type":"plain","target":["production"]`), ErrBadResponse},
		{"value not a string", "production", env(`"value":12345678,"type":"plain","target":["production"]`), ErrBadResponse},
		{"target not a string", "production", env(`"value":"fake-value-123","type":"plain","target":[1]`), ErrBadResponse},
		{"target an object", "production", env(`"value":"fake-value-123","type":"plain","target":{"production":true}`), ErrBadResponse},
		{"duplicate key", "production", `{"envs":[
			{"key":"A","value":"fake-first-value","type":"plain","target":["production"]},
			{"key":"A","value":"fake-second-value","type":"encrypted","decrypted":true,"target":"production"}]}`, ErrDuplicateName},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &fakeDoer{replies: []reply{okJSON(tt.body)}}
			got, err := Fetch(context.Background(), Vercel{Project: "web", Target: tt.target}, d.do, nil)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if got != nil {
				t.Error("entries returned with an error")
			}
			if len(d.reqs) != 1 {
				t.Errorf("sent %d requests, want 1", len(d.reqs))
			}
			noLeak(t, err, tt.body)
		})
	}
}

func TestVercelHiddenOutsideProduction(t *testing.T) {
	// The hidden ones are production's: a preview import is still whole.
	d := &fakeDoer{replies: []reply{okJSON(`{"envs":[],"hiddenProductionEnvCount":2}`)}}
	if _, err := Fetch(context.Background(), Vercel{Project: "web", Target: "preview"}, d.do, nil); err != nil {
		t.Fatal(err)
	}
}
