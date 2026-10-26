package policy

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/secret"
)

const importPolicy = `version: 1
project: sistemazona
import:
  railway-api:
    provider: railway
    token: sistemazona/prod/RAILWAY_TOKEN
    project: 0f3c-aa
    environment: 9a1b_bb
    service: 5d2e
    into: prod-api
  vercel-web:
    provider: vercel
    token: sistemazona/prod/VERCEL_TOKEN
    project: sistemazona-web
    team: team_abc123
    target: production
    into: prod-web
    rename:
      db-url: DB_URL
  railway-shared:
    provider: railway
    token: sistemazona/prod/RAILWAY_TOKEN
    project: p1
    environment: e1
    into: shared
`

func TestParseImport(t *testing.T) {
	p := mustParse(t, importPolicy)
	tests := []Import{
		{Name: "railway-api", Provider: ProviderRailway, Token: secret.Ref{Project: "sistemazona", Env: "prod", Name: "RAILWAY_TOKEN"},
			Project: "0f3c-aa", Environment: "9a1b_bb", Service: "5d2e", Into: "prod-api"},
		{Name: "vercel-web", Provider: ProviderVercel, Token: secret.Ref{Project: "sistemazona", Env: "prod", Name: "VERCEL_TOKEN"},
			Project: "sistemazona-web", Team: "team_abc123", Target: "production", Into: "prod-web",
			Rename: map[string]string{"db-url": "DB_URL"}},
		{Name: "railway-shared", Provider: ProviderRailway, Token: secret.Ref{Project: "sistemazona", Env: "prod", Name: "RAILWAY_TOKEN"},
			Project: "p1", Environment: "e1", Into: "shared"},
	}
	for _, want := range tests {
		got, ok := p.Import(want.Name)
		if !ok {
			t.Fatalf("Import(%s) not found", want.Name)
		}
		if !importEqual(got, want) {
			t.Errorf("Import(%s) = %+v, want %+v", want.Name, got, want)
		}
	}
	if _, ok := p.Import("nope"); ok {
		t.Error("Import(nope) found")
	}
	var names []string
	for _, i := range p.Imports() {
		names = append(names, i.Name)
	}
	if strings.Join(names, ",") != "railway-api,railway-shared,vercel-web" {
		t.Errorf("Imports() = %v, want sorted names", names)
	}
	// An import alone is a policy: it grants no secret and no host.
	if len(p.Refs()) != 0 {
		t.Errorf("Refs() = %v, want none: the token is not granted for use", p.Refs())
	}
}

func TestImportRef(t *testing.T) {
	i, _ := mustParse(t, importPolicy).Import("railway-api")
	if got := i.Ref("DATABASE_URL"); got != (secret.Ref{Project: "sistemazona", Env: "prod-api", Name: "DATABASE_URL"}) {
		t.Errorf("Ref = %v", got)
	}
}

func TestImportIsACopy(t *testing.T) {
	p := mustParse(t, importPolicy)
	i, _ := p.Import("vercel-web")
	i.Rename["db-url"] = "EVIL"
	for _, j := range p.Imports() {
		maps.DeleteFunc(j.Rename, func(string, string) bool { return true })
	}
	if j, _ := p.Import("vercel-web"); j.Rename["db-url"] != "DB_URL" {
		t.Errorf("rename changed through a copy: %v", j.Rename)
	}
}

func TestParseImportRejects(t *testing.T) {
	// one builds a policy with a single import from its fields.
	one := func(fields string) string {
		return "version: 1\nproject: p\nimport:\n  src:\n    " +
			strings.ReplaceAll(strings.TrimSpace(fields), "\n", "\n    ") + "\n"
	}
	const rw = "provider: railway\ntoken: p/prod/T\nproject: p1\nenvironment: e1\ninto: api\n"
	const vc = "provider: vercel\ntoken: p/prod/T\nproject: web\ntarget: production\ninto: web\n"
	tests := []struct {
		name    string
		src     string
		wantMsg string
	}{
		{name: "empty section", src: "version: 1\nproject: p\nimport: {}\n", wantMsg: "import: empty"},
		{name: "bad name", src: "version: 1\nproject: p\nimport:\n  src_1:\n    " + strings.ReplaceAll(strings.TrimSpace(rw), "\n", "\n    ") + "\n", wantMsg: "name"},
		{name: "uppercase name", src: "version: 1\nproject: p\nimport:\n  sRc:\n    " + strings.ReplaceAll(strings.TrimSpace(rw), "\n", "\n    ") + "\n", wantMsg: "name"},
		{name: "long name", src: "version: 1\nproject: p\nimport:\n  " + strings.Repeat("a", 64) + ":\n    " + strings.ReplaceAll(strings.TrimSpace(rw), "\n", "\n    ") + "\n", wantMsg: "name"},
		{name: "unknown field", src: one(rw + "host: evil.example"), wantMsg: "host"},
		{name: "missing provider", src: one(strings.Replace(rw, "provider: railway\n", "", 1)), wantMsg: "provider"},
		{name: "unknown provider", src: one(strings.Replace(rw, "railway", "aws", 1)), wantMsg: "provider"},
		{name: "missing token", src: one(strings.Replace(rw, "token: p/prod/T\n", "", 1)), wantMsg: "token"},
		{name: "bad token ref", src: one(strings.Replace(rw, "p/prod/T", "p/T", 1)), wantMsg: "token"},
		{name: "token of another project", src: one(strings.Replace(rw, "p/prod/T", "q/prod/T", 1)), wantMsg: "token"},
		{name: "missing into", src: one(strings.Replace(rw, "into: api\n", "", 1)), wantMsg: "into"},
		{name: "bad into", src: one(strings.Replace(rw, "into: api", "into: Api/x", 1)), wantMsg: "into"},
		{name: "railway missing project", src: one(strings.Replace(rw, "project: p1\n", "", 1)), wantMsg: "project"},
		{name: "railway missing environment", src: one(strings.Replace(rw, "environment: e1\n", "", 1)), wantMsg: "environment"},
		{name: "railway with target", src: one(rw + "target: production"), wantMsg: "target"},
		{name: "railway with team", src: one(rw + "team: t1"), wantMsg: "team"},
		{name: "railway with quoted empty service", src: one(rw + "service: ''"), wantMsg: "service"},
		{name: "vercel missing target", src: one(strings.Replace(vc, "target: production\n", "", 1)), wantMsg: "target"},
		{name: "vercel bad target", src: one(strings.Replace(vc, "production", "staging", 1)), wantMsg: "target"},
		{name: "vercel with environment", src: one(vc + "environment: e1"), wantMsg: "environment"},
		{name: "vercel with service", src: one(vc + "service: s1"), wantMsg: "service"},
		{name: "id with slash", src: one(strings.Replace(vc, "project: web", "project: web/x", 1)), wantMsg: "project"},
		{name: "id with query", src: one(strings.Replace(vc, "project: web", "project: 'web?x'", 1)), wantMsg: "project"},
		{name: "team with ampersand", src: one(vc + "team: 't&x'"), wantMsg: "team"},
		{name: "id too long", src: one(strings.Replace(rw, "project: p1", "project: "+strings.Repeat("a", 129), 1)), wantMsg: "project"},
		{name: "empty rename", src: one(vc + "rename: {}"), wantMsg: "rename"},
		{name: "rename to invalid name", src: one(vc + "rename:\n  db-url: db.url"), wantMsg: "rename"},
		{name: "rename from control char", src: one(vc + "rename:\n  \"a\\x1bb\": AB"), wantMsg: "rename"},
		{name: "two renames to one name", src: one(vc + "rename:\n  a-b: AB\n  a.b: AB"), wantMsg: "rename"},
		{name: "same into twice", src: "version: 1\nproject: p\nimport:\n  a:\n    " + strings.ReplaceAll(strings.TrimSpace(rw), "\n", "\n    ") +
			"\n  b:\n    " + strings.ReplaceAll(strings.TrimSpace(strings.Replace(vc, "into: web", "into: api", 1)), "\n", "\n    ") + "\n", wantMsg: "into"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.src))
			if !errors.Is(err, ErrInvalidPolicy) {
				t.Fatalf("error = %v, want ErrInvalidPolicy", err)
			}
			if !strings.Contains(err.Error(), tt.wantMsg) {
				t.Fatalf("error %q should mention %q", err, tt.wantMsg)
			}
			if strings.ContainsRune(err.Error(), 0x1b) {
				t.Errorf("error carries a raw escape: %q", err)
			}
		})
	}
}

func TestParseImportAccepts(t *testing.T) {
	const vc = "provider: vercel\ntoken: p/prod/T\nproject: web\ninto: web\n"
	for _, target := range []string{"production", "preview", "development"} {
		src := "version: 1\nproject: p\nimport:\n  src:\n    " +
			strings.ReplaceAll(strings.TrimSpace(vc+"target: "+target), "\n", "\n    ") + "\n"
		if _, err := Parse([]byte(src)); err != nil {
			t.Errorf("target %s: %v", target, err)
		}
	}
}

func importEqual(a, b Import) bool {
	return a.Name == b.Name && a.Provider == b.Provider && a.Token == b.Token && a.Project == b.Project &&
		a.Environment == b.Environment && a.Service == b.Service && a.Team == b.Team && a.Target == b.Target &&
		a.Into == b.Into && maps.Equal(a.Rename, b.Rename)
}
