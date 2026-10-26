package policy

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/secret"
)

const examplePolicy = `version: 1
project: sistemazona
secrets:
  sistemazona/prod/VERCEL_TOKEN:
    allow:
      - host: api.vercel.com
        in: header:Authorization
  sistemazona/prod/API_URL:
    allow:
      - host: api.vercel.com
        method: [POST, PATCH]
        path: /v10/projects/sistemazona-web/env*
        in: body
      - host: Backboard.Railway.app
        method: post
        path: /graphql/v2
        in: body
    approval: always
`

func mustParse(t *testing.T, src string) *Policy {
	t.Helper()
	p, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

func TestParseExample(t *testing.T) {
	p := mustParse(t, examplePolicy)

	if p.Project() != "sistemazona" {
		t.Errorf("Project() = %q", p.Project())
	}
	var refs []string
	for _, r := range p.Refs() {
		refs = append(refs, r.String())
	}
	if want := []string{"sistemazona/prod/API_URL", "sistemazona/prod/VERCEL_TOKEN"}; !slices.Equal(refs, want) {
		t.Errorf("Refs() = %v, want %v", refs, want)
	}
	if len(p.Fingerprint()) != 64 {
		t.Errorf("Fingerprint() = %q, want 64 hex chars", p.Fingerprint())
	}
}

func TestParseRejects(t *testing.T) {
	// wrap builds a one-secret policy around a single rule body.
	wrap := func(rule string) string {
		return "version: 1\nproject: p\nsecrets:\n  p/prod/TOKEN:\n    allow:\n      - " +
			strings.ReplaceAll(strings.TrimSpace(rule), "\n", "\n        ") + "\n"
	}
	tests := []struct {
		name    string
		src     string
		wantMsg string
	}{
		{name: "empty file", src: "", wantMsg: "empty"},
		{name: "only comments", src: "# nada\n", wantMsg: "empty"},
		{name: "missing version", src: "project: p\nsecrets:\n  p/prod/T:\n    allow:\n      - {host: a.com, in: body}\n", wantMsg: "version"},
		{name: "future version", src: "version: 2\nproject: p\nsecrets:\n  p/prod/T:\n    allow:\n      - {host: a.com, in: body}\n", wantMsg: "version"},
		{name: "missing project", src: "version: 1\nsecrets:\n  p/prod/T:\n    allow:\n      - {host: a.com, in: body}\n", wantMsg: "project"},
		{name: "no secrets", src: "version: 1\nproject: p\n", wantMsg: "no secrets, network or import"},
		{name: "empty secrets", src: "version: 1\nproject: p\nsecrets: {}\nnetwork:\n  default: ask\n", wantMsg: "secrets"},
		{name: "unknown top field", src: "version: 1\nproject: p\nsecretz: {}\n", wantMsg: "secretz"},
		{name: "unknown rule field", src: wrap("host: a.com\nmetod: GET\nin: body"), wantMsg: "metod"},
		{name: "unknown secret field", src: "version: 1\nproject: p\nsecrets:\n  p/prod/T:\n    allow:\n      - {host: a.com, in: body}\n    aproval: always\n", wantMsg: "aproval"},
		{name: "duplicate secret", src: "version: 1\nproject: p\nsecrets:\n  p/prod/T:\n    allow:\n      - {host: a.com, in: body}\n  p/prod/T:\n    allow:\n      - {host: b.com, in: body}\n", wantMsg: "already defined"},
		{name: "multiple documents", src: wrap("host: a.com\nin: body") + "---\nversion: 1\n", wantMsg: "multiple"},
		{name: "secrets as list", src: "version: 1\nproject: p\nsecrets:\n  - p/prod/T\n", wantMsg: "cannot unmarshal"},
		{name: "invalid ref", src: "version: 1\nproject: p\nsecrets:\n  p/TOKEN:\n    allow:\n      - {host: a.com, in: body}\n", wantMsg: "invalid secret reference"},
		{name: "ref from another project", src: "version: 1\nproject: p\nsecrets:\n  other/prod/T:\n    allow:\n      - {host: a.com, in: body}\n", wantMsg: "project"},
		{name: "no rules", src: "version: 1\nproject: p\nsecrets:\n  p/prod/T:\n    allow: []\n", wantMsg: "allow"},
		{name: "missing allow", src: "version: 1\nproject: p\nsecrets:\n  p/prod/T:\n    approval: always\n", wantMsg: "allow"},
		{name: "bad approval", src: "version: 1\nproject: p\nsecrets:\n  p/prod/T:\n    allow:\n      - {host: a.com, in: body}\n    approval: auto\n", wantMsg: "approval"},
		{name: "missing host", src: wrap("in: body"), wantMsg: "host"},
		{name: "wildcard host", src: wrap("host: '*.vercel.com'\nin: body"), wantMsg: "host"},
		{name: "host with scheme", src: wrap("host: https://api.vercel.com\nin: body"), wantMsg: "host"},
		{name: "host with path", src: wrap("host: api.vercel.com/v10\nin: body"), wantMsg: "host"},
		{name: "host bad port", src: wrap("host: api.vercel.com:99999\nin: body"), wantMsg: "host"},
		{name: "host empty label", src: wrap("host: api..vercel.com\nin: body"), wantMsg: "host"},
		{name: "invalid method", src: wrap("host: a.com\nmethod: [GET/1]\nin: body"), wantMsg: "method"},
		{name: "empty method list", src: wrap("host: a.com\nmethod: []\nin: body"), wantMsg: "method"},
		{name: "path without slash", src: wrap("host: a.com\npath: v10/env\nin: body"), wantMsg: "path"},
		{name: "path star in the middle", src: wrap("host: a.com\npath: /v10/*/env\nin: body"), wantMsg: "path"},
		{name: "path only star", src: wrap("host: a.com\npath: '*'\nin: body"), wantMsg: "path"},
		{name: "path dot dot", src: wrap("host: a.com\npath: /v10/../env\nin: body"), wantMsg: "path"},
		{name: "path query", src: wrap("host: a.com\npath: /v10/env?x=1\nin: body"), wantMsg: "path"},
		{name: "missing in", src: wrap("host: a.com"), wantMsg: "in"},
		{name: "in query", src: wrap("host: a.com\nin: query:token"), wantMsg: "in"},
		{name: "in header without name", src: wrap("host: a.com\nin: 'header:'"), wantMsg: "in"},
		{name: "in header with space", src: wrap("host: a.com\nin: header:X Api"), wantMsg: "in"},
		{name: "in header host", src: wrap("host: a.com\nin: header:Host"), wantMsg: "in"},
		{name: "in header content-length", src: wrap("host: a.com\nin: header:content-length"), wantMsg: "in"},
		{name: "in header proxy-*", src: wrap("host: a.com\nin: header:Proxy-Authorization"), wantMsg: "in"},
		{name: "too large", src: examplePolicy + "#" + strings.Repeat("x", MaxSize), wantMsg: "too large"},
		{name: "duplicate rule field", src: wrap("host: a.com\nhost: evil.com\nin: body"), wantMsg: "already defined"},
		{name: "empty path", src: wrap("host: a.com\npath:\nin: body"), wantMsg: "empty value"},
		{name: "null method", src: wrap("host: a.com\nmethod: ~\nin: body"), wantMsg: "empty value"},
		{name: "null secrets", src: "version: 1\nproject: p\nsecrets:\n", wantMsg: "empty value"},
		{name: "quoted empty path", src: wrap("host: a.com\npath: ''\nin: body"), wantMsg: "path"},
		{name: "quoted empty approval", src: "version: 1\nproject: p\nsecrets:\n  p/prod/T:\n    allow:\n      - {host: a.com, in: body}\n    approval: ''\n", wantMsg: "approval"},
		{name: "method with non-ASCII", src: wrap("host: a.com\nmethod: poſt\nin: body"), wantMsg: "method"},
		{name: "kelvin sign host", src: wrap("host: \u212Aey.com\nin: body"), wantMsg: "ASCII"},
		{name: "alias", src: "version: 1\nproject: p\nsecrets:\n  p/prod/A:\n    allow: &r\n      - {host: a.com, in: body}\n  p/prod/B:\n    allow: *r\n", wantMsg: "anchors"},
		{name: "merge key", src: wrap("<<: {host: a.com}\nin: body"), wantMsg: "merge"},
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
		})
	}
}

func TestParseNormalizes(t *testing.T) {
	p := mustParse(t, `version: 1
project: p
secrets:
  p/prod/TOKEN:
    allow:
      - host: API.Example.com.:443
        method: patch
        in: header:x-api-key
`)
	ref := secret.Ref{Project: "p", Env: "prod", Name: "TOKEN"}
	g := p.secrets[ref]
	want := Rule{Host: "api.example.com", Methods: []string{"PATCH"}, In: Location{Kind: InHeader, Header: "X-Api-Key"}}
	if len(g.rules) != 1 || !rulesEqual(g.rules[0], want) {
		t.Fatalf("rule = %+v, want %+v", g.rules, want)
	}
	if g.approval != ApprovalSession {
		t.Fatalf("default approval = %q, want session", g.approval)
	}
}

// The example file in the repo root is documentation: it has to stay valid.
func TestExampleFileParses(t *testing.T) {
	raw, err := os.ReadFile("../../bitgote.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse(raw)
	if err != nil {
		t.Fatalf("bitgote.example.yaml: %v", err)
	}
	// It has to show both kinds of network rule and the deny default.
	for host, want := range map[string]Route{"github.com": RouteTunnel, "api.github.com": RouteIntercept} {
		if _, r, err := p.Route(host); r != want {
			t.Errorf("Route(%s) = %v, %v; want %v", host, r, err, want)
		}
	}
	if _, _, err := p.Route("example.com"); !errors.Is(err, ErrHostNotAllowed) {
		t.Errorf("Route(example.com) error = %v, want ErrHostNotAllowed", err)
	}
}

func rulesEqual(a, b Rule) bool {
	return a.Host == b.Host && slices.Equal(a.Methods, b.Methods) && a.Path == b.Path && a.In == b.In
}
