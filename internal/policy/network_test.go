package policy

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestParseNetwork(t *testing.T) {
	p := mustParse(t, `version: 1
project: p
network:
  default: ask
  allow:
    - host: GitHub.com.:443
    - host: api.github.com
      method: [get, HEAD]
      path: /repos/*
    - host: api.github.com
      method: POST
      path: /graphql
    - host: github.com:8443
`)
	if p.network.def != DefaultAsk {
		t.Errorf("default = %q, want ask", p.network.def)
	}
	want := []NetRule{
		{Host: "github.com"},
		{Host: "api.github.com", Methods: []string{"GET", "HEAD"}, Path: "/repos/*"},
		{Host: "api.github.com", Methods: []string{"POST"}, Path: "/graphql"},
		{Host: "github.com:8443"},
	}
	if !slices.EqualFunc(p.network.rules, want, netRulesEqual) {
		t.Fatalf("rules = %+v, want %+v", p.network.rules, want)
	}
	if len(p.Refs()) != 0 {
		t.Fatalf("a network-only policy has no secrets, got %v", p.Refs())
	}
}

func TestParseNetworkDefault(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want Default
	}{
		{name: "no network section", src: examplePolicy, want: DefaultDeny},
		{name: "network without default", src: "version: 1\nproject: p\nnetwork:\n  allow:\n    - host: a.com\n", want: DefaultDeny},
		{name: "explicit deny", src: "version: 1\nproject: p\nnetwork:\n  default: deny\n  allow:\n    - host: a.com\n", want: DefaultDeny},
		{name: "ask without rules", src: "version: 1\nproject: p\nnetwork:\n  default: ask\n", want: DefaultAsk},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := mustParse(t, tt.src).network.def; got != tt.want {
				t.Fatalf("default = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseNetworkRejects(t *testing.T) {
	// net builds a network-only policy around the lines of an allow list.
	net := func(rules ...string) string {
		var b strings.Builder
		b.WriteString("version: 1\nproject: p\nnetwork:\n  allow:\n")
		for _, r := range rules {
			b.WriteString("    - " + strings.ReplaceAll(strings.TrimSpace(r), "\n", "\n      ") + "\n")
		}
		return b.String()
	}
	tests := []struct {
		name    string
		src     string
		wantMsg string
	}{
		{name: "neither secrets nor network", src: "version: 1\nproject: p\n", wantMsg: "no secrets, network or import"},
		{name: "empty network", src: "version: 1\nproject: p\nnetwork: {}\n", wantMsg: "network"},
		{name: "null network", src: "version: 1\nproject: p\nnetwork:\n", wantMsg: "empty value"},
		{name: "empty allow", src: "version: 1\nproject: p\nnetwork:\n  default: ask\n  allow: []\n", wantMsg: "allow"},
		{name: "bad default", src: "version: 1\nproject: p\nnetwork:\n  default: allow\n", wantMsg: "default"},
		{name: "default uppercase", src: "version: 1\nproject: p\nnetwork:\n  default: Deny\n", wantMsg: "default"},
		{name: "quoted empty default", src: "version: 1\nproject: p\nnetwork:\n  default: ''\n", wantMsg: "default"},
		{name: "unknown network field", src: "version: 1\nproject: p\nnetwork:\n  defualt: ask\n", wantMsg: "defualt"},
		{name: "network as list", src: "version: 1\nproject: p\nnetwork:\n  - host: a.com\n", wantMsg: "cannot unmarshal"},
		{name: "rule with in", src: net("host: a.com\nin: body"), wantMsg: "in"},
		{name: "rule with approval", src: net("host: a.com\napproval: always"), wantMsg: "approval"},
		{name: "missing host", src: net("method: GET"), wantMsg: "host"},
		{name: "wildcard host", src: net("host: '*.github.com'"), wantMsg: "host"},
		{name: "host with scheme", src: net("host: https://github.com"), wantMsg: "host"},
		{name: "non-canonical ipv4", src: net("host: 127.1"), wantMsg: "host"},
		{name: "empty method list", src: net("host: a.com\nmethod: []"), wantMsg: "method"},
		{name: "invalid method", src: net("host: a.com\nmethod: GET/1"), wantMsg: "method"},
		{name: "path dot dot", src: net("host: a.com\npath: /a/../b"), wantMsg: "path"},
		{name: "path star in the middle", src: net("host: a.com\npath: /a/*/b"), wantMsg: "path"},
		{name: "duplicate rule field", src: net("host: a.com\nhost: evil.com"), wantMsg: "already defined"},
		// A host-only rule allows everything on the host, so any other rule
		// for it reads like a restriction that does not exist.
		{name: "host-only then method", src: net("host: github.com", "host: github.com\nmethod: GET"), wantMsg: "redundant"},
		{name: "method then host-only", src: net("host: github.com\npath: /x", "host: github.com"), wantMsg: "redundant"},
		{name: "host-only twice", src: net("host: github.com", "host: github.com"), wantMsg: "redundant"},
		{name: "host-only twice after normalizing", src: net("host: github.com", "host: GitHub.com.:443"), wantMsg: "redundant"},
		{name: "identical rules", src: net("host: a.com\nmethod: GET\npath: /x", "host: a.com\nmethod: GET\npath: /x"), wantMsg: "redundant"},
		{name: "identical rules, methods reordered", src: net("host: a.com\nmethod: [GET, POST]", "host: a.com\nmethod: [post, get]"), wantMsg: "redundant"},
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

// Rules that only look alike are not redundant: each one allows something
// the others do not.
func TestParseNetworkNotRedundant(t *testing.T) {
	mustParse(t, `version: 1
project: p
network:
  allow:
    - host: github.com
    - host: github.com:8443
    - host: api.github.com
      method: GET
    - host: api.github.com
      method: [GET, POST]
    - host: api.github.com
      method: GET
      path: /repos/*
    - host: api.github.com
      path: /repos/*
`)
}

func netRulesEqual(a, b NetRule) bool {
	return a.Host == b.Host && slices.Equal(a.Methods, b.Methods) && a.Path == b.Path
}
