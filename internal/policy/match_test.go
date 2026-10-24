package policy

import (
	"strings"
	"testing"
)

func TestNormalizeHost(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "api.vercel.com", want: "api.vercel.com"},
		{in: "API.Vercel.COM", want: "api.vercel.com"},
		{in: "api.vercel.com.", want: "api.vercel.com"},
		{in: "api.vercel.com:443", want: "api.vercel.com"},
		{in: "api.vercel.com:0443", want: "api.vercel.com"},
		{in: "api.vercel.com:8443", want: "api.vercel.com:8443"},
		{in: "localhost:8080", want: "localhost:8080"},
		{in: "127.0.0.1", want: "127.0.0.1"},
		{in: "127.0.0.1:8080", want: "127.0.0.1:8080"},
		{in: "1e100.net", want: "1e100.net"},
		{in: "3com.com", want: "3com.com"},
		// inet_aton and some resolvers read these as 127.0.0.1. The policy
		// only takes canonical dotted IPv4, so a rule can't hide a loopback.
		{in: "127.1", wantErr: true},
		{in: "127.0.1", wantErr: true},
		{in: "0x7f.0.0.1", wantErr: true},
		{in: "0177.0.0.1", wantErr: true},
		{in: "127.000.0.1", wantErr: true},
		{in: "2130706433", wantErr: true},
		{in: "2130706433:8080", wantErr: true},
		{in: "1.2.3.4.5", wantErr: true},
		{in: "256.0.0.1", wantErr: true},
		{in: "example.1com", wantErr: true},
		{in: "", wantErr: true},
		{in: "*.vercel.com", wantErr: true},
		{in: "https://api.vercel.com", wantErr: true},
		{in: "api.vercel.com/x", wantErr: true},
		{in: "api vercel.com", wantErr: true},
		{in: "api..vercel.com", wantErr: true},
		{in: "-api.vercel.com", wantErr: true},
		{in: "api.vercel.com:", wantErr: true},
		{in: "api.vercel.com:0", wantErr: true},
		{in: "api.vercel.com:65536", wantErr: true},
		{in: "api.vercel.com:44a", wantErr: true},
		{in: "[::1]:443", wantErr: true},
		{in: "user@api.vercel.com", wantErr: true},
		{in: "vércel.com", wantErr: true},
		{in: "\u212Aey.com", wantErr: true},
		{in: "api-.vercel.com", wantErr: true},
		{in: strings.Repeat("a", 64) + ".com", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := normalizeHost(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("normalizeHost(%q) = %q, want error", tt.in, got)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("normalizeHost(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
			}
		})
	}
}

func TestCheckPath(t *testing.T) {
	ok := []string{
		"/",
		"/v10/projects/sistemazona-web/env",
		"/v10/projects/sistemazona-web/env/",
		"/graphql/v2",
		"/a/b%20c",
		"/a/..b/c.",
		"/a/...",
		"/a/%C3%B1",
		"/a/%41",
	}
	bad := []string{
		"",
		"v10/env",
		"/a/../b",
		"/a/./b",
		"/a/..",
		"/..",
		"/a//b",
		"//a",
		"/a/%2e%2e/b",
		"/a/%2E./b",
		"/a%2fb",
		"/a%2Fb",
		"/a%5cb",
		"/a%00b",
		"/a%252e%252e/b",
		"/a/%c0%ae%c0%ae/b",
		"/a/%3b/b",
		"/a/%0a",
		"/a/%2",
		"/a/%zz",
		"/a\\..\\b",
		"/a/..;/b",
		"/a;x=1/b",
		"/a b",
		"/a\tb",
		"/a\x00b",
		"/a\x7fb",
		"/a?x=1",
		"/a#frag",
		"/año",
		"/" + strings.Repeat("a", maxPathLen),
	}
	for _, p := range ok {
		if err := checkPath(p); err != nil {
			t.Errorf("checkPath(%q) = %v, want ok", p, err)
		}
	}
	for _, p := range bad {
		if err := checkPath(p); err == nil {
			t.Errorf("checkPath(%q) = nil, want error", p)
		}
	}
}

func TestMatchPath(t *testing.T) {
	tests := []struct {
		pattern, path string
		want          bool
	}{
		{"", "/anything", true},
		{"/graphql/v2", "/graphql/v2", true},
		{"/graphql/v2", "/graphql/v2/", false},
		{"/graphql/v2", "/graphql", false},
		{"/env*", "/env", true},
		{"/env*", "/env/abc", true},
		{"/env*", "/environment", true},
		{"/env/*", "/env", false},
		{"/env/*", "/env/abc", true},
		{"/*", "/x/y", true},
		{"/Env*", "/env", false},
		{"/env*", "/x/env", false},
	}
	for _, tt := range tests {
		if got := matchPath(tt.pattern, tt.path); got != tt.want {
			t.Errorf("matchPath(%q, %q) = %v, want %v", tt.pattern, tt.path, got, tt.want)
		}
	}
}

func TestParseLocation(t *testing.T) {
	tests := []struct {
		in      string
		want    Location
		wantErr bool
	}{
		{in: "body", want: Location{Kind: InBody}},
		{in: "header:Authorization", want: Location{Kind: InHeader, Header: "Authorization"}},
		{in: "header:x-api-key", want: Location{Kind: InHeader, Header: "X-Api-Key"}},
		{in: "Body", wantErr: true},
		{in: "query:token", wantErr: true},
		{in: "header:", wantErr: true},
		{in: "header:X Api", wantErr: true},
		{in: "header:X:Y", wantErr: true},
		{in: "header:Host", wantErr: true},
		{in: "header:transfer-encoding", wantErr: true},
		{in: "header:Connection", wantErr: true},
		{in: "header:Proxy-Authorization", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParseLocation(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseLocation(%q) = %+v, want error", tt.in, got)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("ParseLocation(%q) = %+v, %v; want %+v", tt.in, got, err, tt.want)
			}
			if got.String() != "body" && got.String() != "header:"+got.Header {
				t.Fatalf("String() = %q", got.String())
			}
		})
	}
}
