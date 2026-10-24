package policy

import (
	"errors"
	"strings"
	"testing"
)

// routePolicy is the example plus a network section. api.vercel.com has
// both a secret and a network rule; backboard.railway.app only a secret.
const routePolicy = examplePolicy + `network:
  allow:
    - host: github.com
    - host: api.vercel.com
      method: GET
      path: /v9/projects
    - host: 127.0.0.1:8080
`

func TestRoute(t *testing.T) {
	deny := mustParse(t, routePolicy)
	ask := mustParse(t, routePolicy+"  default: ask\n")
	// A host-only network rule does not turn a secret's host into a tunnel:
	// the proxy has to see the request to substitute the reference.
	both := mustParse(t, examplePolicy+"network:\n  allow:\n    - host: api.vercel.com\n")

	tests := []struct {
		name     string
		p        *Policy
		hostport string
		wantHost string
		want     Route
		wantErr  error
	}{
		{name: "host-only rule", p: deny, hostport: "github.com", wantHost: "github.com", want: RouteTunnel},
		{name: "host-only rule, case and port", p: deny, hostport: "GitHub.com.:443", wantHost: "github.com", want: RouteTunnel},
		{name: "explicit ip and port", p: deny, hostport: "127.0.0.1:8080", wantHost: "127.0.0.1:8080", want: RouteTunnel},
		{name: "secret and network rule", p: deny, hostport: "api.vercel.com:443", wantHost: "api.vercel.com", want: RouteIntercept},
		{name: "secret only", p: deny, hostport: "backboard.railway.app", wantHost: "backboard.railway.app", want: RouteIntercept},
		{name: "secret and host-only rule", p: both, hostport: "api.vercel.com", wantHost: "api.vercel.com", want: RouteIntercept},
		{name: "unknown host", p: deny, hostport: "evil.com", wantHost: "evil.com", wantErr: ErrHostNotAllowed},
		{name: "allowed host, other port", p: deny, hostport: "github.com:8443", wantHost: "github.com:8443", wantErr: ErrHostNotAllowed},
		{name: "allowed ip, default port", p: deny, hostport: "127.0.0.1", wantHost: "127.0.0.1", wantErr: ErrHostNotAllowed},
		{name: "lookalike host", p: deny, hostport: "github.com.evil.com", wantHost: "github.com.evil.com", wantErr: ErrHostNotAllowed},
		{name: "ask for unknown host", p: ask, hostport: "Evil.com:443", wantHost: "evil.com", want: RouteAsk},
		{name: "ask keeps listed hosts", p: ask, hostport: "github.com", wantHost: "github.com", want: RouteTunnel},
		// Invalid hosts are denied even with default: ask, so the human is
		// never asked about something the policy could not have listed.
		{name: "non-canonical ipv4", p: ask, hostport: "127.1:8080", wantErr: ErrHostNotAllowed},
		{name: "hex ipv4", p: ask, hostport: "0x7f.0.0.1:8080", wantErr: ErrHostNotAllowed},
		{name: "ipv6", p: ask, hostport: "[::1]:443", wantErr: ErrHostNotAllowed},
		{name: "empty", p: ask, hostport: "", wantErr: ErrHostNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, r, err := tt.p.Route(tt.hostport)
			if host != tt.wantHost {
				t.Errorf("host = %q, want %q", host, tt.wantHost)
			}
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("error = %v, want %v", err, tt.wantErr)
				}
				if r != RouteDeny {
					t.Fatalf("a denied host must route to RouteDeny, got %v", r)
				}
				return
			}
			if err != nil || r != tt.want {
				t.Fatalf("Route = %v, %v; want %v", r, err, tt.want)
			}
		})
	}
}

func TestAllowRequest(t *testing.T) {
	p := mustParse(t, routePolicy)
	tests := []struct {
		name               string
		host, method, path string
		wantErr            error
	}{
		{name: "host-only rule allows any request", host: "github.com", method: "DELETE", path: "/x/y"},
		{name: "exact rule", host: "api.vercel.com", method: "GET", path: "/v9/projects"},
		{name: "exact rule, case and port", host: "API.vercel.com:443", method: "GET", path: "/v9/projects"},
		{name: "wrong method", host: "api.vercel.com", method: "POST", path: "/v9/projects", wantErr: ErrRequestNotAllowed},
		{name: "lowercase method", host: "api.vercel.com", method: "get", path: "/v9/projects", wantErr: ErrRequestNotAllowed},
		{name: "exact path is not a prefix", host: "api.vercel.com", method: "GET", path: "/v9/projects/x", wantErr: ErrRequestNotAllowed},
		// Secret rules only allow requests that carry the reference.
		{name: "secret rule does not open the host", host: "api.vercel.com", method: "POST", path: envPath, wantErr: ErrRequestNotAllowed},
		{name: "secret-only host", host: "backboard.railway.app", method: "POST", path: "/graphql/v2", wantErr: ErrRequestNotAllowed},
		{name: "unknown host", host: "evil.com", method: "GET", path: "/", wantErr: ErrRequestNotAllowed},
		{name: "allowed host, other port", host: "github.com:8443", method: "GET", path: "/", wantErr: ErrRequestNotAllowed},
		{name: "non-canonical ipv4", host: "127.1:8080", method: "GET", path: "/", wantErr: ErrRequestNotAllowed},
		{name: "traversal on a host-only rule", host: "github.com", method: "GET", path: "/a/../b", wantErr: ErrSuspiciousPath},
		{name: "encoded traversal", host: "api.vercel.com", method: "GET", path: "/v9/%2e%2e/projects", wantErr: ErrSuspiciousPath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := p.AllowRequest(tt.host, tt.method, tt.path)
			if !errors.Is(err, tt.wantErr) || (tt.wantErr == nil) != (err == nil) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

// Same reason as TestAuthorizeErrorsDoNotEchoRequest: these errors reach the
// human's terminal and the audit log.
func TestNetworkErrorsDoNotEchoRequest(t *testing.T) {
	p := mustParse(t, routePolicy)
	const mark = "\x1b[2J\x1b[Hbitgote-mark"
	check := func(err error) {
		t.Helper()
		if err == nil {
			t.Fatal("a hostile request was allowed")
		}
		if strings.Contains(err.Error(), "bitgote-mark") || strings.Contains(err.Error(), "\x1b") {
			t.Fatalf("error echoes the request: %q", err)
		}
	}
	_, _, err := p.Route(mark)
	check(err)
	_, _, err = p.Route("github.com:" + mark)
	check(err)
	check(p.AllowRequest(mark, "GET", "/"))
	check(p.AllowRequest("api.vercel.com", mark, "/v9/projects"))
	check(p.AllowRequest("api.vercel.com", "GET", "/"+mark))
	check(p.AllowRequest("github.com", "GET", "/ok/../"+mark))
}
