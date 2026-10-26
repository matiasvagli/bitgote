package cli

import (
	"errors"
	"strings"
	"testing"
)

func TestPolicyExplain(t *testing.T) {
	const body = `version: 1
project: zona
secrets:
  zona/prod/API_KEY:
    approval: always
    allow:
      - host: api.example.com
        method: PATCH
        path: /env/*
        in: header:Authorization
network:
  default: ask
  allow:
    - host: github.com
    - host: api.example.com
      method: GET
      path: /public/*
`
	for _, tt := range []struct {
		name, host, method, path, ref, in string
		want                              []string
		denied                            bool
	}{
		{name: "secret allowed", host: "API.EXAMPLE.COM.:443", method: "PATCH", path: "/env/KEY", ref: "zona/prod/API_KEY", in: "header:authorization", want: []string{"PERMITIDO", "intercept", "always", "Regla: host=api.example.com", "header:Authorization"}},
		{name: "wrong method", host: "api.example.com", method: "DELETE", path: "/env/KEY", ref: "zona/prod/API_KEY", in: "header:Authorization", denied: true, want: []string{"DENEGADO", "Reglas configuradas"}},
		{name: "wrong location", host: "api.example.com", method: "PATCH", path: "/env/KEY", ref: "zona/prod/API_KEY", in: "body", denied: true, want: []string{"DENEGADO"}},
		{name: "unknown secret", host: "api.example.com", method: "PATCH", path: "/env/KEY", ref: "zona/prod/MISSING", in: "body", denied: true, want: []string{"DENEGADO"}},
		{name: "traversal", host: "api.example.com", method: "PATCH", path: "/env/../KEY", ref: "zona/prod/API_KEY", in: "header:Authorization", denied: true, want: []string{"DENEGADO"}},
		{name: "network allowed", host: "api.example.com", method: "GET", path: "/public/x", want: []string{"PERMITIDO", "intercept"}},
		{name: "network denied", host: "api.example.com", method: "DELETE", path: "/public/x", denied: true, want: []string{"DENEGADO"}},
		{name: "tunnel", host: "github.com", method: "DELETE", path: "/anything", want: []string{"PERMITIDO", "tunnel", "no se inspeccionan"}},
		{name: "ask", host: "unknown.example.com", method: "GET", path: "/", want: []string{"PREGUNTAR", "no se inspeccionan"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testEnv(t)
			term := &fakeTerminal{}
			a, out, _ := newTestApp(term)
			args := []string{"--policy", policyAt(t, body), "--host", tt.host, "--method", tt.method, "--path", tt.path}
			if tt.ref != "" {
				args = append(args, "--ref", tt.ref, "--in", tt.in)
			}
			err := runPolicyExplain(a, args)
			if tt.denied {
				var exit ExitError
				if !errors.As(err, &exit) || exit.Code != 1 {
					t.Fatalf("error = %v, want exit 1", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			for _, want := range append(tt.want, "No se verificaron el sello", "No se envió ningún pedido") {
				if !strings.Contains(out.String(), want) {
					t.Errorf("output lacks %q: %s", want, out)
				}
			}
			if len(term.asked) != 0 {
				t.Fatal("explain used the terminal")
			}
		})
	}
}

func TestPolicyExplainRejectsBadInput(t *testing.T) {
	testEnv(t)
	for _, args := range [][]string{
		nil,
		{"--host", "api.example.com", "--method", "GET", "--path", "/", "--in", "body"},
		{"--host", "api.example.com", "--method", "GET", "--path", "/", "--ref", "zona/prod/KEY"},
		{"--host", "api.example.com", "--method", "GET\n", "--path", "/"},
		{"--host", "bitgote.invalid", "--method", "POST", "--path", "/import/rw"},
	} {
		a, _, _ := newTestApp(&fakeTerminal{})
		args = append([]string{"--policy", policyAt(t, policyBody)}, args...)
		if err := runPolicyExplain(a, args); !errors.Is(err, ErrUsage) {
			t.Errorf("args %q: %v", args, err)
		}
	}
}
