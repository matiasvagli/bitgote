package policy

import (
	"slices"
	"testing"

	"github.com/matiasvagli/bitgote/internal/secret"
)

func TestRules(t *testing.T) {
	p := mustParse(t, routePolicy)
	ref := secret.Ref{Project: "sistemazona", Env: "prod", Name: "API_URL"}

	rules, approval, ok := p.Rules(ref)
	if !ok {
		t.Fatal("Rules: secret not found")
	}
	if approval != ApprovalAlways {
		t.Errorf("approval = %q, want %q", approval, ApprovalAlways)
	}
	if len(rules) != 2 || rules[1].Host != "backboard.railway.app" || rules[1].Methods[0] != "POST" {
		t.Errorf("rules = %+v", rules)
	}

	if _, _, ok := p.Rules(secret.Ref{Project: "sistemazona", Env: "prod", Name: "NOPE"}); ok {
		t.Error("Rules found a secret the policy does not mention")
	}
}

// The policy is read-only: a caller that edits what it got back must not
// change what Authorize allows.
func TestRulesReturnsCopies(t *testing.T) {
	p := mustParse(t, routePolicy)
	ref := secret.Ref{Project: "sistemazona", Env: "prod", Name: "API_URL"}
	use := Use{"api.vercel.com", "POST", "/v10/projects/sistemazona-web/env", Location{Kind: InBody}}

	rules, _, _ := p.Rules(ref)
	rules[0].Host = "evil.example"
	rules[0].Methods[0] = "DELETE"
	if _, err := p.Authorize(ref, use); err != nil {
		t.Errorf("Authorize after editing the returned rules: %v", err)
	}

	net := p.NetworkRules()
	net[1].Host = "evil.example"
	net[1].Methods[0] = "DELETE"
	if err := p.AllowRequest("api.vercel.com", "GET", "/v9/projects"); err != nil {
		t.Errorf("AllowRequest after editing the returned rules: %v", err)
	}
}

func TestNetworkView(t *testing.T) {
	p := mustParse(t, routePolicy)
	if p.NetworkDefault() != DefaultDeny {
		t.Errorf("NetworkDefault = %q, want deny", p.NetworkDefault())
	}
	var hosts []string
	for _, r := range p.NetworkRules() {
		hosts = append(hosts, r.Host)
	}
	if want := []string{"github.com", "api.vercel.com", "127.0.0.1:8080"}; !slices.Equal(hosts, want) {
		t.Errorf("hosts = %v, want %v", hosts, want)
	}
}
