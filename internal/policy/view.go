package policy

import (
	"net/textproto"
	"slices"

	"github.com/matiasvagli/bitgote/internal/secret"
)

// MatchingRules returns copies of the rules that authorize u. It uses the
// same validation and matching as Authorize; it grants no permission itself.
func (p *Policy) MatchingRules(ref secret.Ref, u Use) ([]Rule, error) {
	if _, err := p.Authorize(ref, u); err != nil {
		return nil, err
	}
	host, err := normalizeHost(u.Host)
	if err != nil {
		return nil, err
	}
	in := u.In
	if in.Kind == InHeader {
		in.Header = textproto.CanonicalMIMEHeaderKey(in.Header)
	}
	rules, _, _ := p.Rules(ref)
	return slices.DeleteFunc(rules, func(r Rule) bool {
		return !r.matches(host, u.Method, u.Path, in)
	}), nil
}

// Rules returns a copy of the allow list of a secret and how its use is
// approved. ok is false if the policy does not mention the secret. The
// human reads this in "policy approve" before sealing the file.
func (p *Policy) Rules(ref secret.Ref) (rules []Rule, approval Approval, ok bool) {
	e, ok := p.secrets[ref]
	if !ok {
		return nil, "", false
	}
	rules = slices.Clone(e.rules)
	for i := range rules {
		rules[i].Methods = slices.Clone(rules[i].Methods)
	}
	return rules, e.approval, true
}

// NetworkDefault is what happens with a host the policy does not mention.
func (p *Policy) NetworkDefault() Default { return p.network.def }

// NetworkRules returns a copy of network.allow, in file order.
func (p *Policy) NetworkRules() []NetRule {
	rules := slices.Clone(p.network.rules)
	for i := range rules {
		rules[i].Methods = slices.Clone(rules[i].Methods)
	}
	return rules
}
