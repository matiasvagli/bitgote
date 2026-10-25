package policy

import (
	"errors"
	"fmt"
	"slices"
)

// Default says what happens with a host the policy does not mention.
type Default string

const (
	// DefaultDeny rejects the connection. It is the default.
	DefaultDeny Default = "deny"
	// DefaultAsk asks the human on the terminal.
	DefaultAsk Default = "ask"
)

// networkSpec mirrors the network section of bitgote.yaml.
type networkSpec struct {
	Default *string       `yaml:"default"`
	Allow   []netRuleSpec `yaml:"allow"`
}

// netRuleSpec is a ruleSpec without "in": it allows requests that carry no
// secret, so there is nowhere to put one.
type netRuleSpec struct {
	Host   string     `yaml:"host"`
	Method methodList `yaml:"method"`
	Path   *string    `yaml:"path"`
}

type network struct {
	def   Default
	rules []NetRule
}

// NetRule is one entry of network.allow, already normalized. Empty Methods
// or Path mean any.
type NetRule struct {
	Host    string
	Methods []string
	Path    string
}

// HostOnly says the rule allows everything on the host, so the proxy can tunnel
// them without opening the TLS.
func (r NetRule) HostOnly() bool { return len(r.Methods) == 0 && r.Path == "" }

func (s networkSpec) build() (network, error) {
	n := network{def: DefaultDeny}
	if s.Default != nil {
		switch d := Default(*s.Default); d {
		case DefaultDeny, DefaultAsk:
			n.def = d
		default:
			return network{}, errors.New("default: want deny or ask")
		}
	}
	if s.Allow != nil && len(s.Allow) == 0 {
		return network{}, errors.New("allow: empty list, remove the field")
	}
	for i, rs := range s.Allow {
		r, err := rs.build()
		if err != nil {
			return network{}, fmt.Errorf("allow[%d].%w", i, err)
		}
		// Rules add up. One that adds nothing reads like a restriction
		// that does not exist, so it is an error.
		for j, prev := range n.rules {
			switch {
			case r.Host != prev.Host:
			case r.HostOnly() || prev.HostOnly():
				return network{}, fmt.Errorf("allow[%d]: redundant with allow[%d], a rule with only host already allows every request to %s", i, j, r.Host)
			case r.Path == prev.Path && sameMethods(r.Methods, prev.Methods):
				return network{}, fmt.Errorf("allow[%d]: redundant, same rule as allow[%d]", i, j)
			}
		}
		n.rules = append(n.rules, r)
	}
	return n, nil
}

func (rs netRuleSpec) build() (NetRule, error) {
	var r NetRule
	var err error
	if r.Host, err = normalizeHost(rs.Host); err != nil {
		return NetRule{}, fmt.Errorf("host: %w", err)
	}
	if r.Methods, err = rs.Method.build(); err != nil {
		return NetRule{}, err
	}
	if r.Path, err = buildPattern(rs.Path); err != nil {
		return NetRule{}, err
	}
	return r, nil
}

// sameMethods compares two method lists as sets.
func sameMethods(a, b []string) bool {
	subset := func(x, y []string) bool {
		return !slices.ContainsFunc(x, func(m string) bool { return !slices.Contains(y, m) })
	}
	return subset(a, b) && subset(b, a)
}
