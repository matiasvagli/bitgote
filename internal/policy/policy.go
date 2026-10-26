// Package policy reads bitgote.yaml and decides which hosts the agent may
// reach, which requests it may send and where a secret may be used.
// Anything the file does not allow is denied.
package policy

import (
	"fmt"
	"maps"
	"net/textproto"
	"slices"
	"strings"

	"github.com/matiasvagli/bitgote/internal/secret"
)

// Approval says how often the human has to confirm a secret's use.
type Approval string

const (
	// ApprovalSession asks on first use; the human may allow the rest of
	// the session. It is the default.
	ApprovalSession Approval = "session"
	// ApprovalAlways asks on every use.
	ApprovalAlways Approval = "always"
)

// Rule is one entry of a secret's allow list, already normalized.
type Rule struct {
	Host    string   // lowercase, no trailing dot, port only when it is not 443
	Methods []string // uppercase; empty means any method
	Path    string   // exact, or a prefix when it ends in '*'; empty means any path
	In      Location
}

// Use describes where a request wants to put a secret.
type Use struct {
	Host   string
	Method string
	Path   string // as sent on the wire: still percent-encoded, without the query
	In     Location
}

// Policy is a parsed and validated bitgote.yaml. It is read-only.
type Policy struct {
	project     string
	secrets     map[secret.Ref]entry
	network     network
	imports     map[string]Import
	fingerprint string
}

type entry struct {
	rules    []Rule
	approval Approval
}

// Project is the only project whose secrets this policy may grant.
func (p *Policy) Project() string { return p.project }

// Refs lists the secrets the policy mentions, sorted.
func (p *Policy) Refs() []secret.Ref {
	return slices.SortedFunc(maps.Keys(p.secrets), func(a, b secret.Ref) int {
		return strings.Compare(a.String(), b.String())
	})
}

// Authorize returns how the use has to be approved, or an error if the
// policy does not allow it. Errors name the reference but never echo the
// request: it comes from the agent and could carry terminal escapes.
func (p *Policy) Authorize(ref secret.Ref, u Use) (Approval, error) {
	e, ok := p.secrets[ref]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrUnknownSecret, ref)
	}
	if err := checkPath(u.Path); err != nil {
		return "", fmt.Errorf("%w for %s: %v", ErrSuspiciousPath, ref, err)
	}
	host, err := normalizeHost(u.Host)
	if err != nil {
		return "", fmt.Errorf("%w: %s: invalid host", ErrNotAllowed, ref)
	}
	in := u.In
	if in.Kind == InHeader {
		in.Header = textproto.CanonicalMIMEHeaderKey(in.Header)
	}
	for _, r := range e.rules {
		if r.matches(host, u.Method, u.Path, in) {
			return e.approval, nil
		}
	}
	return "", fmt.Errorf("%w: %s", ErrNotAllowed, ref)
}
