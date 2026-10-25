package policy

import (
	"fmt"
	"slices"
)

// Route says how the proxy handles a connection to a host.
type Route int

const (
	// RouteDeny rejects the connection. It is the zero value.
	RouteDeny Route = iota
	// RouteAsk asks the human. Whatever is approved goes through a tunnel.
	RouteAsk
	// RouteTunnel copies bytes without opening the TLS.
	RouteTunnel
	// RouteIntercept opens the TLS and checks every request.
	RouteIntercept
)

func (r Route) String() string {
	switch r {
	case RouteAsk:
		return "ask"
	case RouteTunnel:
		return "tunnel"
	case RouteIntercept:
		return "intercept"
	default:
		return "deny"
	}
}

// Route decides what to do with a CONNECT to hostport, before anything is
// resolved or dialed. It returns the normalized host, which is the only one
// the proxy may connect to, or "" when hostport is invalid. A denied host
// always comes with an error, and an error always with RouteDeny.
//
// A host with a secret is always intercepted, since the proxy has to see
// the request to substitute the reference.
func (p *Policy) Route(hostport string) (string, Route, error) {
	host, err := normalizeHost(hostport)
	if err != nil {
		return "", RouteDeny, fmt.Errorf("%w: invalid host", ErrHostNotAllowed)
	}
	if p.secretHost(host) {
		return host, RouteIntercept, nil
	}
	found := false
	for _, r := range p.network.rules {
		if r.Host != host {
			continue
		}
		if r.HostOnly() {
			return host, RouteTunnel, nil
		}
		found = true
	}
	switch {
	case found:
		return host, RouteIntercept, nil
	case p.network.def == DefaultAsk:
		return host, RouteAsk, nil
	}
	return host, RouteDeny, fmt.Errorf("%w: %s", ErrHostNotAllowed, host)
}

// AllowRequest checks an intercepted request that carries no reference
// against network.allow. Secret rules do not count: they only allow the
// requests that carry their reference, and those go through Authorize.
// Like Authorize, errors never echo the request.
func (p *Policy) AllowRequest(host, method, path string) error {
	if err := checkPath(path); err != nil {
		return fmt.Errorf("%w: %v", ErrSuspiciousPath, err)
	}
	h, err := normalizeHost(host)
	if err != nil {
		return fmt.Errorf("%w: invalid host", ErrRequestNotAllowed)
	}
	for _, r := range p.network.rules {
		if r.matches(h, method, path) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrRequestNotAllowed, h)
}

func (p *Policy) secretHost(host string) bool {
	for _, e := range p.secrets {
		if slices.ContainsFunc(e.rules, func(r Rule) bool { return r.Host == host }) {
			return true
		}
	}
	return false
}
