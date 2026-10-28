package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const dialTimeout = 10 * time.Second

// resolver is the part of *net.Resolver the proxy uses.
type resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// dialer connects to a host the policy allowed. It resolves the name once,
// checks every address and connects to those same addresses, so nothing
// can change between the check and the connection.
type dialer struct {
	resolver resolver
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)
}

func newDialer() *dialer {
	nd := &net.Dialer{Timeout: dialTimeout}
	// PreferGo skips getaddrinfo, which reads "127.1" as 127.0.0.1.
	return &dialer{resolver: &net.Resolver{PreferGo: true}, dial: nd.DialContext}
}

// DialContext connects to host, a host already normalized by the policy
// ("api.x.com" or "api.x.com:8443"). If any address of the name is not
// public, the whole connection is rejected. listed says the policy names
// the host; only then may an IP literal be local. A name never may: it is
// how DNS rebinding reaches the local network.
func (d *dialer) DialContext(ctx context.Context, host string, listed bool) (net.Conn, error) {
	addrs, port, err := d.resolve(ctx, host, listed)
	if err != nil {
		return nil, err
	}
	return d.connect(ctx, host, addrs, port)
}

// Check does what DialContext does before connecting: it resolves host and
// rejects it if any address is not allowed. Each later DialContext checks
// again, so a Check is not a pass for the connection.
func (d *dialer) Check(ctx context.Context, host string, listed bool) error {
	_, _, err := d.resolve(ctx, host, listed)
	return err
}

// resolve returns the addresses of host and its port, all checked.
func (d *dialer) resolve(ctx context.Context, host string, listed bool) ([]netip.Addr, uint16, error) {
	name, port, err := splitHost(host)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %w", host, err)
	}
	if a, err := netip.ParseAddr(name); err == nil {
		if err := checkAddr(a, listed); err != nil {
			return nil, 0, err
		}
		return []netip.Addr{a}, port, nil
	}
	addrs, err := d.resolver.LookupNetIP(ctx, "ip", name)
	if err != nil {
		return nil, 0, fmt.Errorf("resolve %s: %w", name, err)
	}
	if len(addrs) == 0 {
		return nil, 0, fmt.Errorf("%w: %s", ErrNoAddress, name)
	}
	for _, a := range addrs {
		if err := checkAddr(a, false); err != nil {
			return nil, 0, fmt.Errorf("%s: %w", name, err)
		}
	}
	return addrs, port, nil
}

func (d *dialer) connect(ctx context.Context, host string, addrs []netip.Addr, port uint16) (net.Conn, error) {
	var err error
	for _, a := range addrs {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("connect %s: %w", host, ctx.Err())
		}
		var c net.Conn
		if c, err = d.dial(ctx, "tcp", netip.AddrPortFrom(a.Unmap(), port).String()); err == nil {
			return c, nil
		}
	}
	return nil, fmt.Errorf("connect %s: %w", host, err)
}

func splitHost(host string) (string, uint16, error) {
	if !strings.Contains(host, ":") {
		return host, 443, nil
	}
	name, p, err := net.SplitHostPort(host)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil || port == 0 {
		return "", 0, errors.New("bad port")
	}
	return name, uint16(port), nil
}

var (
	// nat64 is the well-known NAT64 prefix: the last 4 bytes are an IPv4
	// address, and that is where the connection ends up.
	nat64 = netip.MustParsePrefix("64:ff9b::/96")
	// unusable addresses are rejected even when the policy lists them:
	// no client can connect to them.
	unusable = prefixes("0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4", "::/128", "ff00::/8")
	// notGlobal4 is what IsGlobalUnicast and IsPrivate let through but is
	// still not reachable on the internet: CGNAT, IETF protocol
	// assignments, documentation and benchmarking.
	notGlobal4 = prefixes("100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24")
	// global6 is the only IPv6 range given out for global unicast.
	global6 = netip.MustParsePrefix("2000::/3")
	// notGlobal6 is inside 2000::/3 but not reachable on the internet, or
	// tunnels to an IPv4 address (Teredo in 2001::/32, 6to4 in 2002::/16).
	notGlobal6 = prefixes("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")
)

// checkAddr rejects every address that is not public unicast. When listed,
// a local address is allowed, but never one in unusable.
func checkAddr(a netip.Addr, listed bool) error {
	orig := a
	if a.Zone() != "" {
		return fmt.Errorf("%w: %s", ErrBlockedAddr, orig)
	}
	a = a.Unmap()
	if nat64.Contains(a) {
		b := a.As16()
		a = netip.AddrFrom4([4]byte(b[12:]))
	}
	var ok bool
	switch {
	case !a.IsValid() || contains(unusable, a):
	case listed:
		ok = true
	case a.Is4():
		ok = a.IsGlobalUnicast() && !a.IsPrivate() && !contains(notGlobal4, a)
	default:
		ok = global6.Contains(a) && !contains(notGlobal6, a)
	}
	if !ok {
		return fmt.Errorf("%w: %s", ErrBlockedAddr, orig)
	}
	return nil
}

func prefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func contains(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
