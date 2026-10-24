package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestCheckAddr(t *testing.T) {
	public := []string{
		"1.1.1.1", "8.8.8.8", "93.184.216.34",
		"100.63.255.255", "100.128.0.0", // around CGNAT
		"172.15.255.255", "172.32.0.0", // around 172.16/12
		"198.17.255.255", "198.20.0.0", // around 198.18/15
		"192.0.1.1", "223.255.255.254",
		"2606:4700::1111", "2a00:1450:4001::1",
		"64:ff9b::808:808", // NAT64 of 8.8.8.8
		"::ffff:1.1.1.1",
	}
	blocked := []string{
		"127.0.0.1", "127.255.255.254",
		"10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
		"169.254.169.254", "169.254.0.1",
		"100.64.0.1", "100.127.255.255",
		"198.18.0.1", "198.19.255.255",
		"192.0.0.1", "192.0.0.255",
		"192.0.2.1", "198.51.100.1", "203.0.113.1",
		"0.0.0.0", "0.1.2.3",
		"224.0.0.1", "239.255.255.255",
		"240.0.0.1", "255.255.255.255",
		"::", "::1", "fe80::1", "fe80::1%eth0", "2606:4700::1111%eth0", "fec0::1",
		"fc00::1", "fd12:3456::1", "ff02::1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
		"::7f00:1", "::a00:1", // IPv4-compatible, deprecated
		"64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::a00:1",
		"64:ff9b:1::1", "100::1",
		"2001::1", "2001:db8::1", "2002:7f00:1::1", "3fff::1",
	}
	for _, s := range public {
		if err := checkAddr(netip.MustParseAddr(s), false); err != nil {
			t.Errorf("checkAddr(%s) = %v, want nil", s, err)
		}
	}
	for _, s := range blocked {
		if err := checkAddr(netip.MustParseAddr(s), false); !errors.Is(err, ErrBlockedAddr) {
			t.Errorf("checkAddr(%s) = %v, want ErrBlockedAddr", s, err)
		}
	}
}

// A literal IP the policy lists may be local, but it still has to be an
// address a client can connect to.
func TestCheckAddrListed(t *testing.T) {
	allowed := []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "1.1.1.1"}
	blocked := []string{"0.0.0.0", "0.1.2.3", "224.0.0.1", "255.255.255.255", "fe80::1%eth0"}
	for _, s := range allowed {
		if err := checkAddr(netip.MustParseAddr(s), true); err != nil {
			t.Errorf("checkAddr(%s, listed) = %v, want nil", s, err)
		}
	}
	for _, s := range blocked {
		if err := checkAddr(netip.MustParseAddr(s), true); !errors.Is(err, ErrBlockedAddr) {
			t.Errorf("checkAddr(%s, listed) = %v, want ErrBlockedAddr", s, err)
		}
	}
}

type fakeResolver struct {
	addrs   map[string][]netip.Addr
	err     error
	mu      sync.Mutex
	lookups []string
}

func (r *fakeResolver) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lookups = append(r.lookups, network+" "+host)
	if r.err != nil {
		return nil, r.err
	}
	return r.addrs[host], nil
}

func (r *fakeResolver) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.lookups)
}

// fakeNet records every dial and fails the addresses in fail. The rest
// connect to the address in to, whatever was asked, or to a pipe.
type fakeNet struct {
	fail  []string
	to    string
	mu    sync.Mutex
	dials []string
}

func (n *fakeNet) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	n.mu.Lock()
	n.dials = append(n.dials, network+" "+addr)
	n.mu.Unlock()
	if slices.Contains(n.fail, addr) {
		return nil, errors.New("connection refused")
	}
	if n.to != "" {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", n.to)
	}
	c, _ := net.Pipe()
	return c, nil
}

func (n *fakeNet) got() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.dials)
}

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func TestDial(t *testing.T) {
	tests := []struct {
		name      string
		host      string
		listed    bool
		addrs     []netip.Addr
		fail      []string
		wantErr   error
		wantLooks []string
		wantDials []string
	}{
		{
			name: "name with public address", host: "api.x.com", listed: true,
			addrs:     addrs("93.184.216.34"),
			wantLooks: []string{"ip api.x.com"},
			wantDials: []string{"tcp 93.184.216.34:443"},
		},
		{
			name: "port is kept", host: "api.x.com:8443", listed: true,
			addrs:     addrs("93.184.216.34"),
			wantLooks: []string{"ip api.x.com"},
			wantDials: []string{"tcp 93.184.216.34:8443"},
		},
		{
			name: "ipv6 address", host: "api.x.com", listed: true,
			addrs:     addrs("2606:4700::1111"),
			wantLooks: []string{"ip api.x.com"},
			wantDials: []string{"tcp [2606:4700::1111]:443"},
		},
		{
			name: "next address when one fails", host: "api.x.com", listed: true,
			addrs:     addrs("93.184.216.34", "1.1.1.1"),
			fail:      []string{"93.184.216.34:443"},
			wantLooks: []string{"ip api.x.com"},
			wantDials: []string{"tcp 93.184.216.34:443", "tcp 1.1.1.1:443"},
		},
		{
			name: "every address fails", host: "api.x.com", listed: true,
			addrs:     addrs("93.184.216.34"),
			fail:      []string{"93.184.216.34:443"},
			wantErr:   errAny,
			wantLooks: []string{"ip api.x.com"},
			wantDials: []string{"tcp 93.184.216.34:443"},
		},
		{
			name: "one blocked address rejects all", host: "api.x.com", listed: true,
			addrs:     addrs("93.184.216.34", "127.0.0.1"),
			wantErr:   ErrBlockedAddr,
			wantLooks: []string{"ip api.x.com"},
		},
		{
			name: "listed name to private address", host: "internal.x.com", listed: true,
			addrs:     addrs("10.0.0.5"),
			wantErr:   ErrBlockedAddr,
			wantLooks: []string{"ip internal.x.com"},
		},
		{
			name: "name to metadata address", host: "api.x.com", listed: true,
			addrs:     addrs("169.254.169.254"),
			wantErr:   ErrBlockedAddr,
			wantLooks: []string{"ip api.x.com"},
		},
		{
			name: "name to mapped loopback", host: "api.x.com", listed: true,
			addrs:     addrs("::ffff:127.0.0.1"),
			wantErr:   ErrBlockedAddr,
			wantLooks: []string{"ip api.x.com"},
		},
		{
			name: "name to ipv6 loopback", host: "api.x.com", listed: true,
			addrs:     addrs("::1"),
			wantErr:   ErrBlockedAddr,
			wantLooks: []string{"ip api.x.com"},
		},
		{
			name: "name without addresses", host: "api.x.com", listed: true,
			wantErr:   ErrNoAddress,
			wantLooks: []string{"ip api.x.com"},
		},
		{
			name: "listed local literal", host: "127.0.0.1:8080", listed: true,
			wantDials: []string{"tcp 127.0.0.1:8080"},
		},
		{
			name: "asked local literal", host: "127.0.0.1:8080", listed: false,
			wantErr: ErrBlockedAddr,
		},
		{
			name: "asked public literal", host: "93.184.216.34", listed: false,
			wantDials: []string{"tcp 93.184.216.34:443"},
		},
		{
			name: "asked name", host: "api.x.com", listed: false,
			addrs:     addrs("93.184.216.34"),
			wantLooks: []string{"ip api.x.com"},
			wantDials: []string{"tcp 93.184.216.34:443"},
		},
		{
			name: "bad port", host: "api.x.com:http", listed: true,
			wantErr: errAny,
		},
		{
			name: "port out of range", host: "api.x.com:70000", listed: true,
			wantErr: errAny,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name, _, _ := strings.Cut(tt.host, ":")
			r := &fakeResolver{addrs: map[string][]netip.Addr{name: tt.addrs}}
			n := &fakeNet{fail: tt.fail}
			d := &dialer{resolver: r, dial: n.dial}

			c, err := d.DialContext(t.Context(), tt.host, tt.listed)
			if c != nil {
				c.Close()
			}
			switch {
			case tt.wantErr == nil && err != nil:
				t.Fatalf("DialContext() = %v, want nil", err)
			case tt.wantErr == errAny && err == nil:
				t.Fatal("DialContext() = nil, want an error")
			case tt.wantErr != nil && tt.wantErr != errAny && !errors.Is(err, tt.wantErr):
				t.Fatalf("DialContext() = %v, want %v", err, tt.wantErr)
			case err != nil && c != nil:
				t.Fatal("DialContext() returned a conn with an error")
			}
			if !slices.Equal(r.got(), tt.wantLooks) {
				t.Errorf("lookups = %q, want %q", r.lookups, tt.wantLooks)
			}
			if !slices.Equal(n.got(), tt.wantDials) {
				t.Errorf("dials = %q, want %q", n.dials, tt.wantDials)
			}
		})
	}
}

var errAny = errors.New("any error")

func TestDialResolverError(t *testing.T) {
	n := &fakeNet{}
	lookupErr := errors.New("no such host")
	d := &dialer{resolver: &fakeResolver{err: lookupErr}, dial: n.dial}
	if _, err := d.DialContext(t.Context(), "api.x.com", true); !errors.Is(err, lookupErr) {
		t.Fatalf("DialContext() = %v, want %v", err, lookupErr)
	}
	if len(n.dials) != 0 {
		t.Errorf("dials = %q, want none", n.dials)
	}
}

func TestDialStopsWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	n := &fakeNet{fail: []string{"93.184.216.34:443"}}
	d := &dialer{
		resolver: &fakeResolver{addrs: map[string][]netip.Addr{"api.x.com": addrs("93.184.216.34", "1.1.1.1")}},
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			cancel()
			return n.dial(ctx, network, addr)
		},
	}
	if _, err := d.DialContext(ctx, "api.x.com", true); !errors.Is(err, context.Canceled) {
		t.Fatalf("DialContext() = %v, want context.Canceled", err)
	}
	if len(n.dials) != 1 {
		t.Errorf("dials = %q, want only the first", n.dials)
	}
}

// The real dialer resolves with Go's resolver, never getaddrinfo, and
// connects to a listed local address.
func TestNewDialer(t *testing.T) {
	d := newDialer()
	r, ok := d.resolver.(*net.Resolver)
	if !ok || !r.PreferGo {
		t.Fatalf("resolver = %#v, want *net.Resolver with PreferGo", d.resolver)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := d.DialContext(t.Context(), ln.Addr().String(), true)
	if err != nil {
		t.Fatalf("DialContext() = %v", err)
	}
	c.Close()
	if _, err := d.DialContext(t.Context(), ln.Addr().String(), false); !errors.Is(err, ErrBlockedAddr) {
		t.Fatalf("DialContext(not listed) = %v, want ErrBlockedAddr", err)
	}
}
