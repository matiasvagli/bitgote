package proxy

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"
)

func TestCALeaf(t *testing.T) {
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	c, err := newCA(now)
	if err != nil {
		t.Fatalf("newCA: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(c.cert)

	tests := []struct {
		name   string
		host   string
		verify string // the name a client checks
		ok     bool
	}{
		{name: "name", host: "api.secret.com", verify: "api.secret.com", ok: true},
		{name: "name with port", host: "api.secret.com:8443", verify: "api.secret.com", ok: true},
		{name: "ipv4", host: "127.0.0.1:8443", verify: "127.0.0.1", ok: true},
		{name: "ipv6", host: "[::1]:8443", verify: "::1", ok: true},
		{name: "other name", host: "api.secret.com", verify: "other.secret.com"},
		{name: "parent name", host: "api.secret.com", verify: "secret.com"},
		{name: "name is not an ip", host: "api.secret.com", verify: "127.0.0.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, err := c.leaf(tt.host)
			if err != nil {
				t.Fatalf("leaf: %v", err)
			}
			_, err = l.Leaf.Verify(x509.VerifyOptions{
				DNSName:     tt.verify,
				Roots:       roots,
				CurrentTime: now,
				KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			if (err == nil) != tt.ok {
				t.Fatalf("Verify(%q) = %v, want ok: %v", tt.verify, err, tt.ok)
			}
			if l.Leaf.IsCA || len(l.Leaf.DNSNames)+len(l.Leaf.IPAddresses) != 1 {
				t.Errorf("leaf is a CA or has more than one name: %v %v", l.Leaf.DNSNames, l.Leaf.IPAddresses)
			}
		})
	}
}

func TestCALifetime(t *testing.T) {
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	c, err := newCA(now)
	if err != nil {
		t.Fatalf("newCA: %v", err)
	}
	l, err := c.leaf("api.secret.com")
	if err != nil {
		t.Fatalf("leaf: %v", err)
	}
	for _, cert := range []*x509.Certificate{c.cert, l.Leaf} {
		if !cert.NotAfter.Equal(now.Add(certLifetime)) {
			t.Errorf("%s: NotAfter = %v, want %v", cert.Subject, cert.NotAfter, now.Add(certLifetime))
		}
		if !cert.NotBefore.Before(now) || now.Sub(cert.NotBefore) > time.Hour {
			t.Errorf("%s: NotBefore = %v", cert.Subject, cert.NotBefore)
		}
	}
	if certLifetime > 24*time.Hour {
		t.Errorf("certLifetime = %v, want at most a day", certLifetime)
	}
	roots := x509.NewCertPool()
	roots.AddCert(c.cert)
	opts := x509.VerifyOptions{DNSName: "api.secret.com", Roots: roots, CurrentTime: now.Add(certLifetime + time.Minute)}
	if _, err := l.Leaf.Verify(opts); err == nil {
		t.Errorf("the leaf still verifies after the session")
	}
}

// The CA can only sign leaves: a leaf can't sign anything, so a stolen leaf
// key is not a new CA.
func TestCAConstraints(t *testing.T) {
	now := time.Now()
	c, err := newCA(now)
	if err != nil {
		t.Fatalf("newCA: %v", err)
	}
	if !c.cert.IsCA || !c.cert.BasicConstraintsValid || c.cert.MaxPathLen != 0 || !c.cert.MaxPathLenZero {
		t.Errorf("CA constraints: IsCA %v, valid %v, MaxPathLen %d, zero %v",
			c.cert.IsCA, c.cert.BasicConstraintsValid, c.cert.MaxPathLen, c.cert.MaxPathLenZero)
	}
	if c.cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Errorf("CA can't sign certificates")
	}
	l, err := c.leaf("api.secret.com")
	if err != nil {
		t.Fatalf("leaf: %v", err)
	}
	if l.Leaf.KeyUsage&x509.KeyUsageCertSign != 0 || l.Leaf.BasicConstraintsValid && l.Leaf.IsCA {
		t.Errorf("leaf can sign certificates")
	}
	other, err := newCA(now)
	if err != nil {
		t.Fatalf("newCA: %v", err)
	}
	if bytes.Equal(c.cert.Raw, other.cert.Raw) || c.cert.SerialNumber.Cmp(other.cert.SerialNumber) == 0 {
		t.Errorf("two CAs are the same")
	}
}

func TestCALeafCache(t *testing.T) {
	c, err := newCA(time.Now())
	if err != nil {
		t.Fatalf("newCA: %v", err)
	}
	a, err := c.leaf("api.secret.com")
	if err != nil {
		t.Fatalf("leaf: %v", err)
	}
	b, err := c.leaf("api.secret.com:8443")
	if err != nil {
		t.Fatalf("leaf: %v", err)
	}
	if a != b {
		t.Errorf("the same name got two leaves")
	}
	o, err := c.leaf("other.secret.com")
	if err != nil {
		t.Fatalf("leaf: %v", err)
	}
	if o == a || o.Leaf.SerialNumber.Cmp(a.Leaf.SerialNumber) == 0 {
		t.Errorf("two names share a leaf or a serial")
	}
	if _, err := c.leaf("bad host:port:"); err == nil {
		t.Errorf("leaf accepted an invalid host")
	}
}

func TestCACertPEM(t *testing.T) {
	c, err := newCA(time.Now())
	if err != nil {
		t.Fatalf("newCA: %v", err)
	}
	out := c.certPEM()
	if bytes.Contains(out, []byte("PRIVATE")) {
		t.Fatalf("certPEM has a private key")
	}
	b, rest := pem.Decode(out)
	if b == nil || b.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("certPEM is not exactly one certificate")
	}
	if !bytes.Equal(b.Bytes, c.cert.Raw) {
		t.Errorf("certPEM is not the CA certificate")
	}
}
