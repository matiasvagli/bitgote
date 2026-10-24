package policy

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxHostLen  = 253
	maxLabelLen = 63
	maxPathLen  = 2048
)

func (r Rule) matches(host, method, path string, in Location) bool {
	return r.Host == host && matchRequest(r.Methods, r.Path, method, path) && r.In == in
}

func (r netRule) matches(host, method, path string) bool {
	return r.Host == host && matchRequest(r.Methods, r.Path, method, path)
}

// matchRequest compares a rule's methods and path with a request. Empty
// methods or an empty pattern match anything.
func matchRequest(methods []string, pattern, method, path string) bool {
	return (len(methods) == 0 || slices.Contains(methods, method)) && matchPath(pattern, path)
}

// matchPath compares a rule path with a request path that already passed
// checkPath. An empty pattern matches any path.
func matchPath(pattern, path string) bool {
	if pattern == "" {
		return true
	}
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(path, prefix)
	}
	return pattern == path
}

// normalizeHost turns "API.Example.com.:443" into "api.example.com". It only
// accepts ASCII host names and IPv4 addresses, with an optional port.
func normalizeHost(s string) (string, error) {
	host, port := s, 443
	if strings.Contains(s, ":") {
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			return "", errors.New("want name or name:port")
		}
		if port, err = parsePort(p); err != nil {
			return "", err
		}
		host = h
	}
	// The ASCII check goes before lowering: strings.ToLower maps some
	// non-ASCII runes, like the Kelvin sign, onto ASCII letters.
	for i := 0; i < len(host); i++ {
		if host[i] >= utf8.RuneSelf {
			return "", errors.New("host must be ASCII")
		}
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if err := checkHostname(host); err != nil {
		return "", err
	}
	// No TLD starts with a digit, so such a host has to be an IPv4 address,
	// and only in dotted decimal: inet_aton reads "127.1", "0x7f.0.0.1" or
	// "2130706433" as 127.0.0.1.
	if last := host[strings.LastIndexByte(host, '.')+1:]; '0' <= last[0] && last[0] <= '9' {
		if _, err := netip.ParseAddr(host); err != nil {
			return "", errors.New("numeric host must be a dotted decimal IPv4 address")
		}
	}
	if port == 443 {
		return host, nil
	}
	return host + ":" + strconv.Itoa(port), nil
}

func parsePort(s string) (int, error) {
	if len(s) == 0 || len(s) > 5 || strings.Trim(s, "0123456789") != "" {
		return 0, errors.New("port must be a number")
	}
	n, _ := strconv.Atoi(s)
	if n < 1 || n > 65535 {
		return 0, errors.New("port out of range")
	}
	return n, nil
}

func checkHostname(h string) error {
	if len(h) == 0 || len(h) > maxHostLen {
		return errors.New("host is empty or too long")
	}
	for label := range strings.SplitSeq(h, ".") {
		if len(label) == 0 || len(label) > maxLabelLen {
			return errors.New("host has an empty or too long label")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("host label starts or ends with '-'")
		}
		if strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return errors.New("host may only have letters, digits, '-' and '.'")
		}
	}
	return nil
}

// checkPath rejects request paths that a server could read differently
// from a plain string comparison. Without it, "/project/env*" would let
// "/project/env/../../other/env" through.
func checkPath(p string) error {
	switch {
	case len(p) == 0 || p[0] != '/':
		return errors.New("path must start with /")
	case len(p) > maxPathLen:
		return errors.New("path too long")
	}
	decoded := make([]byte, 0, len(p))
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c <= ' ' || c >= 0x7f:
			return errors.New("path has spaces, control or non-ASCII bytes")
		case c == '?' || c == '#':
			return errors.New("path has a query or fragment")
		case c == '\\' || c == ';':
			return errors.New(`path has '\' or ';'`)
		case c == '%':
			if i+2 >= len(p) || !isHex(p[i+1]) || !isHex(p[i+2]) {
				return errors.New("path has malformed percent-encoding")
			}
			c = unhex(p[i+1])<<4 | unhex(p[i+2])
			if c < ' ' || c == 0x7f || strings.IndexByte(`./\;%`, c) >= 0 {
				return errors.New("path has an encoded separator, dot, '%' or control byte")
			}
			i += 2
		}
		decoded = append(decoded, c)
	}
	// Overlong UTF-8 forms (%c0%ae for '.') are invalid UTF-8.
	if !utf8.Valid(decoded) {
		return errors.New("path decodes to invalid UTF-8")
	}
	segs := strings.Split(p[1:], "/")
	for i, s := range segs {
		switch {
		case s == "." || s == "..":
			return errors.New("path has a dot segment")
		case s == "" && i != len(segs)-1:
			return errors.New("path has an empty segment")
		}
	}
	return nil
}

// checkPattern validates a rule path: a clean path, optionally ending in '*'.
func checkPattern(p string) error {
	prefix, _ := strings.CutSuffix(p, "*")
	if strings.Contains(prefix, "*") {
		return errors.New("'*' is only allowed at the end")
	}
	return checkPath(prefix)
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c >= 'a':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}
