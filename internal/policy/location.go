package policy

import (
	"errors"
	"fmt"
	"net/textproto"
	"strings"
)

// Kind is the part of the request a secret may go into.
type Kind string

const (
	InBody   Kind = "body"
	InHeader Kind = "header"
)

const maxHeaderLen = 128

// Location is a parsed "in:" value: "body" or "header:<Name>".
type Location struct {
	Kind   Kind
	Header string // canonical form, only for InHeader
}

// noSecretHeaders frame the request or belong to the proxy hop. A secret
// there would let the agent smuggle requests or never reach the server.
var noSecretHeaders = map[string]bool{
	"Host":              true,
	"Content-Length":    true,
	"Transfer-Encoding": true,
	"Connection":        true,
	"Keep-Alive":        true,
	"Te":                true,
	"Trailer":           true,
	"Upgrade":           true,
}

// ParseLocation parses "body" or "header:<Name>". The header name is
// returned in canonical form, so "x-api-key" becomes "X-Api-Key".
func ParseLocation(s string) (Location, error) {
	if s == string(InBody) {
		return Location{Kind: InBody}, nil
	}
	name, ok := strings.CutPrefix(s, string(InHeader)+":")
	if !ok {
		return Location{}, errors.New(`want "body" or "header:<Name>"`)
	}
	if len(name) == 0 || len(name) > maxHeaderLen || !isToken(name) {
		return Location{}, errors.New("invalid header name")
	}
	name = textproto.CanonicalMIMEHeaderKey(name)
	if noSecretHeaders[name] || strings.HasPrefix(name, "Proxy-") {
		return Location{}, fmt.Errorf("header %s cannot carry secrets", name)
	}
	return Location{Kind: InHeader, Header: name}, nil
}

func (l Location) String() string {
	if l.Kind == InHeader {
		return string(InHeader) + ":" + l.Header
	}
	return string(l.Kind)
}

// isToken reports whether s only has RFC 9110 tchar bytes.
func isToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}
