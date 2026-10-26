// Package provider reads the variables of a hosting provider for the proxy
// to import. Each adapter is fixed code: its host, request and response
// format are here, not in the policy and never from the agent.
//
// Values come back as secret.Value. Errors name variables but never carry
// the provider's response, which holds values.
package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/matiasvagli/bitgote/internal/secret"
)

// maxResponse caps each provider response.
const maxResponse = 4 << 20

// State says what the proxy can do with an entry.
type State int

const (
	// Readable entries carry their value.
	Readable State = iota + 1
	// Short entries are shorter than secret.MinValueLen, empty included:
	// too short to be a secret, and too short to redact without hiding
	// common words. They carry no value.
	Short
	// Unreadable entries are ones the provider does not give out, such as
	// Vercel's sensitive variables. They carry no value.
	Unreadable
	// System entries are the provider's own variables, not secrets: they
	// are listed but neither stored nor redacted. They carry no value.
	System
)

func (s State) String() string {
	switch s {
	case Readable:
		return "readable"
	case Short:
		return "short"
	case Unreadable:
		return "unreadable"
	case System:
		return "system"
	}
	return "State(" + strconv.Itoa(int(s)) + ")"
}

// Entry is one variable of the provider.
type Entry struct {
	Name  string
	State State
	Value secret.Value // zero unless State is Readable
}

// Doer sends one request. The proxy adds the token, as Auth says, and
// only sends to Source.Host.
type Doer func(*http.Request) (*http.Response, error)

// Auth says where the token goes: Header: Prefix + token.
type Auth struct {
	Header string
	Prefix string
}

// Source is one adapter, configured from the policy. Only this package
// implements it.
type Source interface {
	Host() string
	Auth() Auth
	fetch(ctx context.Context, do Doer) ([]Entry, error)
}

// Fetch reads every variable of src, applies rename (provider name to
// NAME) and returns the entries sorted by name. A name that is not a valid
// NAME, a rename that matches nothing and two entries with the same name
// fail the whole fetch.
func Fetch(ctx context.Context, src Source, do Doer, rename map[string]string) ([]Entry, error) {
	entries, err := src.fetch(ctx, func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != src.Host() || r.Host != "" && r.Host != src.Host() {
			return nil, fmt.Errorf("%w: request not to %s", ErrBadResponse, src.Host())
		}
		return do(r)
	})
	if err != nil {
		return nil, err
	}
	return names(entries, rename)
}

func names(entries []Entry, rename map[string]string) ([]Entry, error) {
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		seen[e.Name] = true
	}
	for _, from := range slices.Sorted(maps.Keys(rename)) {
		if !seen[from] {
			return nil, fmt.Errorf("%w: rename %s: not in the response", ErrBadName, quote(from))
		}
	}
	out := make([]Entry, 0, len(entries))
	final := make(map[string]bool, len(entries))
	for _, e := range entries {
		if to, ok := rename[e.Name]; ok {
			if e.State == System {
				return nil, fmt.Errorf("%w: rename %s: a system variable", ErrBadName, quote(e.Name))
			}
			if err := secret.ValidateName(to); err != nil {
				return nil, fmt.Errorf("%w: rename %s: %w", ErrBadName, quote(e.Name), err)
			}
			e.Name = to
		} else if err := secret.ValidateName(e.Name); err != nil {
			return nil, fmt.Errorf("%w: %s: rename it in the policy", ErrBadName, quote(e.Name))
		}
		// Also finds a name the provider sent twice: one of the two values
		// would be left unredacted.
		if final[e.Name] {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateName, e.Name)
		}
		final[e.Name] = true
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// quote shows a provider's name safely: cut, and with control characters
// escaped.
func quote(s string) string {
	if len(s) > 128 {
		s = s[:128]
	}
	return strconv.QuoteToASCII(s)
}

// readable turns a provider value into an entry. A NUL or invalid UTF-8
// refuses the import even in a short value: the response is not what the
// adapter expects.
func readable(name, raw string) (Entry, error) {
	if !utf8.ValidString(raw) || strings.IndexByte(raw, 0) >= 0 {
		return Entry{}, fmt.Errorf("%w: %s: %w", ErrBadValue, quote(name), secret.ErrValueInvalid)
	}
	if len(raw) < secret.MinValueLen {
		return Entry{Name: name, State: Short}, nil
	}
	b := []byte(raw)
	v, err := secret.NewValue(b)
	clear(b)
	if err != nil {
		return Entry{}, fmt.Errorf("%w: %s: %w", ErrBadValue, quote(name), err)
	}
	return Entry{Name: name, State: Readable, Value: v}, nil
}

// newRequest builds a request to the adapter's host. The proxy adds the
// token.
func newRequest(ctx context.Context, method, url string, body []byte) (*http.Request, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	r, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	r.Header.Set("Accept", "application/json")
	// Asked for explicitly so the transport does not add gzip on its own.
	r.Header.Set("Accept-Encoding", "identity")
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	return r, nil
}

// readJSON sends r and decodes a 200 JSON response into v. Its errors say
// what was wrong, never what the body held.
func readJSON(do Doer, r *http.Request, v any) error {
	resp, err := do(r)
	if err != nil {
		return fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: status %d", ErrBadResponse, resp.StatusCode)
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		return fmt.Errorf("%w: encoded body", ErrBadResponse)
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return fmt.Errorf("%w: not json", ErrBadResponse)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	defer clear(body)
	if err != nil {
		return fmt.Errorf("%w: read body", ErrBadResponse)
	}
	if len(body) > maxResponse {
		return fmt.Errorf("%w: over %d bytes", ErrBadResponse, maxResponse)
	}
	// The decoder's errors can quote the body: they are dropped.
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: invalid json", ErrBadResponse)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: data after the json", ErrBadResponse)
	}
	return nil
}
