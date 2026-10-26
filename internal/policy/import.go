package policy

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"unicode"
	"unicode/utf8"

	"github.com/matiasvagli/bitgote/internal/secret"
)

// Providers an import can read from. The adapters live in the binary; the
// policy only names one.
const (
	ProviderRailway = "railway"
	ProviderVercel  = "vercel"
)

const maxRenameKey = 256

var (
	importNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	// Provider IDs go into a URL or a query: no '/', '?', '&' or '%'.
	providerIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

// Import is one entry of the import section: where the proxy reads
// variables from and under which env it stores them. It is a copy; changing
// it does not change the policy.
type Import struct {
	Name        string
	Provider    string
	Token       secret.Ref // the provider token, sent only to the provider's fixed host
	Project     string
	Environment string            // railway only
	Service     string            // railway only, optional
	Team        string            // vercel only, optional
	Target      string            // vercel only
	Into        string            // env segment the variables are stored under
	Rename      map[string]string // provider name -> NAME, for names that are not valid
}

// Ref is where the variable called name is stored.
func (i Import) Ref(name string) secret.Ref {
	return secret.Ref{Project: i.Token.Project, Env: i.Into, Name: name}
}

// Import returns a copy of the import called name.
func (p *Policy) Import(name string) (Import, bool) {
	i, ok := p.imports[name]
	if !ok {
		return Import{}, false
	}
	i.Rename = maps.Clone(i.Rename)
	return i, true
}

// Imports returns copies of every import, sorted by name.
func (p *Policy) Imports() []Import {
	out := make([]Import, 0, len(p.imports))
	for _, name := range slices.Sorted(maps.Keys(p.imports)) {
		i, _ := p.Import(name)
		out = append(out, i)
	}
	return out
}

// importSpec mirrors one import entry. Pointers tell a missing field from
// an empty one: an empty service is an error, not "all variables".
type importSpec struct {
	Provider    *string           `yaml:"provider"`
	Token       *string           `yaml:"token"`
	Project     *string           `yaml:"project"`
	Environment *string           `yaml:"environment"`
	Service     *string           `yaml:"service"`
	Team        *string           `yaml:"team"`
	Target      *string           `yaml:"target"`
	Into        *string           `yaml:"into"`
	Rename      map[string]string `yaml:"rename"`
}

func buildImports(project string, specs map[string]importSpec) (map[string]Import, error) {
	if specs != nil && len(specs) == 0 {
		return nil, invalid("import: empty section, remove it")
	}
	out := make(map[string]Import, len(specs))
	into := make(map[string]string, len(specs))
	// Sorted so the first error reported does not depend on map order.
	for _, name := range slices.Sorted(maps.Keys(specs)) {
		if !importNameRe.MatchString(name) {
			return nil, invalid("import.%s: name must match [a-z0-9][a-z0-9-]*, up to 63 chars", quote(name))
		}
		i, err := specs[name].build(project)
		if err != nil {
			return nil, invalid("import.%s.%v", name, err)
		}
		if other, ok := into[i.Into]; ok {
			return nil, invalid("import.%s.into: %s already imports into %s", name, other, i.Into)
		}
		into[i.Into] = name
		i.Name = name
		out[name] = i
	}
	return out, nil
}

func (s importSpec) build(project string) (Import, error) {
	var i Import
	if s.Provider == nil {
		return Import{}, errors.New("provider: required, want railway or vercel")
	}
	i.Provider = *s.Provider
	if s.Token == nil {
		return Import{}, errors.New("token: required")
	}
	ref, err := secret.ParseRef(*s.Token)
	if err != nil {
		return Import{}, fmt.Errorf("token: %w", err)
	}
	if ref.Project != project {
		return Import{}, fmt.Errorf("token: this file only uses secrets of project %s", project)
	}
	i.Token = ref
	if s.Into == nil {
		return Import{}, errors.New("into: required")
	}
	if err := (secret.Ref{Project: project, Env: *s.Into, Name: "X"}).Validate(); err != nil {
		return Import{}, errors.New("into: must match [a-z0-9][a-z0-9_-]*, up to 63 chars")
	}
	i.Into = *s.Into

	// required and forbidden fields per provider, in a fixed order.
	type field struct {
		name string
		v    *string
		dst  *string
	}
	fields := []field{
		{"project", s.Project, &i.Project},
		{"environment", s.Environment, &i.Environment},
		{"service", s.Service, &i.Service},
		{"team", s.Team, &i.Team},
		{"target", s.Target, &i.Target},
	}
	var required, optional []string
	switch i.Provider {
	case ProviderRailway:
		required, optional = []string{"project", "environment"}, []string{"service"}
	case ProviderVercel:
		required, optional = []string{"project", "target"}, []string{"team"}
	default:
		return Import{}, errors.New("provider: want railway or vercel")
	}
	for _, f := range fields {
		need, may := slices.Contains(required, f.name), slices.Contains(optional, f.name)
		switch {
		case f.v == nil && need:
			return Import{}, fmt.Errorf("%s: required for %s", f.name, i.Provider)
		case f.v == nil:
			continue
		case !need && !may:
			return Import{}, fmt.Errorf("%s: not used by %s, remove it", f.name, i.Provider)
		case f.name == "target":
			if *f.v != "production" && *f.v != "preview" && *f.v != "development" {
				return Import{}, errors.New("target: want production, preview or development")
			}
		case !providerIDRe.MatchString(*f.v):
			return Import{}, fmt.Errorf("%s: want letters, digits, '_' or '-', up to 128 chars", f.name)
		}
		*f.dst = *f.v
	}

	if s.Rename != nil {
		if i.Rename, err = buildRename(s.Rename); err != nil {
			return Import{}, fmt.Errorf("rename%w", err)
		}
	}
	return i, nil
}

// buildRename checks a rename map. Errors start with what follows
// "rename" in the message.
func buildRename(m map[string]string) (map[string]string, error) {
	if len(m) == 0 {
		return nil, errors.New(": empty section, remove it")
	}
	targets := make(map[string]string, len(m))
	for _, from := range slices.Sorted(maps.Keys(m)) {
		if from == "" || len(from) > maxRenameKey || !utf8.ValidString(from) ||
			slices.ContainsFunc([]rune(from), unicode.IsControl) {
			return nil, fmt.Errorf(".%s: want a provider name of up to %d bytes, without control characters", quote(from), maxRenameKey)
		}
		to := m[from]
		if err := secret.ValidateName(to); err != nil {
			return nil, fmt.Errorf(".%s: %w", quote(from), err)
		}
		if other, ok := targets[to]; ok {
			return nil, fmt.Errorf(".%s: %s is also renamed to %s", quote(from), quote(other), to)
		}
		targets[to] = from
	}
	return maps.Clone(m), nil
}

// quote makes a name from the file safe to print: cut and escaped.
func quote(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return strconv.QuoteToASCII(s)
}
