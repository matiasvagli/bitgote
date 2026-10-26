package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/matiasvagli/bitgote/internal/secret"
)

// MaxSize caps the policy file. A real one is a few KiB.
const MaxSize = 256 << 10

const maxMethodLen = 20

// file mirrors bitgote.yaml. It only carries data; build validates it.
// Optional fields are pointers so that `path: ""` is an error instead of
// meaning "any path".
type file struct {
	Version int                   `yaml:"version"`
	Project string                `yaml:"project"`
	Secrets map[string]secretSpec `yaml:"secrets"`
	Network *networkSpec          `yaml:"network"`
	Import  map[string]importSpec `yaml:"import"`
}

type secretSpec struct {
	Allow    []ruleSpec `yaml:"allow"`
	Approval *string    `yaml:"approval"`
}

type ruleSpec struct {
	Host   string     `yaml:"host"`
	Method methodList `yaml:"method"`
	Path   *string    `yaml:"path"`
	In     string     `yaml:"in"`
}

// methodList accepts "method: GET" as well as "method: [GET, POST]".
// It is nil when the field is missing and empty for "method: []".
type methodList []string

func (m *methodList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*m = methodList{n.Value}
		return nil
	}
	var list []string
	if err := n.Decode(&list); err != nil {
		return err
	}
	*m = append(methodList{}, list...)
	return nil
}

// Parse validates a bitgote.yaml. Unknown fields, duplicate keys, empty
// values and anything it cannot understand are errors: a typo must never
// widen what the policy allows.
func Parse(raw []byte) (*Policy, error) {
	if len(raw) > MaxSize {
		return nil, invalid("file too large, over %d bytes", MaxSize)
	}
	if err := checkStructure(raw); err != nil {
		return nil, err
	}
	var f file
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, invalid("%v", err)
	}
	p, err := f.build()
	if err != nil {
		return nil, err
	}
	p.fingerprint = fingerprint(raw)
	return p, nil
}

// checkStructure rejects what the struct decoder would take quietly:
// several documents, empty values, anchors, aliases and merge keys. The
// file has to mean exactly what a human reads in it.
func checkStructure(raw []byte) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	err := dec.Decode(&doc)
	switch {
	case errors.Is(err, io.EOF):
		return invalid("file is empty")
	case err != nil:
		return invalid("%v", err)
	case len(doc.Content) == 0:
		return invalid("file is empty")
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return invalid("multiple yaml documents, want one")
	}
	return walk(&doc)
}

func walk(n *yaml.Node) error {
	switch {
	case n.Kind == yaml.AliasNode || n.Anchor != "":
		return invalid("line %d: anchors and aliases are not allowed", n.Line)
	case n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null":
		return invalid("line %d: empty value, remove the field instead", n.Line)
	case n.Kind == yaml.ScalarNode && n.ShortTag() == "!!merge":
		return invalid("line %d: merge keys are not allowed", n.Line)
	}
	for _, c := range n.Content {
		if err := walk(c); err != nil {
			return err
		}
	}
	return nil
}

func (f file) build() (*Policy, error) {
	switch {
	case f.Version != 1:
		return nil, invalid("version must be 1")
	case f.Project == "":
		return nil, invalid("project is required")
	case f.Secrets == nil && f.Network == nil && f.Import == nil:
		return nil, invalid("no secrets, network or import defined")
	case f.Secrets != nil && len(f.Secrets) == 0:
		return nil, invalid("secrets: empty section, remove it")
	case f.Network != nil && f.Network.Default == nil && f.Network.Allow == nil:
		return nil, invalid("network: empty section, remove it")
	}
	p := &Policy{
		project: f.Project,
		secrets: make(map[secret.Ref]entry, len(f.Secrets)),
		network: network{def: DefaultDeny},
	}
	if f.Network != nil {
		n, err := f.Network.build()
		if err != nil {
			return nil, invalid("network.%v", err)
		}
		p.network = n
	}
	imports, err := buildImports(f.Project, f.Import)
	if err != nil {
		return nil, err
	}
	p.imports = imports
	// Sorted so the first error reported does not depend on map order.
	for _, key := range slices.Sorted(maps.Keys(f.Secrets)) {
		ref, err := secret.ParseRef(key)
		if err != nil {
			return nil, invalid("secrets: %v", err)
		}
		// Every ref is valid, so this also proves the project name valid.
		if ref.Project != f.Project {
			return nil, invalid("secrets.%s: this file only grants secrets of project %s", ref, f.Project)
		}
		e, err := f.Secrets[key].build()
		if err != nil {
			return nil, invalid("secrets.%s.%v", ref, err)
		}
		p.secrets[ref] = e
	}
	return p, nil
}

func (s secretSpec) build() (entry, error) {
	if len(s.Allow) == 0 {
		return entry{}, errors.New("allow: at least one rule is required")
	}
	e := entry{approval: ApprovalSession}
	if s.Approval != nil {
		switch a := Approval(*s.Approval); a {
		case ApprovalSession, ApprovalAlways:
			e.approval = a
		default:
			return entry{}, errors.New("approval: want session or always")
		}
	}
	for i, rs := range s.Allow {
		r, err := rs.build()
		if err != nil {
			return entry{}, fmt.Errorf("allow[%d].%w", i, err)
		}
		e.rules = append(e.rules, r)
	}
	return e, nil
}

func (rs ruleSpec) build() (Rule, error) {
	var r Rule
	var err error
	if r.Host, err = normalizeHost(rs.Host); err != nil {
		return Rule{}, fmt.Errorf("host: %w", err)
	}
	if r.Methods, err = rs.Method.build(); err != nil {
		return Rule{}, err
	}
	if r.Path, err = buildPattern(rs.Path); err != nil {
		return Rule{}, err
	}
	if r.In, err = ParseLocation(rs.In); err != nil {
		return Rule{}, fmt.Errorf("in: %w", err)
	}
	return r, nil
}

func (m methodList) build() ([]string, error) {
	if m != nil && len(m) == 0 {
		return nil, errors.New("method: empty list, remove the field to allow any method")
	}
	var out []string
	for _, s := range m {
		// Checked before ToUpper, which maps some non-ASCII runes to ASCII.
		if len(s) == 0 || len(s) > maxMethodLen || strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") != "" {
			return nil, errors.New("method: want an HTTP method like GET or POST")
		}
		out = append(out, strings.ToUpper(s))
	}
	return out, nil
}

// buildPattern validates an optional rule path; nil means any path.
func buildPattern(p *string) (string, error) {
	if p == nil {
		return "", nil
	}
	if err := checkPattern(*p); err != nil {
		return "", fmt.Errorf("path: %w", err)
	}
	return *p, nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalidPolicy}, args...)...)
}
