package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
)

const vercelHost = "api.vercel.com"

// Vercel reads the variables of a project for one target: production,
// preview or development. Variables of a git branch or of a custom
// environment are left out.
type Vercel struct {
	Project string
	Team    string // empty for a personal account
	Target  string
}

func (Vercel) Host() string { return vercelHost }

func (Vercel) Auth() Auth { return Auth{Header: "Authorization", Prefix: "Bearer "} }

type vercelEnv struct {
	Key       string     `json:"key"`
	Value     *string    `json:"value"`
	Type      string     `json:"type"`
	Target    targetList `json:"target"`
	Decrypted bool       `json:"decrypted"`
	GitBranch string     `json:"gitBranch"`
}

// targetList accepts "target": "production" as well as a list.
type targetList []string

func (l *targetList) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*l = targetList{one}
		return nil
	}
	var list []string
	if err := json.Unmarshal(b, &list); err != nil {
		return errors.New("target: want a string or a list of strings")
	}
	*l = list
	return nil
}

func (s Vercel) fetch(ctx context.Context, do Doer) ([]field, error) {
	q := url.Values{"decrypt": {"true"}}
	if s.Team != "" {
		q.Set("teamId", s.Team)
	}
	u := url.URL{
		Scheme:   "https",
		Host:     vercelHost,
		Path:     "/v10/projects/" + s.Project + "/env",
		RawQuery: q.Encode(),
	}
	r, err := newRequest(ctx, "GET", u.String(), nil)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Envs       *[]vercelEnv `json:"envs"`
		Pagination *struct {
			Next json.RawMessage `json:"next"`
		} `json:"pagination"`
		Hidden int `json:"hiddenProductionEnvCount"`
	}
	if err := readJSON(do, r, &resp); err != nil {
		return nil, err
	}
	switch {
	case resp.Envs == nil:
		return nil, fmt.Errorf("%w: no list of variables", ErrBadResponse)
	// The page parameter is not documented: rather than guess it, an
	// import that does not fit in one page fails.
	case resp.Pagination != nil && resp.Pagination.Next != nil && string(resp.Pagination.Next) != "null":
		return nil, ErrPaginated
	// Variables the token cannot see could not be redacted.
	case resp.Hidden > 0 && s.Target == "production":
		return nil, fmt.Errorf("%w: %d production variables", ErrHidden, resp.Hidden)
	}
	var out []field
	for _, env := range *resp.Envs {
		if f, keep := s.field(env); keep {
			out = append(out, f)
		}
	}
	return out, nil
}

// field reads one variable, and says whether it belongs to the import.
func (s Vercel) field(env vercelEnv) (field, bool) {
	if env.GitBranch != "" || !slices.Contains(env.Target, s.Target) {
		return field{}, false
	}
	switch env.Type {
	case "system":
		return field{}, false
	case "sensitive", "secret":
		return field{name: env.Key, state: Unreadable}, true
	case "encrypted":
		if !env.Decrypted {
			return field{name: env.Key, state: Unreadable}, true
		}
	case "plain":
	default:
		f := field{name: env.Key, err: fmt.Errorf("%w: unknown type", ErrBadResponse)}
		if env.Value != nil {
			f.value = *env.Value // still checked against the names
		}
		return f, true
	}
	if env.Value == nil {
		return field{name: env.Key, err: fmt.Errorf("%w: no value", ErrBadResponse)}, true
	}
	return field{name: env.Key, state: Readable, value: *env.Value}, true
}
