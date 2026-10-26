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

func (s Vercel) fetch(ctx context.Context, do Doer) ([]Entry, error) {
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
	var out []Entry
	for _, env := range *resp.Envs {
		e, keep, err := s.entry(env)
		if err != nil {
			return nil, err
		}
		if keep {
			out = append(out, e)
		}
	}
	return out, nil
}

// entry reads one variable, and says whether it belongs to the import.
func (s Vercel) entry(env vercelEnv) (Entry, bool, error) {
	if env.GitBranch != "" || !slices.Contains(env.Target, s.Target) {
		return Entry{}, false, nil
	}
	switch env.Type {
	case "system":
		return Entry{}, false, nil
	case "sensitive", "secret":
		return Entry{Name: env.Key, State: Unreadable}, true, nil
	case "encrypted":
		if !env.Decrypted {
			return Entry{Name: env.Key, State: Unreadable}, true, nil
		}
	case "plain":
	default:
		return Entry{}, false, fmt.Errorf("%w: %s: unknown type", ErrBadResponse, quote(env.Key))
	}
	if env.Value == nil {
		return Entry{}, false, fmt.Errorf("%w: %s: no value", ErrBadResponse, quote(env.Key))
	}
	e, err := readable(env.Key, *env.Value)
	return e, err == nil, err
}
