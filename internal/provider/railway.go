package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

const (
	railwayHost = "backboard.railway.com"
	railwayURL  = "https://" + railwayHost + "/graphql/v2"
)

// railwayQuery is the only query sent. The agent never writes one: with
// aliases or nesting it could shape the response as it liked.
const railwayQuery = `query($projectId: String!, $environmentId: String!, $serviceId: String) {
  variables(projectId: $projectId, environmentId: $environmentId, serviceId: $serviceId)
}`

// Railway reads the variables of one environment: of a service, or the
// shared ones when Service is empty. Values come rendered, references to
// other services already expanded: those are the ones to redact.
type Railway struct {
	Project     string
	Environment string
	Service     string
}

// railwaySystem is the prefix of the variables Railway sets itself:
// domains, IDs, git data. They are not secrets, and redacting them would
// hide words like the project's name everywhere, or refuse the import when
// a name holds one. A prefix, not a list, so a new one needs no change. The
// price: a variable created by hand in Railway as RAILWAY_API_TOKEN would be
// taken as Railway's, neither stored nor redacted.
const railwaySystem = "RAILWAY_"

func (Railway) Host() string { return railwayHost }

// Auth is for a project token, which is scoped to one environment.
func (Railway) Auth() Auth { return Auth{Header: "Project-Access-Token"} }

func (s Railway) fetch(ctx context.Context, do Doer) ([]Entry, error) {
	vars := map[string]string{"projectId": s.Project, "environmentId": s.Environment}
	if s.Service != "" {
		vars["serviceId"] = s.Service
	}
	body, err := json.Marshal(map[string]any{"query": railwayQuery, "variables": vars})
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	r, err := newRequest(ctx, "POST", railwayURL, body)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Data   json.RawMessage `json:"data"`
		Errors json.RawMessage `json:"errors"`
	}
	if err := readJSON(do, r, &resp); err != nil {
		return nil, err
	}
	// Any errors key refuses, even null: it's not the reply we expect.
	switch {
	case resp.Errors != nil:
		return nil, fmt.Errorf("%w: graphql errors", ErrBadResponse)
	case resp.Data == nil:
		return nil, fmt.Errorf("%w: no data", ErrBadResponse)
	}
	var data struct {
		Variables json.RawMessage `json:"variables"`
	}
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		return nil, fmt.Errorf("%w: invalid data", ErrBadResponse)
	}
	entries, err := stringMap(data.Variables)
	if err != nil {
		return nil, err
	}
	for i, e := range entries {
		if strings.HasPrefix(e.Name, railwaySystem) {
			entries[i] = Entry{Name: e.Name, State: System}
		}
	}
	return entries, nil
}

// stringMap reads a JSON object of strings. Unlike a Go map it finds a
// repeated key, and rejects it before any variable is dropped.
func stringMap(raw json.RawMessage) ([]Entry, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, fmt.Errorf("%w: variables are not an object", ErrBadResponse)
	}
	var out []Entry
	seen := make(map[string]bool)
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: invalid variables", ErrBadResponse)
		}
		name := t.(string) // object keys are always strings
		if seen[name] {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateName, quote(name))
		}
		seen[name] = true
		t, err = dec.Token()
		value, ok := t.(string)
		if err != nil || !ok {
			return nil, fmt.Errorf("%w: %s is not a string", ErrBadResponse, quote(name))
		}
		e, err := readable(name, value)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}
