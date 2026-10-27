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

func (s Railway) fetch(ctx context.Context, do Doer) ([]field, error) {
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
	fields, err := stringMap(data.Variables)
	if err != nil {
		return nil, err
	}
	for i, f := range fields {
		if strings.HasPrefix(f.name, railwaySystem) {
			fields[i].state = System
		}
	}
	return fields, nil
}

// stringMap reads a JSON object of strings. Unlike a Go map it keeps a
// repeated key, for Fetch to reject before any variable is dropped.
func stringMap(raw json.RawMessage) ([]field, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, fmt.Errorf("%w: variables are not an object", ErrBadResponse)
	}
	var out []field
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: invalid variables", ErrBadResponse)
		}
		name := t.(string) // object keys are always strings
		var v any
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("%w: invalid variables", ErrBadResponse)
		}
		value, ok := v.(string)
		f := field{name: name, state: Readable, value: value}
		if !ok {
			f.err = fmt.Errorf("%w: not a string", ErrBadResponse)
		}
		out = append(out, f)
	}
	return out, nil
}
