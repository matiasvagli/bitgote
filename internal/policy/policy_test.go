package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/secret"
)

var (
	tokenRef = secret.Ref{Project: "sistemazona", Env: "prod", Name: "VERCEL_TOKEN"}
	urlRef   = secret.Ref{Project: "sistemazona", Env: "prod", Name: "API_URL"}
	authHdr  = Location{Kind: InHeader, Header: "Authorization"}
	body     = Location{Kind: InBody}
)

const envPath = "/v10/projects/sistemazona-web/env"

func TestAuthorize(t *testing.T) {
	p := mustParse(t, examplePolicy)
	tests := []struct {
		name    string
		ref     secret.Ref
		use     Use
		want    Approval
		wantErr error
	}{
		{name: "token in its header", ref: tokenRef, use: Use{"api.vercel.com", "GET", "/v9/projects", authHdr}, want: ApprovalSession},
		{name: "host case and default port", ref: tokenRef, use: Use{"API.Vercel.com:443", "GET", "/", authHdr}, want: ApprovalSession},
		{name: "header name case", ref: tokenRef, use: Use{"api.vercel.com", "GET", "/", Location{InHeader, "authorization"}}, want: ApprovalSession},
		{name: "other port", ref: tokenRef, use: Use{"api.vercel.com:8443", "GET", "/", authHdr}, wantErr: ErrNotAllowed},
		{name: "lookalike host", ref: tokenRef, use: Use{"api.vercel.com.evil.com", "GET", "/", authHdr}, wantErr: ErrNotAllowed},
		{name: "other host", ref: tokenRef, use: Use{"evil.com", "GET", "/", authHdr}, wantErr: ErrNotAllowed},
		{name: "token in body", ref: tokenRef, use: Use{"api.vercel.com", "POST", "/", body}, wantErr: ErrNotAllowed},
		{name: "token in other header", ref: tokenRef, use: Use{"api.vercel.com", "GET", "/", Location{InHeader, "X-Api-Key"}}, wantErr: ErrNotAllowed},
		{name: "url exact prefix", ref: urlRef, use: Use{"api.vercel.com", "POST", envPath, body}, want: ApprovalAlways},
		{name: "url under prefix", ref: urlRef, use: Use{"api.vercel.com", "PATCH", envPath + "/abc123", body}, want: ApprovalAlways},
		{name: "url wrong method", ref: urlRef, use: Use{"api.vercel.com", "GET", envPath, body}, wantErr: ErrNotAllowed},
		{name: "url lowercase method", ref: urlRef, use: Use{"api.vercel.com", "post", envPath, body}, wantErr: ErrNotAllowed},
		{name: "prefix deeper in the path", ref: urlRef, use: Use{"api.vercel.com", "POST", "/other" + envPath, body}, wantErr: ErrNotAllowed},
		{name: "url other project", ref: urlRef, use: Use{"api.vercel.com", "POST", "/v10/projects/other/env", body}, wantErr: ErrNotAllowed},
		{name: "url in header", ref: urlRef, use: Use{"api.vercel.com", "POST", envPath, authHdr}, wantErr: ErrNotAllowed},
		{name: "second rule exact path", ref: urlRef, use: Use{"backboard.railway.app", "POST", "/graphql/v2", body}, want: ApprovalAlways},
		{name: "exact path is not a prefix", ref: urlRef, use: Use{"backboard.railway.app", "POST", "/graphql/v2/x", body}, wantErr: ErrNotAllowed},
		{name: "traversal out of prefix", ref: urlRef, use: Use{"api.vercel.com", "POST", envPath + "/../../other/env", body}, wantErr: ErrSuspiciousPath},
		{name: "encoded traversal", ref: urlRef, use: Use{"api.vercel.com", "POST", envPath + "/%2e%2e/%2E%2E/other/env", body}, wantErr: ErrSuspiciousPath},
		{name: "unknown secret", ref: secret.Ref{Project: "sistemazona", Env: "prod", Name: "NOPE"}, use: Use{"api.vercel.com", "GET", "/", authHdr}, wantErr: ErrUnknownSecret},
		{name: "empty host", ref: tokenRef, use: Use{"", "GET", "/", authHdr}, wantErr: ErrNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := p.Authorize(tt.ref, tt.use)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("error = %v, want %v", err, tt.wantErr)
				}
				if got != "" {
					t.Fatalf("a denied use must not return an approval, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("approval = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSeal(t *testing.T) {
	p := mustParse(t, examplePolicy)
	edited := mustParse(t, examplePolicy+"# un comentario también rompe el sello\n")

	if p.Fingerprint() == edited.Fingerprint() {
		t.Fatal("any change to the file must change the fingerprint")
	}
	if err := p.CheckSeal(""); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("no seal: error = %v, want ErrNotApproved", err)
	}
	if err := edited.CheckSeal(p.Fingerprint()); !errors.Is(err, ErrPolicyChanged) {
		t.Fatalf("stale seal: error = %v, want ErrPolicyChanged", err)
	}
	if err := p.CheckSeal(p.Fingerprint()); err != nil {
		t.Fatalf("valid seal: %v", err)
	}
}

// The request comes from the agent. If errors echoed it, the agent could
// write terminal escapes into the human's approval prompt.
func TestAuthorizeErrorsDoNotEchoRequest(t *testing.T) {
	p := mustParse(t, examplePolicy)
	const mark = "\x1b[2J\x1b[Hbitgote-mark"
	uses := []Use{
		{Host: "api.vercel.com", Method: "GET", Path: "/" + mark, In: authHdr},
		{Host: "api.vercel.com", Method: "GET", Path: "/ok/../" + mark, In: authHdr},
		{Host: mark, Method: "GET", Path: "/", In: authHdr},
		{Host: "api.vercel.com", Method: mark, Path: "/", In: body},
		{Host: "api.vercel.com", Method: "GET", Path: "/", In: Location{InHeader, mark}},
	}
	for _, ref := range []secret.Ref{tokenRef, {Project: "sistemazona", Env: "prod", Name: "NOPE"}} {
		for _, u := range uses {
			_, err := p.Authorize(ref, u)
			if err == nil {
				t.Fatalf("Authorize(%v) allowed a hostile request", u)
			}
			if strings.Contains(err.Error(), "bitgote-mark") || strings.Contains(err.Error(), "\x1b") {
				t.Fatalf("error echoes the request: %q", err)
			}
		}
	}
}
