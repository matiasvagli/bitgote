package secret

import (
	"errors"
	"strings"
	"testing"
)

func TestParseRef(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    Ref
		wantErr bool
	}{
		{name: "valid", in: "sistemazona/prod/DATABASE_URL", want: Ref{"sistemazona", "prod", "DATABASE_URL"}},
		{name: "dashes and digits", in: "zona-2/staging_eu/api_key2", want: Ref{"zona-2", "staging_eu", "api_key2"}},
		{name: "name starting with underscore", in: "p/e/_X", want: Ref{"p", "e", "_X"}},
		{name: "empty", in: "", wantErr: true},
		{name: "two parts", in: "sistemazona/DATABASE_URL", wantErr: true},
		{name: "four parts", in: "a/b/c/D", wantErr: true},
		{name: "empty project", in: "/prod/X", wantErr: true},
		{name: "empty env", in: "p//X", wantErr: true},
		{name: "empty name", in: "p/e/", wantErr: true},
		{name: "uppercase project", in: "Zona/prod/X", wantErr: true},
		{name: "project starting with dash", in: "-zona/prod/X", wantErr: true},
		{name: "name starting with digit", in: "p/e/1X", wantErr: true},
		{name: "name with dash", in: "p/e/API-KEY", wantErr: true},
		{name: "space", in: "p/e/X Y", wantErr: true},
		{name: "braces", in: "p/e/X}}", wantErr: true},
		{name: "dot dot", in: "../e/X", wantErr: true},
		{name: "project too long", in: strings.Repeat("a", 64) + "/e/X", wantErr: true},
		{name: "name too long", in: "p/e/" + strings.Repeat("X", 129), wantErr: true},
		{name: "huge input", in: strings.Repeat("x", 10000), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseRef(tt.in)
			if tt.wantErr {
				if !errors.Is(err, ErrInvalidRef) {
					t.Fatalf("ParseRef(%q) error = %v, want ErrInvalidRef", tt.in, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseRef(%q) unexpected error: %v", tt.in, err)
			}
			if got != tt.want {
				t.Fatalf("ParseRef(%q) = %+v, want %+v", tt.in, got, tt.want)
			}
			if got.String() != tt.in {
				t.Fatalf("String() = %q, want %q", got.String(), tt.in)
			}
		})
	}
}

func TestParseRefDoesNotEchoHugeInput(t *testing.T) {
	in := strings.Repeat("x", 10000)
	_, err := ParseRef(in)
	if err == nil || len(err.Error()) > 300 {
		t.Fatalf("error should be short, got %d bytes", len(err.Error()))
	}
}

func TestValidateProject(t *testing.T) {
	for _, p := range []string{"sistemazona", "zona-2", "a_b", "0"} {
		if err := ValidateProject(p); err != nil {
			t.Errorf("ValidateProject(%q) unexpected error: %v", p, err)
		}
	}
	for _, p := range []string{"", "Zona", "-zona", "a/b", "a b", strings.Repeat("a", 64)} {
		err := ValidateProject(p)
		if !errors.Is(err, ErrInvalidRef) {
			t.Errorf("ValidateProject(%q) error = %v, want ErrInvalidRef", p, err)
		}
		if p != "" && err != nil && strings.Contains(err.Error(), p) {
			t.Errorf("error echoes the input: %v", err)
		}
	}
}

func TestValidateName(t *testing.T) {
	for _, n := range []string{"DATABASE_URL", "_X", "a1", strings.Repeat("A", 128)} {
		if err := ValidateName(n); err != nil {
			t.Errorf("ValidateName(%q) unexpected error: %v", n, err)
		}
	}
	for _, n := range []string{"", "1A", "db-url", "A.B", "A B", "Ñ", strings.Repeat("A", 129)} {
		err := ValidateName(n)
		if !errors.Is(err, ErrInvalidRef) {
			t.Errorf("ValidateName(%q) error = %v, want ErrInvalidRef", n, err)
		}
		if n != "" && err != nil && strings.Contains(err.Error(), n) {
			t.Errorf("error echoes the input: %v", err)
		}
	}
}
