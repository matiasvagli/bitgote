package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/matiasvagli/bitgote/internal/policy"
)

func TestSummaryExample(t *testing.T) {
	raw, err := os.ReadFile("../../bitgote.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	got := summary(p)

	tests := []struct {
		name string
		want string
	}{
		{"project", "Proyecto: sistemazona\n"},
		{"fingerprint", "Huella: " + p.Fingerprint() + "\n"},
		{"ref token", "sistemazona/prod/VERCEL_TOKEN"},
		{"ref url", "sistemazona/prod/API_URL"},
		{"default approval", "aprobación: session"},
		{"always approval", "aprobación: always"},
		{"host only rule", "host=api.vercel.com método=cualquiera ruta=cualquiera en=header:Authorization"},
		{"methods", "método=POST,PATCH ruta=/v10/projects/sistemazona-web/env* en=body"},
		{"railway", "host=backboard.railway.app método=POST ruta=/graphql/v2 en=body"},
		{"network default", "Red: por defecto deny"},
		{"tunnel", "host=github.com todo el host (sin abrir el TLS)"},
		{"inspected", "host=api.github.com método=GET ruta=/repos/*\n"},
		{"local", "host=127.0.0.1:8080 todo el host (sin abrir el TLS)"},
		{"import", "\nImport: vercel-web\n  proveedor=vercel proyecto=sistemazona-web target=production\n" +
			"  token=sistemazona/prod/VERCEL_TOKEN, enviado a api.vercel.com\n  guarda en sistemazona/prod-web/\n  renombra db-url -> DB_URL\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(got, tt.want) {
				t.Errorf("summary lacks %q:\n%s", tt.want, got)
			}
		})
	}
	if again := summary(p); again != got {
		t.Error("summary is not deterministic")
	}
	// Refs come sorted: API_URL before VERCEL_TOKEN.
	if strings.Index(got, "prod/API_URL") > strings.Index(got, "prod/VERCEL_TOKEN") {
		t.Error("references not sorted")
	}
}

func TestSummaryRailwayImport(t *testing.T) {
	src := "version: 1\nproject: zona\nimport:\n  api:\n    provider: railway\n    token: zona/prod/RW\n" +
		"    project: p1\n    environment: e1\n    service: s1\n    into: prod-api\n"
	p, err := policy.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	want := "  proveedor=railway proyecto=p1 entorno=e1 servicio=s1\n  token=zona/prod/RW, enviado a backboard.railway.com\n"
	if got := summary(p); !strings.Contains(got, want) {
		t.Errorf("summary lacks %q:\n%s", want, got)
	}
}

// The policy does not let a control character into a host, path or header
// name (Parse rejects it), so the summary cannot be fed one through a real
// policy. This checks that Parse keeps closing that door.
func TestSummaryControlCharsRejectedByParse(t *testing.T) {
	src := "version: 1\nproject: zona\nnetwork:\n  default: deny\n  allow:\n    - host: a.example.com\n      path: \"/x\\e[31m\"\n"
	if _, err := policy.Parse([]byte(src)); err == nil {
		t.Fatal("policy with an escape in the path was accepted")
	}
}
