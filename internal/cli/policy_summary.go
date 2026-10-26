package cli

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/provider"
	"github.com/matiasvagli/bitgote/internal/tty"
)

// summary is what the human reads before sealing the policy. It is built
// from the parsed policy, so it shows what the proxy will enforce. It is
// deterministic and every text that comes from the file goes through
// tty.Clean.
func summary(p *policy.Policy) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Proyecto: %s\n", tty.Clean(p.Project()))
	fmt.Fprintf(&b, "Huella: %s\n", tty.Clean(p.Fingerprint()))

	for _, ref := range p.Refs() {
		rules, approval, ok := p.Rules(ref)
		if !ok {
			continue
		}
		fmt.Fprintf(&b, "\nSecreto: %s\n", tty.Clean(ref.String()))
		fmt.Fprintf(&b, "  aprobación: %s\n", tty.Clean(string(approval)))
		for _, r := range rules {
			fmt.Fprintf(&b, "  - host=%s método=%s ruta=%s en=%s\n",
				tty.Clean(r.Host), methodsText(r.Methods), pathText(r.Path), tty.Clean(r.In.String()))
		}
	}

	fmt.Fprintf(&b, "\nRed: por defecto %s\n", tty.Clean(string(p.NetworkDefault())))
	for _, r := range p.NetworkRules() {
		if r.HostOnly() {
			fmt.Fprintf(&b, "  - host=%s todo el host (sin abrir el TLS)\n", tty.Clean(r.Host))
			continue
		}
		fmt.Fprintf(&b, "  - host=%s método=%s ruta=%s\n",
			tty.Clean(r.Host), methodsText(r.Methods), pathText(r.Path))
	}
	for _, i := range p.Imports() {
		importSummary(&b, i)
	}
	b.WriteString("\n")
	return b.String()
}

// importSummary shows one import: where from, with which token and where
// the variables are stored.
func importSummary(b *strings.Builder, i policy.Import) {
	fmt.Fprintf(b, "\nImport: %s\n", tty.Clean(i.Name))
	fmt.Fprintf(b, "  proveedor=%s proyecto=%s", tty.Clean(i.Provider), tty.Clean(i.Project))
	for _, f := range []struct{ name, v string }{
		{"entorno", i.Environment}, {"servicio", i.Service}, {"equipo", i.Team}, {"target", i.Target},
	} {
		if f.v != "" {
			fmt.Fprintf(b, " %s=%s", f.name, tty.Clean(f.v))
		}
	}
	fmt.Fprintf(b, "\n  token=%s, enviado a %s\n", tty.Clean(i.Token.String()), providerHost(i.Provider))
	fmt.Fprintf(b, "  guarda en %s/%s/\n", tty.Clean(i.Token.Project), tty.Clean(i.Into))
	for _, from := range slices.Sorted(maps.Keys(i.Rename)) {
		fmt.Fprintf(b, "  renombra %s -> %s\n", tty.Clean(from), tty.Clean(i.Rename[from]))
	}
}

// providerHost is where the import sends its token.
func providerHost(p string) string {
	switch p {
	case policy.ProviderRailway:
		return provider.Railway{}.Host()
	case policy.ProviderVercel:
		return provider.Vercel{}.Host()
	}
	return "?"
}

func methodsText(methods []string) string {
	if len(methods) == 0 {
		return "cualquiera"
	}
	clean := make([]string, len(methods))
	for i, m := range methods {
		clean[i] = tty.Clean(m)
	}
	return strings.Join(clean, ",")
}

func pathText(path string) string {
	if path == "" {
		return "cualquiera"
	}
	return tty.Clean(path)
}
