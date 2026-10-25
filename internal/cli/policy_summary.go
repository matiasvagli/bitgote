package cli

import (
	"fmt"
	"strings"

	"github.com/matiasvagli/bitgote/internal/policy"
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
	b.WriteString("\n")
	return b.String()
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
