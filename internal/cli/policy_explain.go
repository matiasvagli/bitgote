package cli

import (
	"flag"
	"fmt"
	"strings"

	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/secret"
	"github.com/matiasvagli/bitgote/internal/tty"
)

func init() {
	commands = append(commands, command{
		name: "policy explain", args: "[--policy archivo] --host HOST --method MÉTODO --path RUTA [--ref REF --in LUGAR]",
		help: "explica un pedido hipotético sin enviarlo ni abrir la bóveda", run: runPolicyExplain,
	})
}

func runPolicyExplain(a *app, args []string) error {
	var host, method, path, refText, location string
	file := policyFile
	if _, err := parseFlags("policy explain", args, 0, 0, func(fs *flag.FlagSet) {
		fs.StringVar(&file, "policy", policyFile, "")
		fs.StringVar(&host, "host", "", "")
		fs.StringVar(&method, "method", "", "")
		fs.StringVar(&path, "path", "", "")
		fs.StringVar(&refText, "ref", "", "")
		fs.StringVar(&location, "in", "", "")
	}); err != nil {
		return err
	}
	if host == "" || path == "" || method == "" || len(method) > 20 || strings.Trim(method, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return fmt.Errorf("%w: host, uppercase method and path are required", ErrUsage)
	}
	if (refText == "") != (location == "") {
		return fmt.Errorf("%w: ref and in must be provided together", ErrUsage)
	}
	if len(path) > 2048 || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?\r\n") || strings.Contains(path, "{{bitgote:") {
		return fmt.Errorf("%w: path must be an absolute request path without query or secret references", ErrUsage)
	}
	var ref secret.Ref
	var in policy.Location
	if refText != "" {
		var err error
		if ref, err = secret.ParseRef(refText); err != nil {
			return fmt.Errorf("%w: %w", ErrUsage, err)
		}
		if in, err = policy.ParseLocation(location); err != nil {
			return fmt.Errorf("%w: %w", ErrUsage, err)
		}
	}
	p, err := readPolicy(file)
	if err != nil {
		return err
	}
	normalized, route, routeErr := p.Route(host)
	if normalized == "bitgote.invalid" {
		return fmt.Errorf("%w: import requests are not supported by policy explain", ErrUsage)
	}
	fmt.Fprintf(a.stdout, "Política: %s (huella %s)\nPedido hipotético: %s %s%s\n",
		tty.Clean(file), p.Fingerprint(), tty.Clean(method), tty.Clean(host), tty.Clean(path))
	fmt.Fprintln(a.stdout, "No se verificaron el sello, la existencia del secreto, DNS, TLS ni el aislamiento.")
	fmt.Fprintln(a.stdout, "No se envió ningún pedido ni se abrió la bóveda.")
	deny := func(err error) error {
		fmt.Fprintf(a.stdout, "DENEGADO por la política: %s\n", tty.Clean(message(err)))
		return ExitError{Code: exitErr}
	}
	if routeErr != nil {
		return deny(routeErr)
	}
	fmt.Fprintf(a.stdout, "Conexión: %s (%s).\n", tty.Clean(normalized), route)
	if refText != "" {
		u := policy.Use{Host: host, Method: method, Path: path, In: in}
		approval, err := p.Authorize(ref, u)
		if err != nil {
			if rules, _, ok := p.Rules(ref); ok {
				fmt.Fprintln(a.stdout, "Reglas configuradas para el secreto:")
				for _, r := range rules {
					printExplainRule(a, r)
				}
			}
			return deny(err)
		}
		rules, err := p.MatchingRules(ref, u)
		if err != nil {
			return deny(err)
		}
		fmt.Fprintf(a.stdout, "PERMITIDO por la política. Aprobación: %s; todavía hace falta autorización humana.\n", approval)
		for _, r := range rules {
			printExplainRule(a, r)
		}
		return nil
	}
	switch route {
	case policy.RouteTunnel:
		fmt.Fprintln(a.stdout, "PERMITIDO por la política de conexión; método y ruta no se inspeccionan en el túnel.")
	case policy.RouteAsk:
		fmt.Fprintln(a.stdout, "PREGUNTAR al humano antes de conectar; método y ruta no se inspeccionan si autoriza el túnel.")
	case policy.RouteIntercept:
		if err := p.AllowRequest(host, method, path); err != nil {
			return deny(err)
		}
		fmt.Fprintln(a.stdout, "PERMITIDO por network.allow para este método y ruta.")
	}
	return nil
}

func printExplainRule(a *app, r policy.Rule) {
	fmt.Fprintf(a.stdout, "Regla: host=%s método=%s ruta=%s en=%s\n",
		tty.Clean(r.Host), methodsText(r.Methods), pathText(r.Path), tty.Clean(r.In.String()))
}
