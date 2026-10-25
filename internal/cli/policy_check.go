package cli

import (
	"flag"
	"fmt"

	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

func init() {
	commands = append(commands, command{
		name: "policy check", args: "[--seal] [archivo]", help: "valida bitgote.yaml; con --seal dice si está aprobado",
		run: runPolicyCheck,
	})
}

func runPolicyCheck(a *app, args []string) error {
	var checkSeal bool
	rest, err := parseFlags("policy check", args, 0, 1, func(fs *flag.FlagSet) {
		fs.BoolVar(&checkSeal, "seal", false, "")
	})
	if err != nil {
		return err
	}
	path := policyFile
	if len(rest) == 1 {
		path = rest[0]
	}
	p, err := readPolicy(path)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "%s es válido: proyecto %s, %d secretos, %d reglas de red.\n",
		tty.Clean(path), tty.Clean(p.Project()), len(p.Refs()), len(p.NetworkRules()))
	if !checkSeal {
		return nil
	}

	vaultPath, err := vault.DefaultPath()
	if err != nil {
		return err
	}
	var seal string
	err = a.withTerminal(func(t terminal) error {
		v, err := unlock(t, vaultPath)
		if err != nil {
			return err
		}
		defer v.Close()
		seal, err = v.Seal(p.Project())
		if err != nil {
			return fmt.Errorf("read seal: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := p.CheckSeal(seal); err != nil {
		return err
	}
	fmt.Fprintln(a.stdout, "La política está aprobada.")
	return nil
}
