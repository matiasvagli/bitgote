package cli

import (
	"fmt"
	"text/tabwriter"

	"github.com/matiasvagli/bitgote/internal/secret"
	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

func init() {
	commands = append(commands, command{
		name: "secret ls", args: "[proyecto]", help: "lista referencias y fechas, nunca valores",
		run: runSecretLs,
	})
}

const lsTimeFormat = "2006-01-02 15:04"

func runSecretLs(a *app, args []string) error {
	rest, err := parseFlags("secret ls", args, 0, 1, nil)
	if err != nil {
		return err
	}
	var project string
	if len(rest) == 1 {
		project = rest[0]
		if err := secret.ValidateProject(project); err != nil {
			return err
		}
	}
	path, err := vault.DefaultPath()
	if err != nil {
		return err
	}
	var infos []vault.Info
	err = a.withTerminal(func(t terminal) error {
		v, err := unlock(t, path)
		if err != nil {
			return err
		}
		defer v.Close()
		infos, err = v.List(project)
		return err
	})
	if err != nil {
		return err
	}
	if len(infos) == 0 {
		if project == "" {
			fmt.Fprintln(a.stdout, "No hay secretos.")
		} else {
			fmt.Fprintf(a.stdout, "No hay secretos en %s.\n", tty.Clean(project))
		}
		return nil
	}
	w := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "REFERENCIA\tORIGEN\tCREADO\tACTUALIZADO\tANTERIOR")
	for _, i := range infos {
		previous := "no"
		if i.HasPrevious {
			previous = "sí"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			tty.Clean(i.Ref.String()), tty.Clean(string(i.Origin)),
			i.CreatedAt.UTC().Format(lsTimeFormat), i.UpdatedAt.UTC().Format(lsTimeFormat), previous)
	}
	if err := w.Flush(); err != nil {
		return fmt.Errorf("write list: %w", err)
	}
	return nil
}
