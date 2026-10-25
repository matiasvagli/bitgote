package cli

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/matiasvagli/bitgote/internal/secret"
	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

// policyTemplate is the bitgote.yaml init writes; %s is the project. It has
// no secrets section: Parse refuses an empty one.
const policyTemplate = `# Política de BitGoTe de este proyecto. Lo que no está acá está prohibido.
# Cualquier cambio, aunque sea un comentario, rompe el sello: el proxy no
# arranca hasta que corras ` + "`bitgote policy approve`" + `.

version: 1
project: %s

# Para usar un secreto, agregá una sección ` + "`secrets:`" + ` con sus reglas de "allow".
# Ejemplo completo: bitgote.example.yaml en el repo de BitGoTe.

network:
  # deny rechaza todo host que no esté listado; ask te pregunta en la terminal.
  default: deny
  allow:
    # El propio agente necesita llegar a su LLM: sin esto no puede ni arrancar.
    - host: api.anthropic.com
    - host: api.openai.com
`

func init() {
	commands = append(commands, command{
		name: "init", args: "[--project NOMBRE]", help: "crea la bóveda y una plantilla de bitgote.yaml",
		run: runInit,
	})
}

func runInit(a *app, args []string) error {
	var project string
	if _, err := parseFlags("init", args, 0, 0, func(fs *flag.FlagSet) {
		fs.StringVar(&project, "project", "", "project name")
	}); err != nil {
		return err
	}
	if project == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return fmt.Errorf("current directory: %w", err)
		}
		project = strings.ToLower(filepath.Base(cwd))
	}
	if err := secret.ValidateProject(project); err != nil {
		return fmt.Errorf("invalid project name, use --project: %w", err)
	}

	path, err := vault.DefaultPath()
	if err != nil {
		return fmt.Errorf("vault path: %w", err)
	}
	// Refuse before asking for a passphrase nobody will use.
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s: %w", path, vault.ErrExists)
	}

	err = a.withTerminal(func(t terminal) error {
		pass, err := newPassphrase(t)
		if err != nil {
			return err
		}
		defer clear(pass)
		v, err := vault.Create(path, pass)
		if err != nil {
			return fmt.Errorf("create vault: %w", err)
		}
		return v.Close()
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Bóveda creada en %s.\n", tty.Clean(path))

	written, err := writePolicyTemplate(project)
	if err != nil {
		return err
	}
	if written {
		fmt.Fprintf(a.stdout, "Escribí %s con la política inicial.\n", policyFile)
	} else {
		fmt.Fprintf(a.stdout, "%s ya existe; no lo toqué.\n", policyFile)
	}
	fmt.Fprintln(a.stdout, "Siguiente paso: cargá secretos con bitgote secret set <proyecto>/<entorno>/<NOMBRE> y aprobá la política con bitgote policy approve.")
	return nil
}

// writePolicyTemplate creates bitgote.yaml in the current directory. It never
// overwrites or follows anything: a regular file already there is left alone
// (false, nil); a link or any other kind of file is an error.
func writePolicyTemplate(project string) (bool, error) {
	f, err := os.OpenFile(policyFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
	if errors.Is(err, fs.ErrExist) {
		fi, serr := os.Lstat(policyFile)
		if serr != nil {
			return false, fmt.Errorf("check %s: %w", policyFile, serr)
		}
		if !fi.Mode().IsRegular() {
			return false, fmt.Errorf("%s: %w", policyFile, ErrPolicyFile)
		}
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("write %s: %w", policyFile, err)
	}
	// The umask must not decide the mode.
	err = f.Chmod(0o644)
	if err == nil {
		_, err = fmt.Fprintf(f, policyTemplate, project)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		// Don't leave half a policy behind to block the next init.
		os.Remove(policyFile)
		return false, fmt.Errorf("write %s: %w", policyFile, err)
	}
	return true, nil
}
