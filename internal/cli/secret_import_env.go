package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/matiasvagli/bitgote/internal/dotenv"
	"github.com/matiasvagli/bitgote/internal/secret"
	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

func init() {
	commands = append(commands, command{
		name: "secret import-env", args: "[--except NOMBRE]... <archivo> <proyecto>/<entorno>",
		help: "guarda las variables de un .env sin pisar las que ya están; nunca muestra los valores",
		run:  runSecretImportEnv,
	})
}

// runSecretImportEnv reads and checks the whole file before the passphrase,
// and notes it before saving: run then refuses to start while the agent can
// read it.
func runSecretImportEnv(a *app, args []string) error {
	var except nameList
	rest, err := parseFlags("secret import-env", args, 2, 2, func(fs *flag.FlagSet) {
		fs.Var(&except, "except", "variable que no se importa (se puede repetir)")
	})
	if err != nil {
		return err
	}
	scope, err := parseScope(rest[1])
	if err != nil {
		return err
	}
	path, err := vault.DefaultPath()
	if err != nil {
		return err
	}
	list, err := envFilesPath()
	if err != nil {
		return err
	}
	// Before the passphrase, and again before saving: a proxy may have
	// opened while the human typed.
	if err := checkCanSave(); err != nil {
		return err
	}
	// A broken or full list would only stop the import after the passphrase.
	noted, err := readEnvFiles(list)
	if err != nil {
		return err
	}

	buf := make([]byte, dotenv.MaxFileLen+1)
	defer clear(buf)
	file, n, err := readEnvFile(rest[0], buf)
	if err != nil {
		return err
	}
	if _, err := withEnvFile(noted, file); err != nil {
		return err
	}
	entries, skipped, err := dotenv.Parse(buf[:n])
	if err != nil {
		return fmt.Errorf("parse %s: %w", file, err)
	}
	entries, err = without(entries, except)
	if err != nil {
		return err
	}
	var ss []secret.Secret
	var names, short []string
	for _, e := range entries {
		if e.Value.IsZero() {
			short = append(short, e.Name)
			continue
		}
		ref := scope
		ref.Name = e.Name
		s, err := secret.New(ref, e.Value, secret.OriginFile, a.now())
		if err != nil {
			return fmt.Errorf("new %s: %w", ref, err)
		}
		ss = append(ss, s)
		names = append(names, e.Name)
	}
	if len(ss) == 0 {
		if len(skipped) > 0 {
			fmt.Fprintln(a.stderr, tty.Clean(leftOut(skipped)))
		}
		return fmt.Errorf("%w: %s", ErrNothingToImport, file)
	}

	var kept []secret.Ref
	err = a.withTerminal(func(t terminal) error {
		v, err := unlock(t, path)
		if err != nil {
			return err
		}
		defer v.Close()
		// The question names the variables, also those not stored: a name
		// that holds a value of the vault must not get there.
		if err := v.CheckNew(ss, slices.Concat(short, except)...); err != nil {
			return err
		}
		ok, err := t.Confirm(importQuestion(file, scope, names, short, except, skipped))
		if err != nil {
			return err
		}
		if !ok {
			return ErrNotConfirmed
		}
		// Noted first: a noted file whose values were never saved only
		// makes run check one more file, while values saved from a file
		// run doesn't check could reach the agent through it.
		if err := addEnvFile(list, file); err != nil {
			return err
		}
		return withProxyClosed(func() error {
			kept, err = v.AddNew(ss)
			return err
		})
	})
	if err != nil {
		return err
	}
	printImport(a.stdout, file, ss, kept, short, except, skipped)
	return nil
}

// parseScope reads "project/env": a ref without its NAME, checked with the
// ref's own rules through a placeholder name.
func parseScope(s string) (secret.Ref, error) {
	project, env, ok := strings.Cut(s, "/")
	if !ok {
		return secret.Ref{}, fmt.Errorf("%w: no env", ErrBadScope)
	}
	if err := (secret.Ref{Project: project, Env: env, Name: "X"}).Validate(); err != nil {
		return secret.Ref{}, fmt.Errorf("%w: %w", ErrBadScope, err)
	}
	return secret.Ref{Project: project, Env: env}, nil
}

// readEnvFile resolves path to the file itself, the one run will check, and
// reads it into buf. A file longer than buf fills it: the caller sizes buf
// one byte over the limit, so Parse refuses it.
func readEnvFile(path string, buf []byte) (file string, n int, err error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", 0, fmt.Errorf("env file path: %w", err)
	}
	file, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return "", 0, fmt.Errorf("resolve env file: %w", err)
	}
	if !validEnvFile(file) {
		return "", 0, fmt.Errorf("%w: %q is not an absolute, clean utf-8 path", ErrEnvFilePath, file)
	}
	// O_NOFOLLOW refuses a link put there since EvalSymlinks. O_NONBLOCK
	// keeps a fifo from blocking the open, O_NOCTTY a terminal from becoming
	// bitgote's.
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if errors.Is(err, syscall.ELOOP) {
		return "", 0, fmt.Errorf("%w: %s became a link", ErrNotAnEnvFile, file)
	}
	if err != nil {
		return "", 0, fmt.Errorf("open env file: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", 0, fmt.Errorf("stat %s: %w", file, err)
	}
	if !fi.Mode().IsRegular() {
		return "", 0, fmt.Errorf("%w: %s", ErrNotAnEnvFile, file)
	}
	// One fixed buffer: growing it would leave copies of the values behind.
	n, err = io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", 0, fmt.Errorf("read %s: %w", file, err)
	}
	return file, n, nil
}

// importQuestion names the variables, never their values.
func importQuestion(file string, scope secret.Ref, names, short, except []string, skipped []dotenv.Skip) string {
	q := fmt.Sprintf("¿Importar %s de %s a %s/%s? Las que ya están en la bóveda no se tocan.",
		strings.Join(names, ", "), file, scope.Project, scope.Env)
	if len(short) > 0 {
		q += " No se guardan por cortas: " + strings.Join(short, ", ") + "."
	}
	if len(except) > 0 {
		q += " No se importan por pedido: " + strings.Join(except, ", ") + "."
	}
	if len(skipped) > 0 {
		q += " " + leftOut(skipped)
	}
	return tty.Clean(q)
}

// nameList is a flag of variable names that can be given more than once.
type nameList []string

func (l *nameList) String() string { return strings.Join(*l, ", ") }

func (l *nameList) Set(name string) error {
	if err := secret.ValidateName(name); err != nil {
		return err
	}
	if slices.Contains(*l, name) {
		return fmt.Errorf("%s given twice", name)
	}
	*l = append(*l, name)
	return nil
}

// without drops the entries named in except. Each name has to be an entry:
// a typo would import the variable it meant to keep out.
func without(entries []dotenv.Entry, except []string) ([]dotenv.Entry, error) {
	for _, name := range except {
		if !slices.ContainsFunc(entries, func(e dotenv.Entry) bool { return e.Name == name }) {
			return nil, fmt.Errorf("%w: %s", ErrExceptNotInFile, name)
		}
	}
	return slices.DeleteFunc(entries, func(e dotenv.Entry) bool { return slices.Contains(except, e.Name) }), nil
}

// leftOut says which lines Parse left out and why, by number only: with
// nothing to import it goes out before the vault is open, so a name can't be
// checked against it.
func leftOut(skipped []dotenv.Skip) string {
	why := make([]string, len(skipped))
	for i, s := range skipped {
		switch {
		case errors.Is(s.Err, dotenv.ErrNameHoldsValue):
			why[i] = fmt.Sprintf("línea %d (el nombre contiene un valor del archivo y se mostraría sin tapar; cambiale el nombre a la variable; secret set también lo rechaza si ese valor está en la bóveda)", s.Line)
		case errors.Is(s.Err, dotenv.ErrInterpolation):
			why[i] = fmt.Sprintf("línea %d (tiene $ o comillas invertidas, que cada librería de .env lee distinto)", s.Line)
		default:
			why[i] = fmt.Sprintf("línea %d", s.Line)
		}
	}
	return "Quedan afuera: " + strings.Join(why, "; ") +
		". Si alguna es un secreto, cargala con bitgote secret set, con el valor que lee tu app."
}

func printImport(w io.Writer, file string, ss []secret.Secret, kept []secret.Ref, short, except []string, skipped []dotenv.Skip) {
	var added, same []string
	for _, s := range ss {
		if slices.Contains(kept, s.Ref) {
			same = append(same, s.Ref.String())
		} else {
			added = append(added, s.Ref.String())
		}
	}
	if len(added) > 0 {
		fmt.Fprintf(w, "Guardé %s. No se muestran.\n", tty.Clean(strings.Join(added, ", ")))
	}
	if len(same) > 0 {
		fmt.Fprintf(w, "Ya estaban y no se tocaron: %s. Para cambiarlas, bitgote secret set.\n", tty.Clean(strings.Join(same, ", ")))
	}
	if len(short) > 0 {
		fmt.Fprintf(w, "No se guardaron por cortas (menos de %d caracteres): %s.\n", secret.MinValueLen, tty.Clean(strings.Join(short, ", ")))
	}
	if len(except) > 0 {
		fmt.Fprintf(w, "No se importan por pedido: %s.\n", tty.Clean(strings.Join(except, ", ")))
	}
	if len(skipped) > 0 {
		fmt.Fprintln(w, tty.Clean(leftOut(skipped)))
	}
	fmt.Fprintf(w, "Anoté %s: bitgote run no arranca mientras el agente lo pueda leer. Sacalo de donde trabaja el agente o quitale el acceso (chmod o-rwx).\n", tty.Clean(file))
}
