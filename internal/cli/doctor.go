package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/matiasvagli/bitgote/internal/isolate"
	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

func init() {
	commands = append(commands, command{
		name: "doctor", args: "[--policy archivo] [--seal]",
		help: "diagnóstico de solo lectura; --seal consulta el sello en la bóveda", run: runDoctor,
	})
}

// runDoctor never repairs, creates runtime directories or launches commands.
// Only --seal opens the vault, to read its policy fingerprint.
func runDoctor(a *app, args []string) error {
	file := policyFile
	var seal bool
	if _, err := parseFlags("doctor", args, 0, 0, func(fs *flag.FlagSet) {
		fs.StringVar(&file, "policy", policyFile, "")
		fs.BoolVar(&seal, "seal", false, "")
	}); err != nil {
		return err
	}
	failed := false
	report := func(name, detail string, err error) {
		state := "OK"
		if err != nil {
			state, detail, failed = "FALLO", message(err), true
		}
		fmt.Fprintf(a.stdout, "[%s] %s: %s\n", state, name, tty.Clean(detail))
	}
	unknown := func(name, detail string) {
		fmt.Fprintf(a.stdout, "[NO COMPROBADO] %s: %s\n", name, tty.Clean(detail))
	}
	p, err := readPolicy(file)
	detail := file
	if err == nil {
		detail = fmt.Sprintf("%s, proyecto %s, huella %s", file, p.Project(), p.Fingerprint())
	}
	report("Política", detail, err)
	exe, err := os.Executable()
	if err == nil {
		err = checkDoctorBinary(a.host, exe)
	}
	report("Binario", exe+"; archivo y ancestros de root, sin escritura de grupo u otros", err)
	agent, err := a.host.Lookup(isolate.AgentUser)
	report("Usuario", fmt.Sprintf("%s, uid %d", agent.Name, agent.UID), err)
	vaultPath, pathErr := vault.DefaultPath()
	if pathErr != nil {
		report("Bóveda", "", pathErr)
		report("Aislamiento", "", pathErr)
	} else {
		report("Bóveda", vaultPath+"; solo metadatos, sin leer contenido", checkDoctorVault(a.host, vaultPath))
		_, err := isolate.Check(a.host, isolate.Spec{AgentUser: isolate.AgentUser, VaultPath: vaultPath, ShareDir: a.shareDir})
		report("Aislamiento", "usuario separado, grupos, modos del home y bóveda, directorio público", err)
	}
	if !seal {
		unknown("Sello", "usá --seal para desbloquear la bóveda por la terminal y consultar la aprobación")
	} else if p == nil || pathErr != nil {
		report("Sello", "", fmt.Errorf("%w: cannot check seal without a valid policy and vault path", ErrDoctorCheck))
	} else {
		report("Sello", "la huella coincide con la política aprobada", a.doctorSeal(p, vaultPath))
	}
	detail, checked, err := doctorProxy()
	if checked || err != nil {
		report("Proxy", detail, err)
	} else {
		unknown("Proxy", detail)
	}
	if path, err := envFilesPath(); err != nil {
		report(".env importados", "", err)
	} else if files, err := readEnvFiles(path); err != nil {
		report(".env importados", "", err)
	} else {
		unknown(".env importados", fmt.Sprintf("%d anotados en %s; run comprueba como el agente que no puede leerlos", len(files), path))
	}
	unknown("Firewall", "no se consultó nftables ni se ejecutaron sudo o pruebas de salida de red")
	unknown("ACL y privilegios", "no se inspeccionaron ACL, sudoers, sockets Unix ni grupos con poder administrativo")
	if failed {
		return ExitError{Code: exitErr}
	}
	return nil
}

func (a *app) doctorSeal(p *policy.Policy, path string) error {
	return a.withTerminal(func(t terminal) error {
		v, err := unlock(t, path)
		if err != nil {
			return err
		}
		defer v.Close()
		fp, err := v.Seal(p.Project())
		if err != nil {
			return err
		}
		return p.CheckSeal(fp)
	})
}

// checkDoctorBinary checks the executable and every ancestor: a root-owned
// file inside a writable directory can still be replaced. No file is opened.
func checkDoctorBinary(sys isolate.System, path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%w: executable path is not absolute", ErrDoctorCheck)
	}
	for current := path; ; current = filepath.Dir(current) {
		fi, err := sys.Lstat(current)
		if err != nil {
			return err
		}
		if fi.UID != 0 || fi.Mode.Perm()&0o022 != 0 || fi.Mode&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: unsafe executable or ancestor: %s", ErrDoctorCheck, current)
		}
		if current == path {
			if !fi.Mode.IsRegular() || fi.Mode.Perm()&0o001 == 0 {
				return fmt.Errorf("%w: executable is not a regular file executable by the agent", ErrDoctorCheck)
			}
		} else if !fi.Mode.IsDir() || fi.Mode.Perm()&0o001 == 0 {
			return fmt.Errorf("%w: executable ancestor is not traversable: %s", ErrDoctorCheck, current)
		}
		if current == "/" {
			return nil
		}
	}
}

func checkDoctorVault(sys isolate.System, path string) error {
	human, err := sys.Current()
	if err != nil {
		return err
	}
	for _, current := range []string{filepath.Dir(path), path} {
		fi, err := sys.Lstat(current)
		if err != nil {
			return err
		}
		if fi.UID != human.UID || fi.Mode.Perm()&0o077 != 0 || fi.Mode&os.ModeSymlink != 0 {
			return vault.ErrInsecure
		}
		if current == path && !fi.Mode.IsRegular() || current != path && !fi.Mode.IsDir() {
			return vault.ErrInsecure
		}
	}
	return nil
}

// doctorProxy reads the existing private runtime files, never creates them,
// and makes an empty TCP connection to the recorded loopback port. It does
// not send the token or claim to authenticate the listening process.
func doctorProxy() (detail string, checked bool, err error) {
	path, err := runFilePath()
	if err != nil {
		return "", false, err
	}
	fi, err := os.Lstat(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return "no hay datos de un proxy en ejecución", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return "", false, ErrInsecureRunDir
	}
	if err := checkPrivate(fi, 0o077); err != nil {
		return "", false, err
	}
	info, err := readProxyInfo(path)
	if errors.Is(err, ErrNoProxy) {
		return "no hay datos de un proxy en ejecución", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if _, err := readCA(info.CA); err != nil {
		return "", false, err
	}
	if !info.alive() {
		return "", false, ErrNoProxy
	}
	return info.Addr + " acepta TCP; archivos privados y certificado PEM reconocido. Identidad, política y salud del proceso no comprobadas; vigencia y aptitud como CA no comprobadas", true, nil
}
