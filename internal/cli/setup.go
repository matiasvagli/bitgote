package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/matiasvagli/bitgote/internal/isolate"
	"github.com/matiasvagli/bitgote/internal/vault"
)

func init() {
	commands = append(commands, command{
		name: "setup", args: "[--undo] [--port N] [--workspace DIR]...",
		help: "imprime los comandos que aíslan al agente en otro usuario (o, con --undo, los que lo deshacen)",
		run:  runSetup,
	})
}

// stepTitles say in Spanish what each step is for.
var stepTitles = map[isolate.StepID]string{
	isolate.StepUser:     "Usuario del agente: sin contraseña, sin sudo y con su propia carpeta",
	isolate.StepHome:     "Tu carpeta personal, cerrada a los demás usuarios",
	isolate.StepShareDir: "Carpeta de archivos públicos (certificados, nunca claves) que run le pasa al agente",
	isolate.StepFirewall: "Firewall: el agente solo puede conectarse al proxy de BitGoTe; el resto de sus conexiones de red se rechaza",
	isolate.StepSudoers:  "sudo: vos lanzás comandos como el agente y nada más",
}

var undoTitles = map[isolate.StepID]string{
	isolate.StepSudoers:  "sudo: nadie más lanza comandos como el agente",
	isolate.StepStop:     "El agente, cortado: su cuenta vence (cron y at no lo lanzan más) y sus procesos mueren",
	isolate.StepFirewall: "Firewall: la regla del agente y su unidad de systemd, fuera",
	isolate.StepShareDir: "Carpeta de archivos públicos, borrada",
	isolate.StepUser:     "Usuario del agente, con su carpeta (ahí estaban sus credenciales)",
}

// runSetup prints the commands that put the agent in its own user, or with
// --undo the ones that take it back. It runs none of them: they need root, and
// bitgote never has it. The output is a shell script, with everything else in
// comments.
func runSetup(a *app, args []string) error {
	var port *int
	var undo *bool
	var workspaces []string
	if _, err := parseFlags("setup", args, 0, 0, func(fs *flag.FlagSet) {
		port = portFlag(fs)
		undo = fs.Bool("undo", false, "")
		fs.Func("workspace", "", func(v string) error {
			workspaces = append(workspaces, v)
			return nil
		})
	}); err != nil {
		return err
	}
	if err := checkPort(*port); err != nil && !*undo {
		return err
	}
	human, err := a.host.Current()
	if err != nil {
		return err
	}
	if human.Home, err = resolve(human.Home); err != nil {
		return fmt.Errorf("home: %w", err)
	}
	for i, ws := range workspaces {
		if workspaces[i], err = resolve(ws); err != nil {
			return fmt.Errorf("workspace: %w", err)
		}
	}
	protected, err := protectedDirs()
	if err != nil {
		return err
	}
	cfg := isolate.Config{Human: human, Port: *port, Workspaces: workspaces, Protected: protected}
	if *undo {
		return a.printUndo(cfg)
	}
	steps, err := isolate.Plan(cfg)
	if err != nil {
		return err
	}

	fmt.Fprintln(a.stdout, "# BitGoTe no ejecuta nada de esto: lo ejecutás vos. Leelo antes; los comandos usan sudo.")
	fmt.Fprintf(a.stdout, "# Firewall: el agente solo puede conectarse a 127.0.0.1:%d, el puerto del proxy.\n", *port)
	a.printSteps(steps, stepTitles, "Carpeta de trabajo del agente: ")
	a.setupNotes(human, *port, workspaces)
	return nil
}

// printUndo prints the commands that take the isolation back. What holds the
// human's secrets is left to the human, as comments.
func (a *app) printUndo(cfg isolate.Config) error {
	steps, err := isolate.UndoPlan(cfg)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.stdout, "# Deshace lo que hizo bitgote setup. BitGoTe no ejecuta nada de esto: lo ejecutás vos. Leelo antes; los comandos usan sudo.")
	fmt.Fprintln(a.stdout, "# Se puede correr de nuevo si se cortó a mitad: lo que ya no está se saltea.")
	a.printSteps(steps, undoTitles, "Carpeta de trabajo: lo que creó el agente pasa a ser tuyo y sus permisos se van: ")

	note := func(format string, args ...any) { fmt.Fprintf(a.stdout, "# "+format+"\n", args...) }
	fmt.Fprintln(a.stdout)
	if len(cfg.Workspaces) == 0 {
		note("ATENCIÓN: no diste --workspace. Los permisos (ACL) del agente en tus carpetas de trabajo quedan, y los")
		note("archivos que creó quedan a nombre de su UID, que hereda el próximo usuario que se cree en esta máquina.")
		note("Volvé a correr bitgote setup --undo con los mismos --workspace que le diste a bitgote setup.")
		note("")
	}
	for _, ws := range cfg.Workspaces {
		note("Si un setfacl falla en %s, ahí hay archivos que no son tuyos (los de docker o de sudo make, por", ws)
		note("ejemplo). Este comando los lista; pasalos a tu usuario o borralos y volvé a correr el script:")
		note("  sudo find %s -xdev ! -user %s", isolate.Quote(ws), isolate.Quote(cfg.Human.Name))
	}
	if len(cfg.Workspaces) > 0 {
		note("")
	}
	quoted := make([]string, len(cfg.Protected))
	for i, p := range cfg.Protected {
		quoted[i] = isolate.Quote(p)
	}
	note("Lo que esto no toca, para que lo decidas vos:")
	note("Tu bóveda y tu registro de auditoría. Para borrarlos también (no se puede deshacer: perdés los secretos):")
	note("  rm -rf %s", strings.Join(quoted, " "))
	note("Tu carpeta personal sigue cerrada a los demás usuarios, que es lo más seguro. Si antes estaba abierta y la")
	note("necesitás así:")
	note("  chmod o+rx %s", isolate.Quote(cfg.Human.Home))
	note("El binario: make uninstall desde el repo de BitGoTe, o sudo rm /usr/local/bin/bitgote /usr/local/bin/btg")
	return nil
}

// printSteps prints the steps as a script that stops at the first error.
func (a *app) printSteps(steps []isolate.Step, titles map[isolate.StepID]string, workspaceTitle string) {
	fmt.Fprintln(a.stdout, "# Corrélo como script (sh setup.sh): se detiene en el primer error. Si lo pegás en una terminal,")
	fmt.Fprintln(a.stdout, "# salteá la línea set -e, que ahí cerraría tu sesión al primer fallo.")
	fmt.Fprintln(a.stdout, "set -e")
	for i, step := range steps {
		title := titles[step.ID]
		if step.ID == isolate.StepWorkspace {
			title = workspaceTitle + step.Subject
		}
		fmt.Fprintf(a.stdout, "\n# %d. %s\n", i+1, title)
		for _, line := range step.Lines {
			fmt.Fprintln(a.stdout, line)
		}
	}
}

// setupNotes are what the human should know before and after running the
// commands.
func (a *app) setupNotes(human isolate.Account, port int, workspaces []string) {
	note := func(format string, args ...any) { fmt.Fprintf(a.stdout, "# "+format+"\n", args...) }
	fmt.Fprintln(a.stdout)
	if len(workspaces) == 0 {
		note("No diste ninguna carpeta de trabajo: el agente no podría escribir en ningún proyecto.")
		note("Agregá --workspace DIR (se puede repetir) y volvé a correr bitgote setup.")
	}
	for _, ws := range workspaces {
		if isolate.Within(human.Home, ws) {
			note("ATENCIÓN: %s está dentro de tu carpeta personal. El agente puede caminar hasta ahí,", ws)
			note("y cualquier archivo tuyo legible por todos (0644, como ~/.npmrc) lo podría leer si conoce la ruta exacta.")
			note("Es más seguro una carpeta de trabajo fuera de tu carpeta personal.")
		}
	}
	content, err := a.readFile(isolate.TIOCSTIPath)
	if isolate.TIOCSTIAllowed(content, err) {
		note("ATENCIÓN: no pude confirmar que dev.tty.legacy_tiocsti valga 0 (%s).", isolate.TIOCSTIPath)
		note("Con ese interruptor activo un proceso puede teclear en la terminal de otro. sudo le da al agente")
		note("su propia terminal, lo que lo mitiga, pero conviene apagarlo: sudo sysctl -w dev.tty.legacy_tiocsti=0")
	}
	note("Después:")
	note("  bitgote proxy --port %d      (en otra pestaña)", port)
	note("  bitgote run -- <agente>")
	note("Lo que cambia: el agente es otro usuario, así que inicia sesión por su cuenta (sus credenciales viven en su")
	note("carpeta), no ve tu entorno ni tus archivos, y por TCP no llega a otros servicios de localhost que el proxy.")
	note("Si sudo falla, bitgote run termina con código 1, igual que un agente que sale con 1.")
	note("")
	note("bitgote run comprueba el firewall antes de cada lanzamiento: como el agente, intenta conectarse a otro puerto")
	note("de 127.0.0.1 y no arranca si llega ni si no lo puede comprobar. Para eso ejecuta bitgote como el agente:")
	note("instalalo con make install.")
	note("La salida a internet comprobala una vez: la primera orden tiene que salir bien y la segunda tiene que fallar;")
	note("si no falla, el agente sale a internet sin pasar por el proxy.")
	note("  curl -sS --max-time 5 -o /dev/null https://1.1.1.1")
	note("  sudo -u %s curl -sS --max-time 5 -o /dev/null https://1.1.1.1", isolate.AgentUser)
	note("")
	note("Lo que el firewall no cubre: nftables no ve los sockets Unix, y el agente puede usar los que cualquier usuario")
	note("pueda abrir (el D-Bus del sistema, systemd-resolved, un socket de Docker abierto a todos). Hay un solo usuario")
	note("de agente y un solo puerto por máquina.")
	note("Si sudo guarda su registro con log_format=json, ahí queda el entorno de cada comando, token del proxy incluido.")
	note("No es un secreto de la bóveda: solo impide que otro usuario use el proxy.")
	note("")
	note("Lo que el aislamiento no cubre: un agente que corrés con tu usuario, sin bitgote run, puede todo lo que podés")
	note("vos. Puede editar tu ~/.bashrc o ~/.zshrc para capturar la passphrase la próxima vez que la tipees, copiar tu")
	note("vault.age para probar passphrases sin apuro, o salir a internet sin pasar por el proxy. Los agentes, siempre")
	note("con bitgote run. Para deshacer todo esto: bitgote setup --undo con los mismos --workspace.")
}

// resolve is the absolute path of p with its links followed, so that what is
// compared and what the ACLs are set on is the directory itself.
func resolve(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// protectedDirs are where the vault and the state live. They are the owner's
// and can be anywhere (XDG_CONFIG_HOME, XDG_STATE_HOME): a workspace that
// reaches them would hand the agent their ACLs.
func protectedDirs() ([]string, error) {
	vaultPath, err := vault.DefaultPath()
	if err != nil {
		return nil, err
	}
	auditFile, err := auditPath()
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, p := range []string{filepath.Dir(vaultPath), filepath.Dir(auditFile)} {
		dir, err := resolveAhead(p)
		if err != nil {
			return nil, fmt.Errorf("protected dir: %w", err)
		}
		dirs = append(dirs, dir)
	}
	return dirs, nil
}

// resolveAhead is resolve for a path that may not exist yet, like the vault
// before init: the part that exists has its links followed and the rest stays.
func resolveAhead(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	var rest []string
	for dir := abs; ; dir = filepath.Dir(dir) {
		real, err := filepath.EvalSymlinks(dir)
		if err == nil {
			return filepath.Join(append([]string{real}, rest...)...), nil
		}
		if !errors.Is(err, os.ErrNotExist) || dir == filepath.Dir(dir) {
			return "", err
		}
		rest = append([]string{filepath.Base(dir)}, rest...)
	}
}

// portFlag defines --port. Proxy and setup share it: the firewall rule names
// one port, so the two cannot disagree on the default.
func portFlag(fs *flag.FlagSet) *int {
	return fs.Int("port", isolate.DefaultPort, "")
}

// checkPort is the range the firewall rule can name. A random port would never
// match it, so there is no 0.
func checkPort(port int) error {
	if port < 1024 || port > 65535 {
		return fmt.Errorf("%w: --port must be between 1024 and 65535", ErrUsage)
	}
	return nil
}
