package cli

import (
	"errors"
	"syscall"

	"github.com/matiasvagli/bitgote/internal/isolate"
	"github.com/matiasvagli/bitgote/internal/policy"
	"github.com/matiasvagli/bitgote/internal/secret"
	"github.com/matiasvagli/bitgote/internal/tty"
	"github.com/matiasvagli/bitgote/internal/vault"
)

// messages explains the errors the human can do something about. The
// first match wins, so the more specific ones go first.
var messages = []struct {
	err error
	msg string
}{
	{ErrDoctorCheck, "no se pudo verificar esta condición; revisá el detalle"},
	{vault.ErrNoVault, "no hay bóveda; creala con bitgote init"},
	{vault.ErrExists, "ya hay una bóveda; bitgote init no la pisa"},
	{vault.ErrWrongPassphrase, "passphrase incorrecta"},
	{vault.ErrWeakPassphrase, "la passphrase es muy corta: mínimo 12 caracteres"},
	{vault.ErrInsecure, "la bóveda o su carpeta tienen permisos inseguros"},
	{vault.ErrConflict, "la bóveda cambió en disco mientras estaba abierta; volvé a correr el comando"},
	{vault.ErrNotFound, "ese secreto no está en la bóveda"},
	{secret.ErrInvalidRef, "referencia inválida; el formato es proyecto/entorno/NOMBRE"},
	{secret.ErrInvalidLength, "el largo tiene que estar entre 16 y 256"},
	{secret.ErrValueEmpty, "el valor está vacío"},
	{secret.ErrValueTooShort, "el valor es muy corto: mínimo 8 caracteres"},
	{secret.ErrValueTooLong, "el valor es muy largo"},
	{secret.ErrValueInvalid, "el valor tiene que ser texto UTF-8 sin bytes nulos"},
	{secret.ErrSameValue, "el valor nuevo es igual al actual; no se cambió nada"},
	{policy.ErrInvalidPolicy, "bitgote.yaml no es válido"},
	{policy.ErrNotApproved, "la política no está aprobada; revisala y corré bitgote policy approve"},
	{policy.ErrPolicyChanged, "bitgote.yaml cambió desde que lo aprobaste; revisalo y corré bitgote policy approve"},
	{ErrPolicyFile, "bitgote.yaml tiene que ser un archivo común, no un link"},
	{ErrMismatch, "las passphrases no coinciden"},
	{ErrNotConfirmed, "cancelado; no se cambió nada"},
	{ErrNoRuntimeDir, "no hay un directorio de ejecución privado (XDG_RUNTIME_DIR); iniciá sesión de nuevo o definilo"},
	{ErrNoProxy, "no hay un proxy andando; abrilo en otra pestaña con bitgote proxy"},
	{ErrProxyRunning, "ya hay un proxy andando; cerralo antes de abrir otro"},
	{ErrProxyOpen, "el proxy está andando y no vería este cambio: seguiría mandando el valor viejo y no taparía el nuevo. Cerralo, volvé a correr el comando y abrilo de nuevo"},
	{ErrBadRunFile, "los datos del proxy no son válidos; cerrá el proxy y abrilo de nuevo"},
	{ErrInsecureRunDir, "los datos del proxy o su carpeta tienen permisos inseguros"},
	{ErrNoSystemRoots, "no encontré los certificados raíz del sistema"},
	{ErrAuditFailed, "no se pudo escribir la auditoría; el proxy se cerró por seguridad"},
	{isolate.ErrUserMissing, "el usuario " + isolate.AgentUser + " no existe; corré bitgote setup y ejecutá los comandos que imprime"},
	{isolate.ErrUserUnsafe, isolate.AgentUser + " comparte usuario o grupo con vos; tiene que tener su propio grupo y ninguno tuyo"},
	{isolate.ErrRunningAsRoot, "bitgote no corre como root; usá tu usuario"},
	{isolate.ErrHomeOpen, "tu carpeta personal está abierta a otros usuarios; cerrala con chmod o-rwx (bitgote setup muestra el comando)"},
	{isolate.ErrVaultOpen, "la bóveda o su carpeta están abiertas al grupo o a otros usuarios"},
	{ErrFirewallOpen, "el firewall no frena al agente; corré sudo systemctl restart bitgote-nft.service o el script de bitgote setup de nuevo"},
	{ErrFirewallUnchecked, "no se pudo comprobar el firewall como bitgote-agent; bitgote tiene que estar instalado donde el agente lo pueda ejecutar (make install) y sudo configurado con bitgote setup"},
	{isolate.ErrShareDir, "la carpeta de archivos públicos no sirve; bitgote setup muestra cómo crearla"},
	{isolate.ErrBadConfig, "los datos para el aislamiento no son válidos"},
	{isolate.ErrBadLaunch, "no se pudo armar el lanzamiento del agente"},
	{syscall.EADDRINUSE, "el puerto del proxy está ocupado; elegí otro con --port (y el mismo en bitgote setup)"},
	{tty.ErrNoTerminal, "no hay terminal: bitgote solo pregunta por /dev/tty"},
	{tty.ErrInterrupted, "cancelado"},
	{tty.ErrCanceled, "cancelado"},
	{tty.ErrMultiline, "se pegó más de una línea; no se tomó nada"},
	{tty.ErrTooLong, "la entrada es demasiado larga"},
	{tty.ErrInvalidInput, "la entrada tiene caracteres de control"},
}

// message is what the human reads for err: the explanation in Spanish, when
// there is one, followed by the error itself, which names references but
// never values.
func message(err error) string {
	for _, m := range messages {
		if errors.Is(err, m.err) {
			return m.msg + " (" + err.Error() + ")"
		}
	}
	return err.Error()
}
