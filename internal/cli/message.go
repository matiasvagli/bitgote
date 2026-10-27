package cli

import (
	"errors"
	"syscall"

	"github.com/matiasvagli/bitgote/internal/dotenv"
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
	{vault.ErrRefHoldsValue, "una referencia contendría un valor de la bóveda (tal cual, en hex o en base64, sin importar mayúsculas), y las referencias se muestran sin tapar; no se guardó nada. El valor puede estar en el proyecto, el entorno o el nombre de la referencia nueva: elegí otra, o con un .env, otro destino. Si es un valor que no es secreto (NODE_ENV=production), dejalo afuera con --except. Si está en una referencia que ya está en la bóveda, sacala con secret rm y volvé a cargarla con otro nombre"},
	{ErrExceptNotInFile, "esa variable de --except no está entre las que se importarían (¿un error de tipeo? ¿o su línea ya quedó afuera?); no se importó nada"},
	{ErrBadScope, "el destino tiene que ser proyecto/entorno, en minúsculas, números, - y _; los nombres salen del .env"},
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
	{ErrBadEnvFiles, "la lista de .env importados no es válida y run no sigue sin ella; su carpeta tiene que ser tuya y privada (chmod 700), y la lista, la que escribe bitgote: revisala, o borrala y volvé a correr bitgote secret import-env con cada .env"},
	{ErrEnvFilesFull, "la lista de .env importados llegó a su tope (64 KiB) y no se importó nada; para hacer lugar, copiá la lista, borrala y volvé a correr bitgote secret import-env con cada .env de la copia que todavía exista; hasta terminar no uses bitgote run: no comprueba los que falten"},
	{ErrEnvFilePath, "la ruta del .env tiene que ser texto UTF-8 para que run la pueda comprobar; renombrá la carpeta o el archivo"},
	{ErrEnvFileReadable, "el agente puede leer un .env importado y vería todos sus valores; sacalo de donde trabaja el agente o quitale el acceso (chmod o-rwx, y getfacl por si tiene ACL)"},
	{ErrEnvFileUnchecked, "no se pudo comprobar como " + isolate.AgentUser + " si puede leer un .env importado; bitgote tiene que estar instalado donde el agente lo pueda ejecutar (make install) y sudo configurado con bitgote setup"},
	{ErrNotAnEnvFile, "el .env tiene que ser un archivo común"},
	{ErrNothingToImport, "el .env no tiene valores para importar (de 8 caracteres o más, en líneas que bitgote lee igual que tu app); no se importó nada"},
	{dotenv.ErrTooLarge, "el .env es demasiado grande; bitgote lee hasta 1 MiB"},
	{dotenv.ErrTooManyEntries, "el .env tiene más de 1000 variables; partilo en varios archivos"},
	{dotenv.ErrEncoding, "el .env tiene que ser texto UTF-8 sin bytes nulos"},
	{dotenv.ErrCarriageReturn, "el .env tiene fines de línea de Windows (CRLF); convertilo con dos2unix y volvé a importarlo"},
	{dotenv.ErrSyntax, "esa línea del .env no es un comentario ni NOMBRE=valor"},
	{dotenv.ErrBadName, "el nombre tiene que ser de letras, números y _, sin empezar con un número y de hasta 128 caracteres"},
	{dotenv.ErrNeedsQuotes, "un valor sin comillas solo puede tener caracteres ASCII visibles, sin espacios, #, comillas ni \\; ponelo entre comillas simples (o dobles si tiene '), o cargalo con bitgote secret set si tiene \\ o los dos tipos de comillas"},
	{dotenv.ErrBacktickQuote, "node lee un valor que empieza con comilla invertida hasta la próxima, aunque esté varias líneas más abajo; no se importó nada: sacá esa línea, importá el resto y cargá esa variable con bitgote secret set, con el valor que lee tu app"},
	{dotenv.ErrBadEscape, "el valor tiene una \\ que cada librería de .env lee distinto; solo se acepta \\n entre comillas dobles; no se puede saltear porque con \\\" o \\' cada librería termina el valor en otro lugar, y no se importó nada: sacá esa línea, importá el resto y cargá esa variable con bitgote secret set, con el valor que lee tu app"},
	{dotenv.ErrUnclosedQuote, "una comilla del .env no se cierra"},
	{dotenv.ErrTextAfterQuote, "después de la comilla de cierre solo puede haber espacios; un comentario va en su propia línea"},
	{dotenv.ErrDuplicateName, "la variable está dos veces en el .env"},
	{dotenv.ErrNameHoldsValue, "un grupo de nombres contiene un valor del archivo que ningún nombre contiene solo; no se importó nada, porque los nombres se muestran sin tapar: revisá los nombres desde esa línea"},
	{ErrNoRuntimeDir, "no hay un directorio de ejecución privado (XDG_RUNTIME_DIR); iniciá sesión de nuevo o definilo"},
	{ErrNoProxy, "no hay un proxy andando; abrilo en otra pestaña con bitgote proxy"},
	{ErrProxyRunning, "ya hay un proxy andando; cerralo antes de abrir otro"},
	{ErrProxyOpen, "el proxy está andando y no vería este cambio: seguiría mandando el valor viejo y no taparía el nuevo. Cerralo, volvé a correr el comando y abrilo de nuevo"},
	{ErrVaultBusy, "otro bitgote está abriendo el proxy o guardando la bóveda; esperá a que termine y volvé a correr el comando (si era el proxy, cerralo antes)"},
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
