package cli

import (
	"errors"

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
	{vault.ErrNoVault, "no hay bóveda; creala con bitgote init"},
	{vault.ErrExists, "ya hay una bóveda; bitgote init no la pisa"},
	{vault.ErrWrongPassphrase, "passphrase incorrecta"},
	{vault.ErrWeakPassphrase, "la passphrase es muy corta: mínimo 12 caracteres"},
	{vault.ErrInsecure, "la bóveda o su carpeta tienen permisos inseguros"},
	{vault.ErrConflict, "la bóveda cambió en disco mientras estaba abierta; volvé a correr el comando"},
	{vault.ErrNotFound, "ese secreto no está en la bóveda"},
	{secret.ErrInvalidRef, "referencia inválida; el formato es proyecto/entorno/NOMBRE"},
	{policy.ErrInvalidPolicy, "bitgote.yaml no es válido"},
	{policy.ErrNotApproved, "la política no está aprobada; revisala y corré bitgote policy approve"},
	{policy.ErrPolicyChanged, "bitgote.yaml cambió desde que lo aprobaste; revisalo y corré bitgote policy approve"},
	{ErrPolicyFile, "bitgote.yaml tiene que ser un archivo común, no un link"},
	{ErrMismatch, "las passphrases no coinciden"},
	{ErrNotConfirmed, "cancelado; no se cambió nada"},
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
