# Prueba de aprobación en la misma terminal

Experimento Linux. No cambia la CLI ni reemplaza `internal/isolate`.
Requiere bubblewrap con user namespaces disponibles. Usa los paquetes reales
`tty`, `vault`, `policy`, `proxy` y `audit`, con un servidor TLS y una credencial
ficticios. No abre la bóveda real ni los logins de Claude o Codex.

```sh
go run -tags bitgote_ptyprobe ./experiments/ptyapproval
```

Elegí una passphrase descartable de al menos 12 caracteres. Cuando aparezca
`AGENTE-LISTO`, pulsá `p`: el agente pide usar una referencia a través del
puente TCP interno → socket Unix → proxy real. BitGoTe toma la terminal,
pregunta y la devuelve. `s` permite, `n` deniega y Ctrl+C cancela la pregunta.
`q` sale. Los archivos temporales se eliminan al terminar normalmente.

Pruebas automatizadas (requieren permisos para PTY, sockets y namespaces):

```sh
go test -race -tags 'bitgote_ptyprobe bitgote_fastkdf' ./experiments/ptyapproval
```

Comprueban exclusividad de entrada/salida durante la pregunta, cancelación,
inyección hacia el upstream autorizado, redacción de la respuesta y reanudación.
El agente sintético mantiene un lector de `/dev/tty` y produce salida mientras
espera la aprobación; ninguna de las dos cosas debe invadir la pregunta.

`SALIDA-NO-CONFIABLE` es salida intencional del agente de prueba. Mientras
BitGoTe pregunta, esa salida queda en el buffer del PTY y puede aparecer en
bloque al reanudar; no es un mensaje de seguridad sobre tus archivos.

Validado el 28/10/2026: tests con detector de carreras, tres mutaciones
detectadas (pausa, decisión humana y señal de redibujado), `go vet` optativo y
`make check` del repo. Matías ejecutó la prueba manual y obtuvo
`RESPUESTA:200 [BITGOTE:REDACTED]`.

No valida todavía el redibujado de Claude/Codex, el login de Codex, OSC 52 ni
persistencia de hogares. El agente de esta prueba es sintético y los montajes
se crean desde rutas temporales confiables. No reutilizar este experimento como
sandbox general. El cambio de cliente real y la política de montajes requieren
el trabajo indicado en `docs/decision-jaula.md`.
