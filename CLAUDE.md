# BitGoTe — reglas del proyecto

Aplican además de las reglas globales (`~/.claude/CLAUDE.md`). Plan vigente: `docs/plan-mvp.md`. Visión completa: `docs/vision.md`.

BitGoTe custodia secretos: un error acá filtra credenciales reales. Ante la duda, se rechaza (fail closed).

## Reglas de secretos (no negociables)

- **El valor de un secreto nunca sale del proceso** salvo hacia el servidor permitido por la política. No va a logs, errores, auditoría, argv, variables de entorno, archivos temporales ni a la salida de ningún comando.
- Los valores viajan siempre como `secret.Value`, que no se imprime con `fmt`, `slog` ni `json`. Los bytes solo se sacan con `Reveal()`, y solo en `vault` y `proxy`.
- **No existe ningún comando que imprima un valor.** No se agrega ni "para debug".
- Passphrase y confirmaciones: solo por `/dev/tty` (paquete `tty`), nunca por stdin ni por argv.
- Lo que no está en la política está prohibido. Un YAML con campos desconocidos es un error, no una advertencia.
- Los mensajes de error pueden nombrar referencias (`sistemazona/prod/API_URL`) pero nunca valores.
- Los tests usan `t.TempDir()` y bóvedas de prueba. **El agente nunca corre `bitgote` contra la bóveda real** (`~/.config/bitgote`) ni lee `~/.local/state/bitgote`.
- Cada fix de seguridad lleva un test que reproduce el problema.

## Go

- Módulo: `github.com/matiasvagli/bitgote`. Paquetes en `internal/`; el binario en `cmd/bitgote`.
- **Paquete** = carpeta; el límite de ~400 líneas es **por archivo**.
- Stdlib primero. Dependencias aprobadas: `filippo.io/age`, `golang.org/x/term`, `go.yaml.in/yaml/v3`. Cualquier otra se justifica antes de agregarla.
- `secret` y `policy` son el dominio: no importan `net/http`, ni la bóveda, ni la terminal.
- La interface la declara el paquete que la usa.

### Tests

- Dominio y todo lo crítico para la seguridad (`secret`, `policy`, `vault`, `redact`, `proxy`, `dotenv`): **test primero**.
- El test va al lado del código (`ref.go` / `ref_test.go`), table-driven y con el paquete estándar `testing`.
- `make check` corre gofmt, `go vet`, `go test -race -tags bitgote_fastkdf`, `make test-kdf` (sin el tag) y `govulncheck`. Tiene que pasar antes de dar algo por terminado.

### Errores

- Cada paquete declara sus sentinels en `errors.go`: `var ErrNotAllowed = errors.New("secret use not allowed by policy")`.
- Si el error necesita llevar datos, se usa un tipo propio y se lee con `errors.As`.
- Al propagar se suma contexto: `fmt.Errorf("open vault: %w", err)`.
- Los strings de error van en inglés, en minúscula y sin punto final. Los identificadores también van en inglés. Lo que lee el humano en la terminal va en castellano y se arma en `cli/`.

## Cómo trabajamos

- Modo directo, sin modo profesor. Si Matías pide que le explique algo de Go, se explica.
- Orquestación: lo crítico para la seguridad lo escribe el agente principal: `secret`, `policy`, `vault`, `tty`, `redact`, `proxy`, `provider` y `dotenv`. **Eso no se delega.** Se puede delegar a un subagente `cli`, `audit`, tests repetitivos y documentación, siempre con revisión.
- Revisión de cambios en lo crítico: mutation testing a mano (cada mutación de una línea tiene que romper un test). No se ofrece segunda opinión con otro modelo: Matías no la quiere.
- No se commitea sin pedido. Los commits no llevan coautoría de Claude ni "Generated with Claude Code".

## Rol por defecto: orquestador

Actuá como orquestador: analizá la arquitectura y planificá la división del trabajo antes de escribir código.

- Delegá al agente `implementer` (`.claude/agents/implementer.md`) las tareas ya especificadas y autocontenidas en `internal/cli/`, `internal/audit/`, `cmd/bitgote/`, tests repetitivos y documentación. Invocalo siempre con paths completos, spec cerrado y las firmas de la API que tiene que usar. Rinde sobre todo con varias tareas independientes en paralelo.
- **No delegues**: `internal/secret`, `policy`, `vault`, `tty`, `redact`, `proxy`, `provider`, `dotenv`; en `cli`, lo que toca valores o la terminal (`proxy.go`, `approver.go`, `secret_set.go`, `secret_import_env.go`, y el armado del entorno de `run`); permisos y rutas de la bóveda o del estado; fixes de seguridad y sus tests; trabajo iterativo sobre los mismos archivos; refactors que crucen paquetes; cualquier tarea donde el spec salga más largo que el código.
- Después de cada implementación (propia o delegada), pasala por el agente `reviewer` (`.claude/agents/reviewer.md`, solo lectura) antes de darla por buena. En lo crítico, además, mutation testing a mano. El `reviewer` corre con el mismo modelo que el orquestador (`model: inherit`), así que no cuenta como segunda opinión de otro modelo.
- **Antes de delegar algo, decí qué se delega y qué no.**
