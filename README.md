# BitGoTe 🥸

**Firewall local para tus agentes de IA.**

BitGoTe controla los secretos, el tráfico saliente y (en el siguiente release) las acciones destructivas de agentes como Claude Code, Cursor, Codex o scripts con MCP, con aprobación humana en tu terminal. Es la capa de control entre el agente y el mundo real: red, secretos, bases de datos y archivos.

> **Estado: en desarrollo.** Están hechos y testeados el dominio, la bóveda, el proxy y la CLI (`init`, `secret`, `policy`, `proxy`, `run`, `setup`), y el flujo completo se probó con `curl` contra un servidor TLS local. El aislamiento por usuario (fase 5b) se probó a mano con la red real. Faltan las pruebas de seguridad de punta a punta y la prueba con Railway y Vercel. Este README dice qué hay, qué falta y qué va a haber, sin adelantar nada.

## El problema

Un agente con acceso a tu máquina y a la red puede, por una alucinación o por una inyección de prompt escondida en una página, un issue o un archivo:

- leer una credencial y mandarla al proveedor del modelo (todo lo que entra al contexto queda en su nube y en sus logs);
- enviar código o datos a un servidor que no corresponde;
- ejecutar algo destructivo contra una base real o contra tus archivos.

El caso que dio origen al proyecto: Railway sufrió un incidente y pidió rotar todas las variables. Sistema Zona tiene el backend en Railway y el frontend en Vercel, así que hay que actualizar variables en los dos lados. Delegárselo a un agente obliga a pasarle los valores nuevos.

Lo que se quiere: *"Claude, armá todo y dejá el espacio en blanco, que BitGoTe se encarga."*

## Los cuatro pilares

Son partes del mismo motor, no herramientas sueltas.

| Pilar | Qué hace | Release | Estado hoy |
|---|---|---|---|
| **1. Secretos invisibles** | El agente usa referencias `{{bitgote:…}}`; el proxy inyecta el valor real en tránsito y tapa las respuestas con `[BITGOTE:REDACTED]`. El modelo nunca lo lee. | v0.1 | Dominio, bóveda, redacción, sustitución, proxy y CLI hechos |
| **2. Firewall de red y anti-exfiltración** | Allowlist de hosts, métodos y rutas. Un host desconocido se bloquea o se pregunta en la TTY. Las IPs privadas y la metadata de la nube se bloquean siempre. | v0.1 | Política y proxy hechos; el aislamiento por usuario (`bitgote setup`) está hecho y probado a mano con la red real |
| **3. Guardián de bases de datos y acciones críticas** | Interceptar queries y comandos destructivos (`DROP`, `DELETE` sin `WHERE`, mutaciones en producción) y exigir confirmación o bloquear por política. | Siguiente release | Sin diseño todavía |
| **4. Jaula de sistema** | Landlock, seccomp y namespace de red: protege archivos fuera del workspace (`~/.ssh`, `~/.aws`) y frena `rm -rf`. Cierra el control de salida del pilar 2. | Siguiente release | El usuario separado y la salida de red solo por el proxy se adelantaron (fase 5b); Landlock, seccomp y el namespace de red, sin implementar |

Sin fechas: cada release sale cuando está probado.

## Cómo funciona (v0.1)

```
Agente:  curl https://api.vercel.com/v10/projects/sistemazona-web/env \
           -H "Authorization: Bearer {{bitgote:sistemazona/prod/VERCEL_TOKEN}}" \
           -d '{"key":"API_URL","value":"{{bitgote:sistemazona/prod/API_URL}}"}'
   │  sale por HTTPS_PROXY
   ▼
bitgote proxy (en una pestaña de tu terminal, con la bóveda desbloqueada)
   1. ¿El servidor está en la política? No → 403 + auditoría, o te
      pregunta si el default es `ask`. Las IPs privadas: siempre 403.
   2. ¿La regla es solo `host` y no hay secretos para ese servidor?
      → túnel directo, sin abrir el TLS. Si hay `method`, `path` o un
      secreto: abre el TLS con una CA efímera, generada en memoria.
   3. Por cada referencia: ¿la política la permite en este servidor,
      método, ruta y parte del pedido? No → 403 + auditoría.
   4. Te pregunta a vos: [s]í una vez / [t]oda la sesión / [n]o.
   5. Reemplaza la referencia escapando según el formato y envía.
   6. Tapa los valores conocidos en la respuesta y la devuelve.
   ▼
Agente ve:  201 {"key":"API_URL","value":"[BITGOTE:REDACTED]"}
```

El valor de un secreto solo existe dentro del proceso `bitgote proxy`.

## La política

Un `bitgote.yaml` en el repo del proyecto dice a dónde puede hablar el agente y qué secreto puede ir a qué servidor, con qué método, en qué ruta y en qué parte del pedido. Es el formato de v0.1.

```yaml
version: 1
project: sistemazona

network:
  default: deny                   # deny | ask
  allow:
    - host: api.anthropic.com     # el propio agente necesita hablar con su modelo
    # - host: api.openai.com
    - host: registry.npmjs.org
    - host: github.com
      method: [GET]

secrets:
  sistemazona/prod/API_URL:
    allow:
      - host: api.vercel.com
        method: [POST, PATCH]
        path: /v10/projects/sistemazona-web/env*
        in: body
    approval: always
```

- **Lo que no está permitido está prohibido.** Un campo desconocido, una clave repetida, un valor vacío o una regla redundante rechazan el archivo entero. Sin sección `network`, no sale nada.
- **El agente también necesita permiso para hablar con su modelo.** Por eso el ejemplo trae `api.anthropic.com`; `bitgote init` va a generar una plantilla con los hosts de LLM más comunes.
- **Túnel o intercepción.** Un host con solo `host:` va por túnel directo y el proxy no abre el TLS (no se rompe el certificate pinning de los agentes). Con `method`, `path` o un secreto, el proxy intercepta para poder aplicarlo.
- **Anti-SSRF.** Loopback, redes privadas (RFC1918), CGNAT, link-local y la metadata de la nube (`169.254.169.254`) se bloquean siempre, aunque el nombre esté permitido: se mira la IP resuelta. Un servicio local se habilita listando su IP y puerto; una IP escrita de forma rara (`127.1`, `0x7f.0.0.1`) es error.
- **Solo HTTPS, solo el agente.** El HTTP plano se rechaza. El proxy exige un token que `bitgote run` le pasa al agente en `HTTPS_PROXY`, así otro usuario de la máquina no puede usarlo. En un túnel, el SNI tiene que coincidir con el host permitido (contra el domain fronting).
- **Rutas sospechosas se rechazan** (`..`, `%2e`, `//`, `;`, bytes no ASCII…), para que `/env*` no se pueda saltear con `/env/../../otro`.
- **Política sellada.** `bitgote policy approve` guarda el sha256 del archivo en la bóveda. Si cambia, aunque sea un comentario, el proxy no arranca hasta que la vuelvas a aprobar.
- **No hay aprobación automática de secretos.** Cada secreto necesita al menos un "sí" tuyo por sesión.

Ejemplo completo: [`bitgote.example.yaml`](bitgote.example.yaml).

## Aislar al agente en otro usuario (`bitgote setup`)

Sin esto, el agente corre con tu usuario: puede ignorar `HTTPS_PROXY`, leer `~/.ssh` o copiar `vault.age`. `bitgote setup` imprime los comandos que lo meten en el usuario `bitgote-agent`, sin contraseña ni sudo, cuya única salida de red es el proxy. **No ejecuta nada**: los leés y los corrés vos con sudo, y BitGoTe nunca corre como root.

```
bitgote setup --port 47474 --workspace /srv/sistemazona > setup.sh   # leelo antes de correrlo
sh setup.sh                                                          # crea el usuario, la regla de nftables, el sudoers y las ACL; se detiene en el primer error

bitgote proxy --port 47474     # en una pestaña propia: acá contestás las aprobaciones
bitgote run -- claude          # en otra: lanza el agente como bitgote-agent
```

Qué deja armado:

- **Red.** Una tabla `inet bitgote` de nftables rechaza todo lo que `bitgote-agent` mande por la red, salvo TCP a `127.0.0.1:47474`. Una unidad propia (`bitgote-nft.service`) la carga en cada arranque; no toca el firewall de la distribución.
- **Archivos.** Tu carpeta personal pasa a `o-rwx`, así que el agente no lee `vault.age`, `~/.ssh` ni `~/.aws`. Fuera de las carpetas que le diste con `--workspace`, solo escribe en su propio home y donde escribe cualquier usuario (`/tmp`, `/var/tmp`, `/dev/shm`).
- **sudo.** Podés lanzar comandos como `bitgote-agent` y nada más. El archivo se valida con `visudo -cf` antes de instalarse.
- **Entorno.** `run` le pasa una lista cerrada: la terminal, el idioma, el proxy con su token y la CA pública. Ni tus tokens ni `SSH_AUTH_SOCK`.

**`bitgote run` no arranca en una máquina donde no corriste `setup`**: antes de lanzar verifica el usuario y los permisos, y si algo falta, se rechaza. El firewall lo comprueba antes de cada lanzamiento, pero solo hacia 127.0.0.1, y no se entera si algo lo borra con el agente ya lanzado (por ejemplo, `systemctl stop nftables` en Debian o Ubuntu). La salida a internet y por IPv6 comprobala una vez con lo que imprime `setup`, y de nuevo después de tocar el firewall:

```
curl -sS --max-time 5 -o /dev/null https://1.1.1.1                       # como vos: tiene que pasar
sudo -u bitgote-agent curl -sS --max-time 5 -o /dev/null https://1.1.1.1 # como el agente: tiene que fallar al instante
```

El costo: el agente es otro usuario y tiene su propio login (`claude` se loguea aparte). Detalle y límites en [`docs/plan-mvp.md`](docs/plan-mvp.md), sección "Aislamiento en la fase 5b".

**Lo que el aislamiento no cubre: un agente que corrés con tu usuario, sin `bitgote run`.** Ese agente puede todo lo que podés vos: editar tu `~/.bashrc` o `~/.zshrc` para capturar la passphrase la próxima vez que la tipees, copiar `vault.age` para probar passphrases sin apuro, o salir a internet sin pasar por el proxy. Los agentes, siempre con `bitgote run`.

### Deshacer todo (`bitgote setup --undo`)

```
bitgote setup --undo --workspace /srv/sistemazona > undo.sh   # los mismos --workspace que le diste a setup
sh undo.sh                                                     # se puede correr de nuevo si se cortó a mitad
make uninstall                                                 # el binario
```

Saca el sudoers, vence la cuenta del agente (cron y at no lo lanzan más) y mata sus procesos, le pasa a tu usuario los archivos que el agente creó en las carpetas de trabajo y les saca las ACL, y borra `/var/lib/bitgote`, el usuario `bitgote-agent` con su home y, al final, la regla de nftables con su unidad. Si un `setfacl` falla, en esa carpeta hay archivos que no son tuyos (de docker o de `sudo make`): la salida dice cómo listarlos. Sin `--workspace`, las ACL quedan y los archivos del agente quedan a nombre de un UID que hereda el próximo usuario que se cree. **No toca tu bóveda, tu registro de auditoría ni el modo de tu carpeta personal**: los comandos para eso salen comentados, para que decidas vos.

## Reglas que no se rompen

1. El valor de un secreto nunca sale del proceso, salvo hacia el servidor que permite la política. No va a logs, errores, auditoría, argv, variables de entorno ni archivos temporales.
2. No existe ningún comando que imprima un valor. Ni "para debug".
3. Passphrase y confirmaciones solo por `/dev/tty`, nunca por stdin ni argv, para que un proceso que maneja al agente no pueda contestarlas.
4. Lo que no está en la política está prohibido. Ante la duda, se rechaza (fail closed).

## Qué hay hoy

Go 1.26, `make check` (gofmt, `go vet`, `go test -race`, `test-kdf` y `govulncheck`) y CI semanal en GitHub Actions. Todos los tests pasan. Los paquetes críticos se escribieron test primero.

| Paquete | Qué hace | Estado |
|---|---|---|
| `secret` | Referencias `{{bitgote:proyecto/entorno/NOMBRE}}`, `Value` que no se imprime nunca (ni con `fmt`, `slog` ni `json`), rotación con un nivel de vuelta atrás, generación de valores aleatorios | ✅ |
| `policy` | Parseo estricto del YAML, validación de hosts y rutas, sección `network` (`Route` decide túnel, intercepción, pregunta o rechazo; `AllowRequest` revisa pedidos sin secretos), `Authorize` para secretos, sello por hash | ✅ |
| `vault` | Bóveda cifrada con `age` + passphrase (scrypt), archivo con permisos 0600, escritura atómica, límites contra archivos dañados | ✅ |
| `tty` | Passphrase y confirmaciones por `/dev/tty`, sin eco, con limpieza de typeahead | ✅ |
| `redact` | Tapa el valor crudo, en hex, base64 y con escape JSON o URL | ✅ |
| `audit` | Registro JSONL de qué secreto se usó, qué host se bloqueó y quién aprobó. Nunca valores; si el registro falla, el proxy se detiene | ✅ |
| `cli` | `init`, `secret set/gen/ls/rm`, `policy check/approve/summary`, `proxy`, `run`, `setup` (y `setup --undo`). Flujo real probado con `curl` contra un servidor TLS local | ✅ |
| `proxy` | CONNECT con token, control de salida, túnel o intercepción según la política, sustitución escapada en headers y body (JSON y form), redacción de la respuesta y aprobación humana por la TTY | ✅ |
| `isolate` | El plan que imprime `setup` (usuario, nftables, sudoers, ACL) y el que lo deshace, la verificación que hace `run` antes de lanzar al agente y el lanzamiento con `sudo -n -u`. Nunca ejecuta nada con privilegios ni corre como root | ✅ tests y prueba de red a mano |

## Qué falta para v0.1

Ordenado por las fases de [`docs/plan-mvp.md`](docs/plan-mvp.md).

| Fase | Qué | Pilar |
|---|---|---|
| 5b | Aislamiento por usuario (`bitgote-agent`, nftables, `bitgote setup`): hecho, con tests y prueba de red a mano | 4 |
| 6 | Pruebas de seguridad de punta a punta y prueba real | Railway y Vercel descartables; después Sistema Zona |
| 7 | `docs/threat-model.md`, licencia, demo grabada, landing | Repo y landing el mismo día |

## Siguiente release

- **Pilar 3, guardián de bases de datos y acciones críticas.** Todavía sin diseño: falta decidir si se intercepta con un proxy del protocolo de la base (Postgres, MySQL), un wrapper de CLI o un servidor MCP propio. Mientras tanto, la defensa real es un usuario de base con permisos mínimos.
- **Pilar 4, jaula.** Del usuario separado y la regla de red por usuario ya se ocupa `bitgote setup` (fase 5b). Queda Landlock, seccomp y un namespace de red cuya única salida sea el proxy, que cierran los sockets Unix que nftables no ve y protegen los archivos del workspace.

## Más adelante

- Anti-inyección de órdenes: marcar lo que llega de afuera (respuestas de API, páginas, archivos) y exigir aprobación humana para acciones peligrosas que vengan de ahí.
- Websockets y respuestas en streaming.
- Desbloqueo con keyring del sistema o llave física.
- Comando para volver a la versión anterior de un secreto (el dato ya se guarda).
- **BitGoTe Assistant**: IA local opcional que ayuda a armar la política y explicar bloqueos. No ve valores ni decide.
- **BitGoTe Cloud / Teams** (de pago, modelo open core): políticas centralizadas, bóveda compartida y auditoría para equipos. El núcleo local sigue siendo open source y gratuito.

## Lo que BitGoTe no garantiza

La honestidad es parte del producto. El detalle va a `docs/threat-model.md`; lo principal:

- **No detecta inyecciones de prompt.** Limita lo que una inyección puede lograr: a dónde puede salir el tráfico, qué secreto se usa y con qué permiso.
- **Sin `bitgote setup`, el control de salida es cooperativo.** El proxy ve lo que pasa por `HTTPS_PROXY`. Un agente que lo ignora, abre un socket directo o usa SSH o DNS sale sin pasar por BitGoTe. Frena la exfiltración accidental y la que usa herramientas estándar, no un bypass deliberado. Con `setup`, una regla de nftables rechaza todo lo que el usuario del agente mande por la red salvo la conexión al proxy.
- **Lo que nftables no ve.** Los sockets Unix (el D-Bus del sistema, `systemd-resolved`, un socket de Docker abierto a todos): por ahí el agente puede sacar poco, pero no pasa por BitGoTe. Hay un solo usuario de agente y un solo puerto por máquina.
- **`bitgote run` comprueba el firewall solo hacia 127.0.0.1.** Antes de cada lanzamiento abre un puerto propio en 127.0.0.1 y, como `bitgote-agent`, intenta conectarse ahí: si la conexión llega, o si la prueba no puede correr, no lanza nada. Para eso ejecuta `bitgote` como el agente, así que tiene que estar instalado con `make install` (un binario en tu carpeta personal el agente no lo puede ejecutar). La salida a internet y por IPv6 no la prueba: eso se comprueba una vez a mano con los dos `curl` que imprime `setup`. La prueba encuentra una regla que falta, no un agente que ya está corriendo y la falsea.
- **Un host permitido es un canal.** Si el agente puede escribir en un servicio permitido (un repo de GitHub, un bucket), puede sacar datos por ahí. Se acota con `method` y `path`.
- El secreto queda atado a un servidor y una ruta, no a un campo puntual. Si la ruta permitida deja leer el valor de vuelta transformado de una forma rara, la redacción no lo tapa.
- Lo que el token permite leer, el agente lo lee. Hay que usar tokens de alcance mínimo.
- Si el agente corre con tu mismo usuario (sin `bitgote setup`), puede copiar `vault.age` (usa una passphrase larga), escribir en tu terminal o restaurar una copia vieja de la bóveda. Con `setup` es otro usuario y no llega a tu carpeta personal.
- Cada CLI de proveedor hay que probarlo con el proxy; `curl` siempre funciona.
- El borrado de memoria es un esfuerzo, no una garantía.
- Las bases de datos reales no están protegidas todavía (pilar 3).

## Desarrollo

```
make check     # gofmt, vet, tests con -race, test-kdf y govulncheck
make test      # tests con el tag bitgote_fastkdf (scrypt barato, solo para tests)
make test-kdf  # sin el tag: el factor real de la bóveda y que un binario con el tag no arranque
make build     # bin/bitgote
make install   # a /usr/local/bin, que es de root: el agente no puede reemplazar el binario
```

Dependencias, solo tres: `filippo.io/age`, `golang.org/x/term`, `go.yaml.in/yaml/v3`.

Documentación: [`docs/vision.md`](docs/vision.md) (visión completa, de octubre de 2026) · [`docs/plan-mvp.md`](docs/plan-mvp.md) (plan vigente) · [`CLAUDE.md`](CLAUDE.md) (reglas de trabajo).

---

## Notas para la web

Cómo se puede ir armando la landing a partir de este README. La regla del plan es publicar **repo y landing el mismo día**, con demo funcionando.

| Sección de la landing | Sale de | Cuándo se puede escribir |
|---|---|---|
| Hero: *"Firewall local para tus agentes de IA"* + bajada con secretos, tráfico saliente y acciones destructivas | Cabecera | Ya |
| El problema (inyección de prompt, exfiltración, caso Railway + Vercel) | "El problema" | Ya |
| Los cuatro pilares, con v0.1 y siguiente release marcados | "Los cuatro pilares" | Ya, con el estado de cada uno a la vista |
| Cómo funciona (diagrama) | "Cómo funciona" | Ya, como diagrama; falta la demo real |
| Ejemplo de política | "La política" | Ya |
| Qué garantiza y qué no | "Reglas" + "Lo que BitGoTe no garantiza" | Ya, completa con el threat model |
| Demo grabada: el agente intenta leer un secreto y sacar datos a un host ajeno, y falla | Fase 6 | Cuando el proxy y la CLI funcionen |
| Instalación y primeros pasos | Fase 5 | Cuando exista la CLI |
| Roadmap (siguiente release, más adelante) | "Siguiente release" + "Más adelante" | Ya, sin fechas |
| Lista de espera "BitGoTe Teams" | `vision.md` §13 | Ya |

Cuidado con el wording: "limita lo que una inyección puede lograr", no "evita" ni "detecta". Los pilares 3 y 4 se presentan como siguiente release, no como algo que ya protege.

Pendientes que afectan a la web: elegir la licencia del núcleo. El nombre ya está decidido: BitGoTe (Bit de tráfico, Go del lenguaje, Te de terminal). Se publica en GitHub Pages, sin dominio propio. Ojo: Google lo corrige a "BitGo", una empresa de custodia cripto que cotiza en bolsa.
