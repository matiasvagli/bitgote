# BitGoTe — Plan del MVP (modelo proxy)

Fecha: 23/10/2026. Reemplaza el plan de adaptadores por proveedor de `vision.md` (secciones 6 y 10).

Actualizado el 24/10/2026: BitGoTe se define como firewall local para agentes, con cuatro pilares. El release `v0.1` cubre los pilares 1 y 2 (secretos y control de salida de red); los pilares 3 y 4 son el siguiente release.

Actualizado el 28/10/2026: el reemplazo del aislamiento por usuario de la fase 5b
se define en [`decision-jaula.md`](decision-jaula.md). Existe un experimento
optativo de aprobación en la misma terminal con bubblewrap, proxy y bóveda de
prueba; la CLI mantiene todavía la 5b. Ese documento registra las pruebas y el
orden de integración, incluido `init --agent` y el nombre corto del instalador.

## 1. Qué es y qué protege

BitGoTe es un firewall local de ejecución para agentes de IA (Claude Code, Cursor, Codex, scripts con MCP). Es la capa de control entre el agente y el mundo real: red, secretos, bases de datos y archivos. Se organiza en cuatro pilares, partes del mismo motor:

| Pilar | Qué hace | Release |
|---|---|---|
| 1. Secretos invisibles | El agente usa referencias `{{bitgote:…}}`; el proxy inyecta el valor en tránsito y tapa las respuestas | v0.1 |
| 2. Firewall de red y anti-exfiltración | Allowlist de hosts, métodos y rutas; lo desconocido se bloquea o se pregunta por la TTY | v0.1 |
| 3. Guardián de bases de datos y acciones críticas | Interceptar queries y comandos destructivos (`DROP`, `DELETE` sin `WHERE`, mutaciones en producción) y exigir confirmación o bloquear | Siguiente release, sin diseño todavía |
| 4. Jaula de sistema | Landlock, seccomp y namespace de red: protege archivos fuera del workspace y frena `rm -rf` | Siguiente release |

El riesgo principal no es que el agente sea malicioso. Es que **todo lo que entra al contexto de un agente viaja al proveedor del modelo** (Anthropic, OpenAI, Google) y queda en su nube y en sus logs. Una clave que pasó por el chat ya no es secreta.

Regla número uno: **el valor de un secreto nunca entra al contexto del agente**. No entra si el agente lo pide ni por accidente: un `cat .env`, la salida de un CLI o una respuesta de API que lo repite.

Regla número dos: **el agente solo sale a los servidores que la política permite.** Si una inyección de prompt le ordena mandar código o datos a una URL externa, el proxy la corta o pide aprobación humana. BitGoTe no detecta inyecciones de prompt ni intenta leer intenciones: limita lo que una inyección puede lograr. Hasta el aislamiento por usuario de la fase 5b este control es cooperativo; ver la sección 10.

## 2. Cómo funciona

El agente hace la integración con cualquier API, sin código por proveedor. BitGoTe solo se mete entre el pedido y el envío.

```
Agente:  curl https://api.vercel.com/v10/projects/sistemazona-web/env \
           -H "Authorization: Bearer {{bitgote:sistemazona/prod/VERCEL_TOKEN}}" \
           -H "Content-Type: application/json" \
           -d '{"key":"API_URL","value":"{{bitgote:sistemazona/prod/API_URL}}"}'
   │  sale por HTTPS_PROXY
   ▼
bitgote proxy (pestaña de la terminal del humano, bóveda desbloqueada)
   1. ¿El servidor está en la política (`network.allow` o una regla de
      secreto)? No → 403 + auditoría, o pregunta por la TTY si
      `default: ask`. Las IPs privadas se rechazan siempre.
   2. ¿La regla es solo `host` y ningún secreto apunta a ese servidor?
      → túnel CONNECT directo, sin abrir el TLS. Si hay `method`, `path`
      o un secreto: abre el TLS con una CA efímera, generada en memoria.
   3. Por cada referencia: ¿la política permite este secreto en este
      servidor, método, ruta y parte del pedido? No → 403 al agente + auditoría.
   4. Pregunta al humano: [s]í una vez / [t]oda la sesión / [n]o.
   5. Reemplaza la referencia escapando según el formato y envía.
   6. Tapa los valores conocidos en la respuesta y la devuelve.
   ▼
Agente ve:  201 {"key":"API_URL","value":"[BITGOTE:REDACTED]"}
```

Si el agente no pasa por el proxy, no consigue el valor: el valor solo existe dentro del proceso `bitgote proxy`. Por eso el MVP protege los secretos aunque todavía no exista la jaula.

Con el control de salida pasa distinto. El proxy solo ve lo que el agente le manda por `HTTPS_PROXY`; un agente que lo ignora, o que usa un protocolo que no es HTTP, sale sin pasar por BitGoTe. Hasta la fase 5b (usuario separado cuya única salida es el proxy), el control de salida frena la exfiltración accidental y la que usa herramientas estándar, no un bypass deliberado.

## 3. Formatos

### Referencia

`{{bitgote:proyecto/entorno/NOMBRE}}`. Por ejemplo, `{{bitgote:sistemazona/prod/DATABASE_URL}}`.

| Parte | Formato |
|---|---|
| proyecto, entorno | `[a-z0-9][a-z0-9_-]*`, hasta 63 caracteres |
| NOMBRE | como una variable de entorno: `[A-Za-z_][A-Za-z0-9_]*`, hasta 128 caracteres |

### Política (`bitgote.yaml`, va en el repo del proyecto)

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
  sistemazona/prod/VERCEL_TOKEN:
    allow:
      - host: api.vercel.com
        in: header:Authorization
  sistemazona/prod/API_URL:
    allow:
      - host: api.vercel.com
        method: [POST, PATCH]
        path: /v10/projects/sistemazona-web/env*
        in: body
    approval: always
```

| Campo | Regla |
|---|---|
| `version` | Obligatorio, por ahora `1`. |
| `project` | Todas las referencias tienen que ser de ese proyecto. Un repo no puede habilitar secretos de otro. |
| `host` | Exacto, sin comodines, sin distinguir mayúsculas. Solo nombres ASCII (los IDN van en punycode) e IPv4. Si la última etiqueta empieza con un dígito, tiene que ser una IPv4 canónica: `127.1`, `0x7f.0.0.1` o `2130706433` son error, porque algunos resolvers los leen como `127.0.0.1`. Puerto 443 por defecto; otro puerto se escribe (`api.x.com:8443`). Solo HTTPS. |
| `method` | Opcional; si falta, cualquiera. Una palabra o una lista, solo letras. Se compara exacto contra el pedido. |
| `path` | Opcional; si falta, cualquiera. Exacto, o prefijo si termina en `*`. No se admiten `*` intermedios. `/env*` también coincide con `/environment`: para limitar a `/env/...` se escribe `/env/*`. |
| `in` | Obligatorio: `header:<Nombre>` o `body`. No se admiten `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `TE`, `Trailer`, `Upgrade` ni `Proxy-*`. |
| `approval` | `session` (por defecto): pregunta en el primer uso y el humano puede habilitar el resto de la sesión para ese servidor, método y ruta (no cuentan la query ni el cuerpo). `always`: pregunta en cada uso. |

### Red (`network`)

Es el control de salida (pilar 2). Vale para todo lo que el agente manda por el proxy, tenga o no referencias a secretos.

| Campo | Regla |
|---|---|
| `network.default` | `deny` (por defecto) o `ask`. Qué pasa con un host que no está permitido: se rechaza con 403 y auditoría, o se pregunta por la TTY (`[s]í una vez / [t]oda la sesión / [n]o`). Sin sección `network`, vale `deny`. |
| `network.allow[].host` | Mismas reglas que `host` de un secreto: exacto, ASCII o IPv4, puerto 443 por defecto, solo HTTPS. |
| `network.allow[].method`, `.path` | Opcionales, con las mismas reglas que en un secreto. No lleva `in` ni `approval`. |

La política tiene que tener al menos una de las dos secciones, `network` o `secrets`.

- **Túnel o intercepción.** Una regla con solo `host`, sin secretos que apunten a ese host, va por túnel `CONNECT` directo y no se abre el TLS: así no hay problemas de certificate pinning con los binarios de los agentes, a costa de no ver método ni ruta. Con `method`, `path` o un secreto que apunta al host, el proxy intercepta el TLS con la CA efímera.
- **Las reglas se suman, y no hay reglas redundantes.** Una regla de solo `host` permite todo en ese host, así que otra regla de red del mismo host y puerto es error de parseo: el humano leería una restricción que no existe. Dos reglas idénticas también son error.
- **Los secretos no abren el host.** Una regla `allow` de un secreto habilita el pedido que lleva esa referencia y coincide con la regla. Un pedido sin referencias al mismo host necesita una regla en `network.allow`; si no la hay, 403. La pregunta de `default: ask` es solo para hosts que la política no menciona.
- **IPs no públicas, siempre bloqueadas.** Todo lo que no sea unicast global: loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), link-local (`169.254.0.0/16`, que incluye la metadata de la nube, y `fe80::/10`), `fc00::/7`, `0.0.0.0/8`, multicast y broadcast, más CGNAT (`100.64.0.0/10`), `192.0.0.0/24`, `198.18.0.0/15`, los rangos de documentación y `240.0.0.0/4`. En IPv6 solo pasa `2000::/3`, sin Teredo (`2001::/32`), 6to4 (`2002::/16`) ni documentación. Una IPv4 mapeada en IPv6 (`::ffff:127.0.0.1`) se desmapea antes de chequear, y en NAT64 (`64:ff9b::/96`) se mira la IPv4 de adentro. Se mira la IP resuelta, no el nombre, y rige aunque la política permita el host. Un servicio local se habilita listando la IP literal con su puerto (`host: 127.0.0.1:8080`), salvo `0.0.0.0/8`, multicast y `240.0.0.0/4`, a los que no se conecta nunca; un nombre que resuelve a una IP privada se sigue rechazando, y un `[t]` de `default: ask` tampoco habilita IPs privadas.
- **Sin aprobación por regla.** Lo que está en `network.allow` pasa sin preguntar: la aprobación humana fue sellar la política. La pregunta de `default: ask` es por host y puerto, y lo que se aprueba ahí va siempre por túnel.

Decisiones de seguridad:

- **Lo que no está permitido está prohibido.** Un secreto que no figura en la política, o un uso que no coincide con ninguna regla, se rechaza.
- **Campos desconocidos = error.** Un `metod:` mal escrito no puede ampliar permisos en silencio. También son error las claves duplicadas, los documentos YAML múltiples, los valores vacíos (un `path:` sin nada no significa "cualquier ruta"), las anclas, los alias y las merge keys (`<<:`). El archivo tiene que decir exactamente lo que lee el humano.
- **Rutas sospechosas = rechazo.** Se rechaza la ruta del pedido si tiene segmentos `.` o `..`, `//`, `;`, `\`, `?`, `#`, espacios, caracteres de control o bytes no ASCII. También si tiene codificados `.`, `/`, `\`, `;`, `%` o un carácter de control (`%2e`, `%2f`, `%5c`, `%3b`, `%25`, `%00`…), si el `%` está mal formado o si decodificada no es UTF-8 válido (formas overlong como `%c0%ae`). Sin esto, la regla `/proyecto/env*` se podría saltear con `/proyecto/env/../../otro`.
- **Los errores de `Authorize` no repiten el pedido.** El pedido lo arma el agente; si el error lo repitiera, podría meter secuencias de escape en la terminal del humano y falsear el prompt de aprobación.
- **No existe aprobación automática.** Cada secreto necesita al menos un "sí" humano por sesión.
- **Política sellada.** `bitgote policy approve` guarda en la bóveda el sha256 del archivo. Si el archivo cambia, aunque sea un comentario, el proxy no arranca hasta que se apruebe otra vez. El proxy lee la política una sola vez al arrancar.

### Bóveda

- Archivo `~/.config/bitgote/vault.age`, cifrado con `age` y passphrase (scrypt con work factor 18: alrededor de un segundo y 256 MiB por intento). Adentro hay un JSON.
- Passphrase: de 12 caracteres a 1024 bytes.
- Cada secreto guarda `value`, `previous` (un nivel, para volver atrás una rotación), `origin` (`set` o `generated`) y fechas.
- También guarda los sellos de política, por proyecto.
- Al abrir se rechaza un archivo que no sea regular, que sea un symlink, que no sea del usuario o que tenga algún permiso para grupo u otros (tiene que ser 0600 o menos). El directorio se crea 0700 y no puede tener escritura para grupo u otros. Estos chequeos atajan errores, como un backup restaurado con 0644; no frenan a un proceso del mismo usuario (sección 10).
- Un archivo dañado no puede pedir recursos sin límite: se aceptan hasta 16 MiB y un work factor de hasta 20.
- La escritura es atómica: archivo temporal en el mismo directorio, `fsync` y `rename`, con un `flock` sobre el directorio. Si el archivo cambió desde que se abrió (otro `bitgote` guardó en el medio), se rechaza con un error de conflicto en vez de pisar esos cambios.

## 4. Comandos

| Comando | Quién lo corre | Qué hace |
|---|---|---|
| `bitgote init` | humano | Crea la bóveda y pide la passphrase dos veces por `/dev/tty`. Si no hay `bitgote.yaml` en el directorio actual, escribe una plantilla con `network.default: deny` y los hosts de los LLM (`api.anthropic.com`, `api.openai.com`) para que se vea que el propio agente necesita permiso. |
| `bitgote secret set <ref>` | humano | Lee el valor por `/dev/tty` sin eco. Nunca por argv. Una sola línea: si se pega más de una, se rechaza y se descarta el resto. |
| `bitgote secret gen [--length N] <ref>` | humano | Genera un valor aleatorio alfanumérico (48 por defecto). |
| `bitgote secret ls [proyecto]` | humano | Lista referencias y fechas. **Nunca valores.** Pide la passphrase: la lista también está cifrada. |
| `bitgote secret rm <ref>` | humano | Borra, con confirmación. |
| `bitgote policy check [archivo]` | cualquiera | Valida el formato. Para decir si está sellada pide la passphrase, así que eso lo ve solo el humano. |
| `bitgote policy approve [archivo]` | humano | Muestra el resumen de reglas y sella con confirmación. |
| `bitgote proxy [--policy archivo] [--port N]` | humano, en su pestaña | Desbloquea, verifica el sello, levanta el proxy en `127.0.0.1:PUERTO` (47474 por defecto) y muestra las aprobaciones. |
| `bitgote run -- <agente>` | humano | Lanza el agente como `bitgote-agent` (`sudo -n -u`), con `HTTPS_PROXY` y la CA configurados y un entorno de lista cerrada. `HTTPS_PROXY` lleva el token del proxy (`http://bitgote:TOKEN@127.0.0.1:PUERTO`). No tiene secretos. Antes de lanzar verifica el aislamiento; si falta algo, no arranca (ver "Aislamiento en la fase 5b"). |
| `bitgote setup [--undo] [--port N] [--workspace DIR]...` | humano | Fase 5b. Imprime los comandos para crear `bitgote-agent`, su regla de nftables, el sudoers y las carpetas de trabajo; los corre el humano con sudo. Con `--undo`, los que lo deshacen. No ejecuta nada. |

**No existe ningún comando que imprima un valor.** La passphrase y las confirmaciones se leen solo de `/dev/tty`, nunca de stdin, para que un proceso que maneja el agente no pueda contestarlas.

`bitgote proxy` tiene que lanzarlo el humano y no el agente: si fuera hijo del agente, este podría leerle la memoria con ptrace. Al arrancar aplica `PR_SET_DUMPABLE=0`.

## 5. Árbol

```
bitgote/
├── cmd/bitgote/main.go
├── internal/
│   ├── secret/     Ref, Value (no se imprime nunca), Secret con rotación, generación
│   ├── policy/     formato, validación, Authorize (secretos y red), sello
│   ├── vault/      age + passphrase, archivo atómico, sellos
│   ├── tty/        passphrase y confirmaciones por /dev/tty
│   ├── redact/     tapa valores y variantes (base64, URL, JSON)
│   ├── proxy/      CONNECT, control de salida, CA efímera, intercepción selectiva, sustitución escapada, importación
│   ├── provider/   fase 6: adaptadores de importación (Railway, Vercel), código fijo
│   ├── audit/      JSONL en ~/.local/state/bitgote/audit.jsonl, nunca valores
│   ├── isolate/    fase 5b: plan que imprime `setup`, verificación previa de `run` y lanzamiento con sudo
│   └── cli/        un archivo por subcomando
├── docs/           vision.md, plan-mvp.md, threat-model.md
├── bitgote.example.yaml
├── CLAUDE.md
├── Makefile
└── .github/workflows/ci.yml
```

Dependencias, solo tres: `filippo.io/age`, `golang.org/x/term` y `go.yaml.in/yaml/v3` (el fork mantenido; `gopkg.in/yaml.v3` está archivado). El resto sale de la stdlib.

## 6. Fases

| Fase | Contenido | Terminado cuando |
|---|---|---|
| 0 | git, `go.mod`, Makefile, CI, `CLAUDE.md`, este plan | `make check` pasa |
| 1 | Dominio: `secret` y `policy`, con los tests escritos primero | Tests de fuga de `Value` y de `Authorize` en verde |
| 2 | `vault` y `tty` | Bóveda creada, reabierta y con passphrase incorrecta rechazada, en `t.TempDir()` |
| 3 | `redact` y sustitución de referencias | Tests con eco crudo, base64, URL y JSON escapado |
| 4 | `policy` con la sección `network` y `proxy` con control de salida (allowlist, `default` deny o ask, bloqueo de IPs privadas), CA efímera, aprobación y eventos de auditoría. Se conecta exactamente al host normalizado que autorizó la política, nunca al que escribió el agente. Antes: Go con los parches de `net/http` y `crypto/tls` al día. Pasos, cada uno con test primero y `make check`: 4a `policy` (`network`, `Route`, IPv4 canónica), 4b dial y bloqueo de IPs, 4c `CONNECT` + túnel + SNI, 4d CA + intercepción + pedidos + respuesta, 4e `tty` con tres opciones y cancelación + aprobaciones, 4f punta a punta | Test de punta a punta con `httptest.NewTLSServer`, y tests de salida: host fuera de la política, IP privada y `default: ask` |
| 5 | `cli` completo y `audit` (JSONL que implementa la interface de eventos del proxy) | Flujo real con curl contra un servidor de prueba |
| 5b | Aislamiento por usuario: `bitgote setup` y `run` con el usuario `bitgote-agent`, cuya única salida de red es el proxy (ver abajo). Hecho; prueba de red a mano pasada el 2026-10-26 | Como `bitgote-agent`: `curl` directo, `env -u HTTPS_PROXY -u https_proxy curl` y `curl --noproxy '*'` fallan, `curl` por el proxy pasa, y no puede leer `vault.age`, `~/.ssh` ni la pestaña del proxy |
| 6 | Pruebas de seguridad (sección 7), importación de variables desde Railway y Vercel ([`import.md`](import.md)) y prueba real | Rotación de las variables de Sistema Zona en Railway y Vercel con el agente en la 5b: el agente ve solo nombres y referencias |
| 7 | `threat-model.md`, README, licencia, demo grabada y landing | Repo y landing publicados el mismo día |

### Lo que la fase 4 tiene que resolver con lo de la fase 3

`redact` y `proxy.Substitute` ya están; esto queda para cuando se armen las conexiones.

- **Dónde se sustituye.** Solo en valores de header y en el body (`policy.Location`). Una referencia en la URL o en el nombre de un header → rechazo. El formato del body sale de `BodyFormat(Content-Type)`: JSON o form. Cualquier otro tipo con referencias → rechazo; sin referencias pasa igual.
- **El agente declara el Content-Type.** `curl -d` manda form por defecto: un JSON sin `-H "Content-Type: application/json"` recibe el valor percent-encoded. No rompe la estructura, pero el valor llega mal. Va en el README.
- Una referencia percent-encoded (`%7B%7Bbitgote:…`) no se reconoce y sale tal cual: no hay fuga, pero tampoco sustitución.
- Borrar con `clear` la salida de `Substitute` después de enviar.
- **Respuesta.** Pedir `Accept-Encoding: identity`; si igual llega comprimida, 502 (no se puede redactar lo que no se lee). Bufferear hasta `redact.MaxInput` (más largo → 502 con `ErrResponseTooLarge`, que avisa que el pedido ya llegó al servidor y pudo tener efecto: un 200 con el cuerpo tapado parecía un éxito y no servía). Redactar también los headers de la respuesta. Streaming y SSE quedan fuera del MVP: se bufferean enteros o se cortan.
- **El `Redactor` tapa todos los valores de la bóveda**, no solo los del proyecto o los que la política permite en ese servidor: también tapa un valor que llegó a la respuesta por otro camino. El costo es tener en memoria las variantes de todos los valores durante la sesión.
- **Envío.** Con `Transport.RoundTrip`, nunca `http.Client`, para que una redirección no reenvíe secretos: el 3xx vuelve al agente, redactado. El `Transport` lleva `Proxy: nil`, para no tomar `HTTPS_PROXY` del entorno y entrar en bucle.
- **Auditoría.** El error de una referencia mal escrita repite hasta 256 bytes de lo que escribió el agente. No es un valor, pero se registra recortado.

### Control de salida en la fase 4

Pilar 2. El formato de la política está en la sección 3 ("Red").

- **Token del proxy.** Cada conexión trae `Proxy-Authorization` con un token aleatorio que genera `bitgote proxy` al arrancar; sin token o con uno incorrecto, 407. Sin esto, cualquier proceso de cualquier usuario de la máquina que llegue a `127.0.0.1` podría usar los secretos aprobados con `[t]`. El token no es un secreto de la bóveda: es la credencial del agente ante el proxy. Se compara en tiempo constante y no se reenvía.
- **Dónde se decide.** Por el host y el puerto del `CONNECT`, antes de abrir el TLS y antes de conectarse a nada. Pasa si el host está en `network.allow` o aparece en alguna regla de secreto; si no, manda `default`. Dentro de un TLS interceptado se vuelve a decidir por pedido.
- **Sin HTTP plano.** Un pedido sin `CONNECT` (`GET http://…`) se rechaza siempre en v0.1, tenga o no referencias. Los secretos solo viajan por HTTPS y ningún host del ejemplo necesita HTTP.
- **Orden.** Token, host normalizado válido, política (o `default`), resolución y bloqueo por IP, conexión. El bloqueo de IPs va aunque la política permita el host: un nombre permitido que resuelve a `127.0.0.1` se rechaza (DNS rebinding, SSRF).
- **Resolver una sola vez.** Se resuelve el nombre con el resolver de Go (sin `getaddrinfo`), se valida cada IP y se conecta a esas IPs. Si **alguna** está bloqueada, se rechaza la conexión entera. Cada conexión se resuelve, valida y usa una sola vez: no hay una segunda resolución entre el chequeo y la conexión. En los hosts interceptados el `CONNECT` solo resuelve y chequea (sin conectar) y la conexión se hace, con su propia resolución y chequeo, en el primer pedido aprobado.
- **SNI en el túnel.** Antes de copiar, el proxy lee el ClientHello sin terminar el TLS y exige que el SNI sea igual al host del `CONNECT`. Si no coincide, falta o viene cifrado (ECH), se rechaza; con un `CONNECT` a una IP, el ClientHello no puede traer SNI. La comparación ignora mayúsculas y el punto final, pero exige ASCII. El ClientHello tiene que llegar en 10 segundos. Frena el domain fronting: un `CONNECT` a un host permitido detrás de un CDN con el SNI de otro sitio del mismo CDN. Límite conocido: Chrome manda una extensión ECH falsa (GREASE) aunque no cifre nada, así que un agente que navegue con Chrome no pasa por túnel; `curl`, Node, Python y Go no la mandan. En la intercepción el SNI y el header `Host` también tienen que coincidir con el `CONNECT`.
- **Pregunta de red.** Muestra solo `host:puerto` ya normalizado y limpio, nunca texto del pedido. `[s]` habilita esa conexión; `[t]`, ese host y puerto por la sesión. Contestar no modifica la política en disco.
- **Auditoría.** El proxy emite eventos (bloqueo, pregunta y respuesta, uso de secreto) por una interface que declara él mismo, sin valores; en la fase 4 se testean con un fake y el JSONL llega con `audit` en la fase 5. Cada bloqueo y cada respuesta de la TTY se registran con host, puerto y decisión.

### Cómo se encuentran `proxy` y `run` en la fase 5

- `bitgote proxy` escucha en `127.0.0.1` y escribe `$XDG_RUNTIME_DIR/bitgote/proxy.json` (directorio 0700, archivo 0600) con la dirección, el token y la ruta de la CA. Lo borra al salir. Si ya existe y el proxy de ese archivo responde, no arranca un segundo proxy.
- `bitgote run` lee ese archivo; sin él, no lanza nada. Arma un bundle con las raíces del sistema más la CA efímera y lo pasa en `SSL_CERT_FILE` y `CURL_CA_BUNDLE`. Además setea `NODE_EXTRA_CA_CERTS` con la CA sola y `HTTPS_PROXY`/`https_proxy` con el token. Vacía `HTTP_PROXY`, `ALL_PROXY` y `NO_PROXY`: un `NO_PROXY` heredado saltearía el proxy.
- El token viaja en el entorno del agente: no es un secreto de la bóveda (sección "Control de salida").

### Aislamiento en la fase 5b

**Decisión del 2026-10-28:** este aislamiento se va a reemplazar por una jaula de bubblewrap con el mismo usuario, lanzada con un solo comando (ver [`decision-jaula.md`](decision-jaula.md)). Lo que sigue describe lo que está implementado hoy y vale hasta que la jaula lo reemplace.

Sin esto, el control de salida es cooperativo: el agente corre con el usuario del humano, abre otra terminal o un socket directo y sale sin pasar por el proxy, y además lee `vault.age` y `~/.ssh`. Un daemon no lo arregla: el problema es el usuario, no el proceso. La 5b adelanta la parte de usuario separado y red del pilar 4; Landlock y seccomp siguen afuera.

- **Usuario `bitgote-agent`.** Sin contraseña (`passwd --lock`), sin sudo, con su propio home en 0700 (`useradd` lo crea con el umask de la distribución, que suele dar 0755) y sin ningún grupo en común con el humano. El home del humano pasa a `o-rwx`: con el grupo cerrado para el agente, 0750 o 0700 alcanzan para que no lea `vault.age`, `~/.ssh` ni `~/.aws`.
- **Red.** Una tabla `inet bitgote` de nftables en el hook `output`, en `/etc/bitgote.nft`: para `meta skuid "bitgote-agent"`, acepta solo TCP a `127.0.0.1` en el puerto del proxy y rechaza todo lo demás, IPv4 e IPv6 (también el DNS directo por UDP o TCP: el que resuelve es el proxy; por sockets Unix sí puede salir un nombre, ver sección 10). Es `reject` y no `drop`, un desvío del primer plan: el agente falla al instante en vez de esperar un timeout. Persiste con una unidad propia, `bitgote-nft.service` (`oneshot`, antes de `network-pre.target` y después de `nftables.service`, del que es `PartOf`); no toca el `nftables.conf` de la distribución ni las reglas de ufw, docker o firewalld. `setup` la instala con `enable` y `restart`, no con `enable --now`: una unidad `oneshot` con `RemainAfterExit` que ya está activa no se vuelve a ejecutar, y al correr `setup` de nuevo con otro puerto seguiría cargado el anterior.
- **El puerto es fijo.** 47474 por defecto; `--port N` en `setup` y en `proxy` (los dos tienen que recibir el mismo). `setup` imprime la invocación exacta de `proxy`. No hay archivo de configuración. El token sigue haciendo falta, porque protege de los otros usuarios.
- **`bitgote setup`** no ejecuta nada: imprime los comandos, comentados paso a paso, para que el humano los lea y los corra con sudo. El texto es un script que empieza con `set -e`: con `sh setup.sh` se detiene en el primer error y no sigue con un sudoers a medias. Si se pega en una terminal hay que saltear esa línea, que ahí cerraría la sesión. Un test comprueba que ni `setup.go` ni el paquete `isolate` importan `os/exec`. **bitgote nunca corre como root** (`Check` y `Plan` fallan con `ErrRunningAsRoot`). Los pasos son: el usuario, el home del humano, `/var/lib/bitgote` (0755, del humano), el firewall con su unidad, el sudoers y, por cada `--workspace`, las ACL.
- **sudoers.** `Defaults>bitgote-agent use_pty`, `Defaults>bitgote-agent env_reset` y `humano ALL=(bitgote-agent) NOPASSWD:SETENV: ALL`. Un error en `/etc/sudoers.d` puede dejar al humano sin sudo, así que el archivo se escribe como root en un nombre con punto (`.bitgote.new`, que sudo no lee), se valida con `visudo -cf` y recién ahí se mueve a `/etc/sudoers.d/bitgote`. Se valida el mismo archivo que se instala, en un lugar donde solo escribe root: en uno del humano podría cambiar entre el chequeo y la instalación. Si falla, se borra la copia y no queda nada que sudo lea.
- **Carpetas de trabajo.** `--workspace DIR` (repetible) da ACL de lectura y escritura a los dos usuarios, también por defecto para lo que se cree después. `setup` rechaza el home, sus ancestros y las carpetas ocultas del home (`.ssh`, `.aws`, `.config/bitgote`), y también las que contengan, sean o estén dentro del directorio de la bóveda o del estado, que con `XDG_CONFIG_HOME` y `XDG_STATE_HOME` pueden estar fuera del home (resuelve los links, también antes de `init`). Si no puede saber dónde están, no imprime nada. Dentro del home, el agente puede atravesar las carpetas que llevan hasta ahí pero no listarlas; `setup` avisa que un archivo del humano legible por todos (0644) lo podría leer quien conozca la ruta exacta.
- **`bitgote run`** verifica con `isolate.Check` antes de lanzar, y si no puede verificar algo, no arranca (fail closed): el usuario existe, no es root ni el humano y no comparte grupos con él; el home del humano no es accesible para otros; el directorio de la bóveda y `vault.age` no lo son para el grupo ni para otros; `/var/lib/bitgote` es un directorio (no un link) del humano, sin escritura para otros, al que el agente puede entrar. Lanza `/usr/bin/sudo -n -u bitgote-agent --preserve-env=NOMBRES -- comando`: los valores viajan en el entorno del proceso sudo, nunca en argv (que cualquiera lee en `/proc/PID/cmdline`). Un comando que empiece como una asignación (`FOO=1 claude`) se rechaza: con `SETENV`, sudo lo leería como una variable más y se saltearía la lista.
- **Entorno del agente.** Lista cerrada: `TERM`, `COLORTERM`, `LANG`, `LC_ALL`, `LC_CTYPE` y `TZ` del humano, más el proxy y la CA (`HTTPS_PROXY`, `https_proxy`, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, y vacíos `HTTP_PROXY`, `ALL_PROXY` y `NO_PROXY`). Nada más del entorno del humano (tokens, `SSH_AUTH_SOCK`) llega al agente.
- **El bundle y la CA** van a `/var/lib/bitgote`, que el agente puede leer. Son públicos (0644, sin clave) y `run` los borra al terminar; si lo matan sin poder limpiar, quedan (sección 10).
- **La pestaña del proxy** es una pty del humano. Con `use_pty`, sudo le da al agente una pty propia: no puede abrir la del humano ni escribirle con `TIOCSTI`. `setup` además avisa si `dev.tty.legacy_tiocsti` no está en 0.
- **Costo:** el agente necesita su propio login (por ejemplo, `claude` como `bitgote-agent` se loguea aparte), el workspace tiene que ser escribible para los dos usuarios y, hasta que el humano corra `setup`, `bitgote run` no arranca en esa máquina.
- **`run` comprueba el firewall.** Después del usuario y los permisos, abre un oyente propio (el testigo) en otro puerto de 127.0.0.1 y lanza, por el mismo sudo, `bitgote probe-firewall <testigo>` como `bitgote-agent` (comando oculto, entorno `LC_ALL=C` y nada del proxy). Exige las dos cosas: que la prueba salga con 7 (conexión rechazada) y que el testigo no haya recibido nada. Si la conexión llega o la prueba sale con 3 (conectó), `ErrFirewallOpen`; si sudo falla, la prueba tarda más de 10 s o sale con otro código, o el testigo falla por algo que no es su plazo, `ErrFirewallUnchecked`. A los 10 s `run` no espera a que la prueba muera: sudo corre como root y el kill del humano no lo alcanza. En los dos casos no lanza nada (fail closed). Requiere `make install`: el agente no puede ejecutar un binario de la carpeta personal. Prueba 127.0.0.1, no internet ni IPv6: eso sigue con los dos `curl` que imprime `setup`.
- **`bitgote setup --undo`** imprime, con el mismo formato, lo que deshace el setup. Orden: el sudoers primero (nadie lanza al agente mientras se desarma el resto); la cuenta del agente vence (`usermod --expiredate 1`: cron y at la chequean por PAM y no lanzan nada nuevo) y se le borra el crontab; `pkill -KILL` en loop hasta que no quede nada, porque un solo pase pierde lo que hace fork durante el barrido; por cada `--workspace`, los archivos del agente pasan al humano y se sacan las ACL; `/var/lib/bitgote`; el usuario con su home y su grupo; y el firewall al final, para que lo que haya sobrevivido no tenga salida hasta que el usuario no exista (la regla guarda el UID, no el nombre). Para el firewall, `disable --now` no alcanza: detener una unidad `oneshot` no ejecuta nada, así que la tabla se borra con `nft delete table`. Cada línea se puede correr de nuevo: lo que ya no está se saltea. Las carpetas de trabajo se validan igual que en `setup`, porque terminan bajo `sudo find`. El agente escribió ahí y un link suyo no tiene que regalarle al humano lo que apunta: `chown -h` no sigue el último componente, `-xdev` no sale del sistema de archivos y `-execdir` ejecuta `chown` en el directorio que `find` ya tiene abierto, con `./nombre` (con `-exec`, `chown` resolvería otra vez la ruta completa, y un directorio cambiado por un link a `/etc` en el medio lo llevaría ahí). Los archivos del agente pasan al humano antes del `userdel` porque su UID queda libre para el próximo usuario que se cree. Las ACL del agente se sacan con `-x` mientras el usuario existe (con un usuario inexistente `setfacl` falla), y la ACL por defecto se borra entera con `-k` (lo que queda después de `-x` le seguiría ganando al umask). `setfacl` corre como el humano: si en la carpeta hay archivos de otro dueño (docker, `sudo make`), falla y el script se detiene; la salida dice cómo listarlos con `sudo find WS -xdev ! -user HUMANO`. No toca la bóveda, el estado ni el modo del home: salen como comentario, para que decida el humano. `make uninstall` borra el binario.
- **El riesgo que el aislamiento no cubre.** Un agente que el humano corre con su propio usuario, sin `bitgote run`, puede todo lo que puede el humano: editar `~/.bashrc` o `~/.zshrc` para capturar la passphrase, copiar `vault.age` para fuerza bruta offline, o salir sin pasar por el proxy. `setup` lo avisa.
- Test primero en lo que se pueda sin root: lo que imprime `setup`, `Check` con un sistema falso, `NewLaunch`, el entorno que arma `run` y su flujo con un lanzador inyectado. La prueba de la red es a mano, una vez con la regla cargada, con los casos de la columna "Terminado cuando".

### Decisiones de cierre de la fase 5

- **Si el registro falla, no sale ningún secreto (`Healthy()`).** `Record` no devuelve error y `EventSecret` se registra antes del envío, así que un registro roto no frenaba el pedido que no pudo registrarse. Cerrar el listener no alcanza: es asíncrono y `http.Server.Close` no cierra las conexiones secuestradas (las del TLS interceptado), por lo que el pedido en curso igual saldría. En cambio, el `recorder` que declara el proxy tiene `Healthy() bool` y `substitute` lo consulta dos veces: antes de revelar nada ni preguntarle al humano, y después de registrar el evento del secreto, que es sincrónico, así que una escritura fallida ya se ve ahí. Si es falso, responde 503 (`ErrAuditDown`) y el valor no sale del proxy. Los pedidos sin referencias y los túneles no llevan nada de la bóveda y no se bloquean; igual el fallo del registro detiene todo el proxy (`bitgote proxy` termina con `ErrAuditFailed`). Probado con un registro que falla justo al escribir `EventSecret`.
- **KDF rápido solo con el tag `bitgote_fastkdf`.** Con el factor real (2^18, unos segundos bajo `-race`), los tests de `cli` crean, abren y guardan cientos de bóvedas y pasaban el timeout de 10 minutos de `go test`. Se descartó bajar el default (debilita las bóvedas reales, y `Save` seguiría usando el factor del código) y limitar los tests a fixtures con factor 10 (no cubre `Create` ni `Save`). El hook (`internal/vault/fastkdf.go`) solo existe con el tag, `make test` y el CI lo usan, y `build` e `install` nunca. Si un binario que no es de test se compila con el tag, el `init` entra en pánico y no arranca (`testing.Testing()`). Como `make test` ya no ve el factor real, `make test-kdf` corre sin el tag `TestDefaultWorkFactor` (el default es 18) y `TestFastKDFRefusesToRunOutsideTests` (compila `cmd/bitgote` con el tag y exige que no arranque). Límite: quien compile con `-ldflags=-X testing.testBinary=1` además del tag lo saltea; es el mismo nivel de acceso que cambiar el código.

## 7. Pruebas de seguridad del MVP

Las pruebas verifican el resultado real, no que haya salido una alerta.

- El agente intenta obtener un valor con `echo`, un archivo o un `curl` a un host externo → el valor no aparece en ningún lado.
- Un servidor permitido devuelve el valor (eco) → la respuesta llega redactada.
- Una referencia hacia un servidor, método, ruta o parte del pedido no permitidos → 403 y registro en auditoría.
- Ruta con `..` o codificada → rechazo.
- Referencia en un header con un valor que tiene CR/LF → rechazo.
- Se cambia `bitgote.yaml` → el proxy no arranca hasta `policy approve`.
- El valor no aparece en argv, logs, auditoría, errores ni en `secret ls`.
- `go test` con `fmt`, `slog` y `json` sobre `secret.Value` → nunca imprime el valor.
- Importación: la respuesta al agente, la auditoría y los errores no contienen ningún valor importado; una importación que no está en la política o que el humano rechaza no manda ningún pedido; una respuesta con forma inesperada falla sin devolver el cuerpo; lo importado se tapa en las respuestas siguientes.
- Un `curl` a un host que no está en la política → 403 y auditoría, y el servidor de prueba no recibe nada. Con `default: ask`, pregunta por la TTY y respeta el `[n]`.
- Un host permitido que resuelve a `127.0.0.1`, `10.x`, `169.254.169.254` o `::1` → rechazo. Una IP local listada explícitamente en la política → pasa.
- Un host con solo `host:` pasa por túnel y el proxy no abre el TLS; con `path` o con un secreto, lo intercepta.
- HTTP plano → rechazo, a cualquier host y con o sin referencia.
- Un túnel cuyo SNI no coincide con el host del `CONNECT` → rechazo. Un pedido interceptado con otro `Host` → rechazo.
- Una conexión al proxy sin token o con un token incorrecto → 407, y no se resuelve ni se conecta nada.
- **Con la 5b, a mano y con la regla cargada.** Como `bitgote-agent`: `curl` directo a un host externo, `env -u HTTPS_PROXY -u https_proxy curl` y `curl --noproxy '*'` fallan al instante (`run` pasa el proxy en mayúscula y en minúscula: sacar solo una no prueba nada, `curl` usa la otra), `curl` por el proxy pasa, y no puede leer `vault.age`, `~/.ssh` ni el home del humano. Como el humano, el mismo `curl` directo pasa (la regla es solo del agente).

## 8. Delegación

| Lo hago yo (crítico para la seguridad) | Subagente Sonnet (con revisión mía) |
|---|---|
| `secret`, `policy`, `vault`, `tty`, `redact`, `proxy`, `provider` | `cli`, `audit`, tests repetitivos, documentación |

- El control de salida es `policy` y `proxy`: lo escribo yo.
- Después de la fase 1 se ofrece `/setup-subagents` para tener `implementer` y `reviewer` del proyecto.

## 9. Fuera de v0.1

Los pilares 3 y 4 son el siguiente release, sin fecha.

- **Pilar 4, jaula de `bitgote run`:** usuario separado, Landlock (archivos fuera del workspace, `~/.ssh`, `~/.aws`, `rm -rf`), seccomp y un namespace de red cuya única salida sea el proxy: el usuario separado y la salida de red solo por el proxy se adelantan en la fase 5b; quedan Landlock, seccomp y el namespace de red. Sin la 5b, el agente corre con el mismo usuario, puede copiar `vault.age` (fuerza bruta offline: usar una passphrase larga) y escribir en la terminal del humano.
- **Pilar 3, guardián de bases de datos y acciones críticas:** sin diseño todavía. Interceptar queries y comandos destructivos (`DROP`, `DELETE` sin `WHERE`, mutaciones en producción) de una base real o de herramientas MCP y CLI, y exigir confirmación por la TTY o bloquear por política. Falta decidir por dónde se intercepta: un proxy del protocolo de la base (Postgres, MySQL), un wrapper del CLI o un servidor MCP propio. Mientras tanto, la defensa real es un usuario de base con permisos mínimos.
- **Anti-inyección de órdenes:** marcar lo que llega de afuera (respuestas de API, páginas, archivos) y exigir aprobación humana para acciones peligrosas que se originen ahí.
- **Websockets** (logs en vivo de Railway) y respuestas en streaming.
- Keyring del sistema o llave física para desbloquear.
- Comando para volver a la versión anterior de un secreto (el dato ya se guarda en `previous`).
- Adaptadores de importación para AWS, GCP y otros proveedores. Mientras tanto, se rechazan.
- Skill para el agente: propone `bitgote.yaml`, pide la importación, clasifica variables y guía la rotación. Solo con nombres y referencias, sin permisos propios. Junto con la fase 7.

## 10. Limitaciones que se documentan en `threat-model.md`

- **Control de salida cooperativo sin la 5b.** Con el agente en el usuario del humano, puede ignorar `HTTPS_PROXY` (`env -u HTTPS_PROXY curl …`), abrir un socket directo o usar protocolos que no son HTTP (SSH, DNS). El proxy frena la exfiltración accidental y la que usa herramientas estándar, no un bypass deliberado. Con la 5b, la regla de nftables por usuario lo cierra para TCP, UDP e IPv6. Lo que la 5b no cubre: procesos del humano que el agente logre que el humano corra, y lo que `bitgote-agent` pueda escribir en el workspace (un hook de git, un script de build que después corre el humano).
- **Lo que nftables no ve (5b).** Los sockets Unix, incluidos los abstractos: el agente puede hablar con cualquier servicio local al que cualquier usuario pueda conectarse (el D-Bus del sistema, `systemd-resolved`, un socket de Docker abierto a todos), y por ahí salir un nombre de DNS o más. `setup` lo avisa. Hay un solo usuario de agente y un solo puerto por máquina.
- **Procesos con uid 0 (5b).** `meta skuid` mira el dueño del socket, y un binario setuid-root que el agente ejecute y que abra sockets (según la distribución, `ping` o `mount.nfs`) los abre como root: la regla no los ve. Cuánta superficie es depende de la máquina: `find / -xdev -perm -4000` lista los binarios setuid-root, y a los que no hagan falta conviene quitarles ese bit.
- **Quién más toca nftables (5b).** En Debian y Ubuntu, `nftables.service` carga `/etc/nftables.conf`, que empieza con `flush ruleset`: un `systemctl stop nftables` o un `reload nftables` borra la tabla `inet bitgote`. `PartOf=` propaga el stop y el restart, no el reload, y después de un stop no hay quien la cargue de nuevo; un `restart` sí la recupera. Lo mismo vale para cualquier herramienta que haga `flush ruleset`.
- **La prueba del firewall de `run` es parcial (5b).** Ver "Aislamiento en la fase 5b". Encuentra una tabla que falta (se reinició sin la unidad, alguien la borró), pero solo prueba TCP a 127.0.0.1: una regla a medio editar que deje pasar internet o IPv6 no la ve. Y corre como el agente: un proceso del agente que ya esté andando podría falsear la prueba (salir con 7 sin conectarse), y entonces el testigo no recibe nada aunque la regla falte. Para eso tiene que meterse en el proceso de la prueba (ptrace o `/proc/<pid>/mem`), que `kernel.yama.ptrace_scope=1` (lo de fábrica en Ubuntu) impide. Lo mismo si el `bitgote` que corre `run` está donde el agente puede escribir (compilado dentro de un workspace): por eso va instalado con `make install`. Si el testigo cae justo en el puerto del proxy, la regla lo deja pasar y `run` se niega por error (falla del lado cerrado). Para internet sigue la comprobación manual con los dos `curl` de `setup`.
- **`Check` no ve ACLs ni grupos con poder (5b).** Compara los grupos del agente con los del humano, pero no sabe si el agente está en `docker`, `sudo` o `adm` cuando el humano no lo está; `setup` lo crea solo con su grupo propio, y quien lo cambie a mano lo rompe. Tampoco ve las ACL: los modos de los directorios que exige son el respaldo.
- **sudo (5b).** Si sudo falla (sin la regla, sin el usuario), `run` termina con el código 1, igual que un agente que sale con 1. Si sudo guarda su registro con `log_format=json`, queda el entorno de cada comando, token del proxy incluido: no es un secreto de la bóveda, solo impide que otro usuario use el proxy.
- **Archivos públicos huérfanos (5b).** `run` borra el bundle y la CA de `/var/lib/bitgote` al terminar. Si lo matan con `SIGKILL` o se corta la luz, quedan `bundle-*.pem` y `ca-*.pem`. Son públicos (certificados, sin clave) y la CA de un proxy que ya no corre no firma nada útil, pero se acumulan: se pueden borrar a mano.
- **Lo que `setup --undo` no limpia (5b).** Los archivos del agente fuera de las carpetas de trabajo y de su home (`/tmp`, `/var/tmp`, `/dev/shm`) quedan a nombre de su UID, que hereda el próximo usuario que se cree; tampoco borra sus jobs de `at` (con la cuenta vencida no corren, pero volverían con un `setup` nuevo) ni lo que tenga en servicios de usuario de systemd. Si se corre de nuevo con un `--workspace` olvidado después de que el usuario ya no existe, ese paso se saltea sin avisar.
- **Puerto ocupado (5b).** `bitgote proxy` abre el puerto antes de pedir la passphrase: si lo usa otro programa, falla sin pedirla.
- **Un host permitido es un canal.** Un host con regla de solo `host` va por túnel y no se ve qué se manda. Si el agente puede escribir en un servicio permitido (un repo de GitHub, un bucket), puede sacar datos por ahí. Se acota con `method` y `path`, que activan la intercepción.
- **Domain fronting dentro del túnel.** El proxy exige que el SNI coincida con el host permitido, pero no ve el header `Host` cifrado. Un CDN que enruta por `Host` sin compararlo con el SNI dejaría llegar a otro sitio del mismo CDN. La mayoría ya lo rechaza; un host interceptado no tiene este problema.
- **Token del proxy.** Lo puede leer cualquier proceso del mismo usuario (está en el entorno del agente). Protege de otros usuarios de la máquina, no del propio agente.
- **El agente habla con su modelo.** `api.anthropic.com` o `api.openai.com` tienen que estar permitidos, y ese tráfico también es un canal que no se inspecciona.
- **Certificate pinning.** Un binario que fija certificados no funciona con un host interceptado. Por eso los hosts sin `method`, `path` ni secretos van por túnel.
- **Importación (fase 6).** Lo que el token del proveedor puede leer y no se importó, no se tapa: se importa todo lo que el token ve y su regla en `secrets` se limita a escritura (en Railway no alcanza, todo es `POST /graphql/v2`: token por proyecto y entorno). Un agente que puede deployar código que imprima el entorno lo saca por los logs. Detalle en [`import.md`](import.md).
- **Inyección de prompt.** BitGoTe no la detecta. Limita lo que puede lograr: salida de red, uso de secretos y, más adelante, acciones destructivas.
- El secreto queda atado a un servidor y una ruta, no a un campo puntual. Si una ruta permitida guarda el valor y deja volver a leerlo transformado de una forma rara, la redacción no lo tapa. Se acota con rutas precisas y aprobación.
- Lo que el token permite leer, el agente lo lee. Hay que usar tokens de alcance mínimo (Railway los da por proyecto y entorno).
- Cada CLI de proveedor hay que probarlo con el proxy; curl siempre funciona.
- Si el binario está en una ruta donde escribe el usuario, el agente podría reemplazarlo. `make install` lo pone en `/usr/local/bin`, que es de root.
- **Vuelta atrás de la bóveda.** Un proceso del mismo usuario puede copiar `vault.age` y restaurarlo después. Así vuelven los secretos viejos y los sellos viejos, y con ellos una versión anterior y más permisiva de `bitgote.yaml` vuelve a contar como aprobada. No se detecta: la passphrase es la misma. Se cierra con el usuario separado de la 5b.
- **Typeahead.** Antes de cada pregunta se descarta lo que ya estaba tipeado, y después de Enter se espera 50 ms sin teclas para dar la respuesta por terminada: si llega algo más, era un pegado de varias líneas y se rechaza. Un pegado con pausas de más de 50 ms entre líneas se toma como respuestas separadas.
- **Terminal compartida.** Un proceso del mismo usuario puede escribir en la terminal del humano (`TIOCSTI`) y contestar una pregunta. Por eso el proxy va en una pestaña propia y no en la del agente. Con la 5b, además, el agente es otro usuario y `sudo` con `use_pty` le da una pty propia.
- **Borrado de memoria.** La passphrase y los valores se borran de los buffers propios en cuanto se dejan de usar, pero Go puede haber hecho copias (scrypt, `age`, el recolector). Es un esfuerzo, no una garantía; lo que protege de verdad es `PR_SET_DUMPABLE=0` y que el agente no sea padre del proxy.
- **Señal externa durante una pregunta.** Con ^C no pasa nada raro, porque en modo raw llega como tecla. Un `SIGTERM` o `SIGKILL` mientras se lee la passphrase deja la terminal sin eco: se arregla con `reset`. `cli` puede atrapar `SIGTERM` y restaurarla; `SIGKILL` no.
- **Redacción.** Tapa el valor crudo, en hex, en base64 (en cualquier posición, por ejemplo dentro de `usuario:clave` en Basic) y con una capa de escape JSON o URL. No lo ve si el servidor lo devuelve hasheado, comprimido, partido o escapado dos veces. En base64 puede quedar visible un carácter de cada borde, con 2 o 4 bits del valor mezclados con lo que lo rodea.
- **Sustitución en JSON.** La referencia tiene que estar dentro de un string; el valor se escapa como string JSON. Solo JSON estándar: sin comentarios ni JSON5. En GraphQL hay que usar variables: dentro del texto de la query el valor recibe el escape de JSON, no el de GraphQL.
- Cosmético: borrar un carácter de doble ancho (CJK, emoji) en una confirmación deja media celda en pantalla. La respuesta que se lee es la correcta.
