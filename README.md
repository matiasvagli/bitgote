# BitGoTe 🥸

**Firewall local para tus agentes de IA.**

BitGoTe controla los secretos, el tráfico saliente y (en el siguiente release) las acciones destructivas de agentes como Claude Code, Cursor, Codex o scripts con MCP, con aprobación humana en tu terminal. Es la capa de control entre el agente y el mundo real: red, secretos, bases de datos y archivos.

> **Estado: en desarrollo.** Están hechos y testeados el dominio, la bóveda, el proxy y la CLI (`init`, `secret`, `policy`, `proxy`, `run`, `setup`), y el flujo completo se probó con `curl` contra un servidor TLS local. El aislamiento por usuario (fase 5b) se probó a mano con la red real. La importación de variables de Railway y Vercel (fase 6) está implementada y con tests, pero todavía no se probó contra los proveedores reales. Faltan las pruebas de seguridad de punta a punta y la prueba real rotando las variables de Sistema Zona. Este README dice qué hay, qué falta y qué va a haber, sin adelantar nada.

**Próximo aislamiento:** se decidió reemplazar el usuario separado por una jaula de bubblewrap. El spike original validó Claude con login persistente; el [experimento de PTY](experiments/ptyapproval/README.md) prueba aprobaciones en la misma terminal con el proxy y una bóveda reales de prueba, usando un agente sintético. Todavía no está integrado en `run`. Estado, interfaz acordada y pendientes: [decisión de la jaula](docs/decision-jaula.md).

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
| **1. Secretos invisibles** | El agente usa referencias `{{bitgote:…}}`; el proxy inyecta el valor real en tránsito y tapa las respuestas con `[BITGOTE:REDACTED]`. El valor no pasa por el agente en el uso normal; los límites (transformaciones arbitrarias, salida por un servidor permitido) están en [Lo que BitGoTe no garantiza](#lo-que-bitgote-no-garantiza). | v0.1 | Dominio, bóveda, redacción, sustitución, proxy y CLI hechos |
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
      "Toda la sesión" vale para esa referencia con el mismo servidor,
      método y ruta que viste, no para otros usos que la política permita.
      La query y el cuerpo no cuentan ni se muestran: un sí a `POST
      /v1/deploy` cubre cualquier cuerpo a esa ruta.
   5. Reemplaza la referencia escapando según el formato y envía.
   6. Tapa los valores conocidos en la respuesta y la devuelve.
   ▼
Agente ve:  201 {"key":"API_URL","value":"[BITGOTE:REDACTED]"}
```

El valor de un secreto solo existe dentro del proceso `bitgote proxy`.

**Con el proxy abierto no se escribe la bóveda.** El proxy carga la bóveda una vez, al desbloquearla, y arma la lista de valores a tapar en ese momento. Un `secret set`, `gen`, `rm` o `import-env` desde otra pestaña no le llegaría: el agente seguiría mandando el valor viejo y el nuevo no se taparía en las respuestas. `policy approve` tampoco: el proxy aplica la política que leyó al arrancar, y la bóveda quedaría aprobando otra. Por eso todos esos comandos se niegan si hay un proxy andando, y la rotación es: cerrar el proxy, cambiar el secreto, abrirlo de nuevo. Se chequea antes de pedir la passphrase y otra vez antes de guardar, por si el proxy se abrió mientras escribías. El primer chequeo también toma el lock que se explica abajo y lo suelta, así que si `$XDG_RUNTIME_DIR` apunta a un lugar donde no se puede crear `bitgote/` (una sesión con `su`, un contenedor), el comando falla ahí y no después de que tipeaste la passphrase y el valor. Sin `XDG_RUNTIME_DIR` no se chequea nada, porque tampoco puede andar un proxy. Si la información del proxy está dañada, también se niegan; la que dejó un proxy muerto no cuenta. El proxy lee la bóveda antes de anotar su dirección, así que el chequeo solo no alcanza: entre las dos cosas, el proxy tiene un `flock` sobre `$XDG_RUNTIME_DIR/bitgote`, y cada comando lo toma desde el último chequeo hasta que termina de guardar. Ninguno espera al otro: un proxy que está arrancando (por ejemplo, pidiendo la passphrase) hace que el comando se niegue, y un comando que está guardando hace que el proxy no arranque. En los dos casos se vuelve a correr.

**Cerrar el proxy corta lo que está en curso.** El servidor HTTP de Go, al cerrarse, no toca las conexiones que el proxy le tomó (túneles, interceptadas, importaciones) ni las preguntas que esperan en la terminal: un proxy cerrado seguiría pasando tráfico por los túneles abiertos y una pregunta vieja todavía podría contestarse con un sí. Por eso el proxy lleva la cuenta de esas conexiones y las cierra al terminar, retira las preguntas pendientes y rechaza todo pedido que llegue después. Un sí que llega mientras cierra cuenta como no. Antes de cerrar la auditoría espera, hasta 5 segundos, a que esos pedidos terminen: así cada pregunta retirada queda grabada como un no.

**Los tiempos del agente y del servidor se cuentan aparte de los del humano.** Un agente que promete un cuerpo y no lo manda, o un servidor que no termina de contestar, dejaban colgado el pedido sin límite. Ahora el cuerpo del pedido tiene que llegar en 30 segundos, y se lee entero antes de preguntar nada (si no llega, 408 y no se pregunta). El servidor tiene 2 minutos para la respuesta completa, encabezados y cuerpo (si no, 504, sin nada de la respuesta a medias). Ninguno de los dos corre mientras se espera tu sí: el del cuerpo termina antes de preguntar y el del servidor arranca después. La conexión al servidor se abre recién después de tu sí, no antes de preguntarte: así no queda una conexión quieta que el servidor cierre mientras decidís (antes, si tardabas más de un minuto, el pedido fallaba con 502 después del sí), y un pedido denegado no abre ninguna conexión. En los hosts interceptados, el `CONNECT` solo resuelve el nombre y chequea las direcciones; cada conexión las vuelve a resolver y chequear (un nombre que pasó el `CONNECT` y después apunta a la red local se rechaza con 403). Un fallo de conexión TCP llega como 502 dentro del túnel, no como respuesta al `CONNECT`; las direcciones bloqueadas y los fallos de DNS se siguen contestando al `CONNECT`. Un pedido sin referencias que la política permite abre la conexión sin preguntar. Las importaciones ya tenían su propio tope de 60 segundos. Los túneles (hosts sin secretos) se conectan en el `CONNECT` y no se tocan: ahí el proxy no lee el tráfico. El costo: una API interceptada que tarde más de 2 minutos en contestar, o que mande la respuesta de a poco (streaming), se corta.

**"Toda la sesión" vale para lo que viste, no para todo lo que la política permite.** Antes, un [t] quedaba guardado por secreto y servidor: aprobar `GET /v1/projects` dejaba ir el mismo token a `DELETE /v1/projects/x` sin volver a preguntar, siempre que la política lo permitiera. No era un salto de la política, pero el humano aprobaba algo más amplio que lo que le mostraron. Ahora el permiso es por secreto, servidor, método y ruta, lo mismo que dice la pregunta. La query y el cuerpo no cuentan: meterlos rompería el [t] para paginar, que es el uso normal, y hoy tampoco se muestran. Mostrar qué hace el cuerpo (una mutación de GraphQL, por ejemplo), saneado porque lo escribe el agente, queda pendiente para cuando la pregunta pase a la pty de la jaula. Lo encontró una revisión externa, con su test.

**Una respuesta demasiado grande para revisarla es un error, no un éxito vacío.** Si la respuesta del servidor supera lo que el proxy puede revisar (`redact.MaxInput`), no se puede tapar, así que no se entrega. Antes llegaba con el código original y `[BITGOTE:REDACTED]` como cuerpo: un 200 que el cliente tomaba por bueno sin poder usarlo. Ahora es un 502 que dice que el pedido llegó al servidor y pudo tener efecto, con el código que contestó el servidor, para que nadie lo reintente a ciegas (un deploy, un borrado). La auditoría graba ese pedido como enviado (método, ruta y código) además del rechazo, para saber qué pudo haber pasado del otro lado. Ningún header de la respuesta llega al agente. Lo encontró la misma revisión, con su test.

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
make uninstall                                                 # el binario y el nombre corto
```

Saca el sudoers, vence la cuenta del agente (cron y at no lo lanzan más) y mata sus procesos, le pasa a tu usuario los archivos que el agente creó en las carpetas de trabajo y les saca las ACL, y borra `/var/lib/bitgote`, el usuario `bitgote-agent` con su home y, al final, la regla de nftables con su unidad. Si un `setfacl` falla, en esa carpeta hay archivos que no son tuyos (de docker o de `sudo make`): la salida dice cómo listarlos. Sin `--workspace`, las ACL quedan y los archivos del agente quedan a nombre de un UID que hereda el próximo usuario que se cree. **No toca tu bóveda, tu registro de auditoría ni el modo de tu carpeta personal**: los comandos para eso salen comentados, para que decidas vos.

## Importar variables: por qué así

> Fase 6, implementada. El detalle técnico está en [`docs/import.md`](docs/import.md).

Para rotar las variables de Railway y Vercel, el agente tiene que saber cuáles hay. Estas son las opciones que se descartaron y la que quedó.

**1. Que el humano le pase los nombres a mano.** Funciona, pero es lento y se olvidan variables. Lo lógico es que el inventario salga de la fuente.

**2. Que el agente pida las variables al proveedor.** Railway y Vercel devuelven nombre **y valor**. Si hay que rotar 5 de 15, el agente igual leería las 15, y las 10 que no se tocan quedarían en el contexto del modelo. Rompe la idea central de BitGoTe.

**3. Que el agente pida solo las claves (si la API lo permite).** Sigue teniendo el token y sigue armando el pedido. En GraphQL (Railway), con alias o anidando, el agente le da a la respuesta la forma que quiere y puede hacer que los valores vuelvan donde la redacción no los espera. Además los valores que no pasaron por la bóveda no se tapan.

**4. Lo que quedó: BitGoTe recibe los valores, el agente recibe los nombres.**

- El agente pide "importá `railway-api`", un nombre que está en la política sellada. No elige host, ruta ni query.
- El humano lo aprueba por la TTY, viendo los datos de la política, no lo que dice el agente.
- El proxy arma el pedido con un formato fijo en el código, guarda los valores en la bóveda y al agente le devuelve solo las referencias, como `{"ref":"sistemazona/prod-api/DATABASE_URL","status":"new"}`, que después usa como `{{bitgote:sistemazona/prod-api/DATABASE_URL}}`.
- Ventaja extra: todo lo importado entra en la redacción. Si después una respuesta trae uno de esos valores, aunque venga en base64 o escapado, el agente ve `[BITGOTE:REDACTED]`.
- No pisa nada que ya esté en la bóveda, y lo importado no habilita ningún uso: cada referencia sigue necesitando su regla en `secrets`.

**5. Cada proveedor responde distinto: ¿cómo sabe BitGoTe qué es nombre y qué es valor?** Con un adaptador por proveedor, escrito en Go dentro del binario. Railway devuelve `{"data":{"variables":{"NOMBRE":"valor"}}}`; Vercel, `{"envs":[{"key","value","target",…}]}`, con variables `sensitive` que no se pueden leer. Si la respuesta no tiene la forma esperada, la importación falla y el cuerpo no llega al agente. v0.1 trae Railway y Vercel; AWS y GCP quedan para después.

**6. ¿Un LLM local dentro de la bóveda que entienda cualquier formato? No.**

- Leería las respuestas del proveedor, y una variable o una descripción con texto armado le puede inyectar instrucciones.
- No es determinista: no hay test que pruebe que siempre separa bien nombre y valor.
- Suma una dependencia enorme justo en la parte que tiene que ser más chica y auditable.

El BitGoTe Assistant de "Más adelante" ayuda a armar la política, pero no ve valores ni decide.

**7. ¿Que el agente le pase a BitGoTe cómo leer un proveedor que falta? Tampoco.** No hay forma de saber si el agente está comprometido, por una inyección en un README o en una respuesta. Un adaptador recibe los valores en claro: si lo escribe el agente en plena sesión, puede mandarlos a otro host o devolverlos como si fueran nombres. Por la misma razón se descartó describir el mapeo en el YAML (`nombre en $.envs[*].key`): un mapeo mal escrito, por error o a propósito, que apunte el "nombre" al campo del valor, se aprueba sin darse cuenta.

La regla: **los adaptadores son código revisado del binario; nunca se cargan, configuran ni generan en tiempo de uso.**

- Si falta un proveedor, BitGoTe rechaza.
- Agregarlo es un cambio a BitGoTe, con tests y revisión como cualquier cambio de seguridad. Lo puede escribir una IA, pero entra por revisión, no en caliente.
- El binario va en `/usr/local/bin` (`make install`), así que el agente no lo puede cambiar.

**8. Una skill para el agente, más adelante.** BitGoTe va a traer una skill que le enseñe al agente a proponer el `bitgote.yaml` (incluida la sección `import`), pedir la importación, clasificar las variables y guiar la rotación. La skill trabaja con nombres y referencias. No agrega permisos: lo que puede hacer el agente lo sigue diciendo la política que aprobaste.

**9. Detalles que se decidieron al implementarlo, y por qué.**

- **El agente pide a `https://bitgote.invalid/import/<nombre>`.** `.invalid` no resuelve nunca, así que solo el proxy puede contestar; no se abre ningún puerto nuevo ni se suma un comando que el agente pueda correr.
- **Se aprueba cada vez, sin "toda la sesión".** Una importación manda el token y escribe en la bóveda: pasa pocas veces y conviene que el humano la vea siempre. Si la auditoría no pudo grabar la aprobación, el token no sale.
- **Valores de menos de 8 bytes no se guardan ni se tapan** (status `short`). Tapar cada `true`, `1` o `3000` rompería las respuestas, y no son secretos.
- **Un nombre que contiene un valor rechaza todo.** Los nombres van a la auditoría y a la bóveda sin tapar: si uno es el valor de otra variable, ahí se filtraría. Lo encontró la revisión, con su test.
- **Un error nombra una variable del proveedor solo si su nombre no contiene ningún valor de la respuesta.** El proxy tapa sus errores con los valores que tenía antes de pedir; los de la respuesta que falló todavía no estaban, así que un nombre inválido como `x-hunter2hunter2` habría salido sin tapar hacia el agente y la auditoría. Ahora el adaptador junta todas las variables que se quedan antes de revisar ninguna (en Vercel, las del `target` de la política: las de otro entorno o de una rama se descartan antes y no cuentan), y si el nombre contiene un valor (tal cual, en hex o en base64, sin importar mayúsculas) el error dice "a variable whose name holds a value". Lo encontró una revisión externa, con su test.
- **Un valor con NUL, UTF-8 inválido o de más de 64 KiB rechaza todo.** Es una respuesta rara; es mejor frenar que guardar la mitad.
- **Vercel: lo `sensitive` vuelve como `unreadable` y igual pasa por el inventario.** El proveedor no entrega el valor, así que no hay nada que guardar ni tapar, pero el agente sabe que existe y que hay que rotarlo. Lo esperable es que con el tiempo la mayoría sea así: mejor, porque ni BitGoTe ni el agente lo ven.
- **Vercel paginado o con variables de producción ocultas al token: falla.** El parámetro de página no está documentado y no se adivina; lo que el token no ve no se puede tapar.
- **Railway: todo lo que empieza con `RAILWAY_` es de Railway y no se guarda ni se tapa** (status `system`). Son dominios, IDs, nombres de proyecto y entorno, datos de git: no son secretos. Si se taparan, palabras como `production` o `sistemazona` desaparecerían de todas las respuestas, y un nombre como `PRODUCTION_DB_URL` haría fallar la importación entera por la regla anterior. Primero se probó con una lista cerrada de nombres, pero obligaba a tocar el código cada vez que Railway sumara una variable; con el prefijo no hay nada que mantener. La contracara es una regla para el humano: **no crear variables en Railway con nombre `RAILWAY_…`** (por ejemplo un `RAILWAY_API_TOKEN` propio), porque volverían como `system` y no se guardarían ni se taparían. En la bóveda no hay restricción: `sistemazona/prod/RAILWAY_TOKEN` está bien. Se listan en la respuesta para que nada desaparezca en silencio, y renombrar una es error. (Vercel ignora las suyas por `type: system`, que viene en la respuesta.)
- **Railway usa el header `Project-Access-Token`.** Es el de los tokens de proyecto, que son los que limitan a un proyecto y entorno.
- **No pisa nada.** Lo que ya está en la bóveda queda como estaba (`kept`), pero el valor del proveedor igual se tapa. Primero se suma a la redacción y después se guarda: si guardar falla, igual queda tapado.
- **El host del proveedor tiene que resolver a una IP pública.** No lo escribió el humano en la política, así que no puede llevar a la red local.
- **¿El humano puede ver los valores importados?** No hay comando que imprima un valor, ni para lo importado ni para nada. Si hace falta verlo, se mira en el panel del proveedor.

**Lo que esto no cierra.**

- Si el token del proveedor puede leer más de lo importado, eso no se tapa: hay que importar todo lo que el token ve y limitar su regla a escritura.
- Al nombrar una variable en un error solo cuentan los valores que el adaptador leyó como texto y se quedó. En Vercel, uno de otro `target` (por ejemplo `production` al importar `preview`) o de una rama no está, así que un nombre que lo contenga saldría en el error: es el mismo caso que el del token que lee de más. Uno que Vercel no entrega (`sensitive`) no está, así que un nombre que lo contenga saldría en el error. No hay forma de evitarlo: BitGoTe no ve ese valor. Lo mismo para un valor que no es texto (un número en Railway), que ya de por sí rechaza la importación.
- Si el agente puede deployar código que imprima el entorno en los logs, ningún proxy lo frena: en la sesión de rotación no se le da escritura en el repo ni en los deploys de código.

## Importar un `.env`: por qué así

> Paso 1 de [`docs/idea-uso-diario.md`](docs/idea-uso-diario.md), implementado. Ahí está el formato completo que acepta.

`bitgote secret import-env [--except NOMBRE]... <archivo> <proyecto>/<entorno>` guarda los valores de un `.env` en la bóveda y anota el archivo, para que `run` no arranque si el agente lo puede leer. Lo que se decidió y por qué:

- **Se guarda lo mismo que lee la app, o no se guarda.** node, python, Next.js y Vite leen algunos `.env` distinto. Si BitGoTe guardara otro valor que el que lee la app, el proxy mandaría uno que la app no usa y taparía uno que no es. Por eso el formato es un subconjunto estricto en el que todas coinciden, no la copia de una librería.
- **Una línea dudosa se saltea y se avisa; no se rechaza el archivo.** Un `$` o una comilla invertida en un valor (`${OTRA}`, `pa$$word`) se lee distinto según la librería: Next.js y Vite expanden `$` aun entre comillas simples. Pero todas terminan ese valor en el mismo lugar, así que la línea se puede dejar afuera sin arriesgar las demás. Rechazar todo por una variable obligaba a editar el `.env` real; así se importa el resto y el aviso da la línea, para cargarla con `secret set`. El aviso no da el nombre: si no queda nada para importar, sale antes de abrir la bóveda, y ahí no hay cómo revisar que el nombre no contenga uno de sus valores (lo encontró una revisión).
- **Una `\` sigue rechazando el archivo entero.** Con `\"` o `\'` cada librería termina el valor en otro lugar (node deja la barra y no corta en `\'`; python la saca). Si no se sabe dónde termina una línea, tampoco dónde empieza la siguiente, y saltearla podría guardar mal las de abajo. Pasa lo mismo con un valor que empieza con comilla invertida: node lo lee hasta la próxima, aunque esté varias líneas más abajo. Solo se acepta `\n` entre comillas dobles; las demás `\` también rechazan, por simpleza.
- **Un nombre que contiene un valor se saltea, y el aviso da solo la línea.** Los nombres van sin tapar a la bóveda, a la auditoría y a la terminal: si `X_HUNTER2HUNTER2` es un nombre y `hunter2hunter2` el valor de otra variable, mostrar el nombre lo filtraría. Se busca como busca la redacción: tal cual, en hex y en base64, sin importar mayúsculas.
- **`--except NOMBRE`, para lo que no es secreto.** Todo valor importado de 8 caracteres o más se tapa en todo lo que ve el agente. Con `NODE_ENV=production`, la palabra `production` desaparecería de todas las respuestas; un `NEXT_PUBLIC_*` ya es público. `--except` deja esas variables afuera y se puede repetir. Un nombre de `--except` que no está entre las que se importarían (un error de tipeo, o una línea que ya quedó afuera) rechaza todo antes de la passphrase: si no, la variable que se quería dejar afuera entraría igual.
- **Ninguna referencia puede contener un valor de la bóveda, y lo revisa la bóveda.** Es la regla de los nombres del `.env` llevada a todo: guardar `hunter2hunter2` en `app/prod/HUNTER2HUNTER2` lo dejaría a la vista en `secret ls`, en la auditoría y en los errores. Se revisa en `vault` (`Put` y `AddNew`), así que cubre `secret set`, `secret gen`, `import-env` y la importación desde un proveedor, sin que cada comando lo tenga que acordar. Va en las dos direcciones: la referencia nueva entera (proyecto y entorno incluidos) contra todos los valores de la bóveda, también los anteriores de cada rotación, que el proxy sigue tapando; y el valor nuevo contra todas las demás referencias. Se busca como busca la redacción: tal cual, en hex y en base64, sin importar mayúsculas. El error no nombra ni la referencia ni el secreto con el que choca, porque cualquiera de los dos daría una pista del valor; si no se puede revisar, no se guarda. `import-env` hace la misma revisión antes de preguntar (`CheckNew`), porque la pregunta nombra las variables, y suma los nombres que muestra sin guardarlos: los de las cortas y los de `--except`. Uno de esos que contenga un valor de la bóveda (o de lo que se importa) rechaza todo igual, antes de preguntar.
- **Solo se revisan los pares donde entra un secreto nuevo.** Una referencia que ya contenía un valor (de una bóveda anterior a este chequeo) no traba toda la bóveda: bloquea solo los secretos con los que choca, y se puede borrar con `secret rm`. Rotarla tampoco pasa, porque el valor viejo queda como anterior y el proxy lo sigue tapando; y como `secret set` y `secret gen` siempre rotan, el arreglo es `secret rm` y cargarla de nuevo con otro nombre.
- **Un `.env` que se carga con el shell (`set -a; . .env`) no entra.** El shell lee `$(…)`, `${…}` y comillas invertidas a través de varias líneas; el formato y lo que se saltea están pensados para las librerías de `.env`, no para un script. En esas apps los valores se cargan con `secret set`.

**Lo que esto no cierra.**

- El valor de una variable de `--except` igual cuenta al revisar los nombres del archivo: si otro nombre lo contiene, esa línea se saltea. El valor no se guarda, pero está en el archivo y el aviso no lo distingue. Se dejó así porque es más simple y falla del lado seguro.
- Los nombres se revisan uno por uno: un valor partido entre dos nombres (`X_HUNTER` y `2HUNTER2`) no está en ninguno y pasa.
- Revisar los nombres contra los valores es lento con un archivo armado a propósito: cerca de los topes (1000 variables, 1 MiB) puede tardar decenas de segundos, porque `redact` pasa a minúsculas en cada búsqueda. Lo mismo, en menor medida, para cada `secret set`, `gen` o importación: la bóveda arma un redactor con todos sus valores para revisar las referencias, con el candado tomado (en el proxy, una importación frena los pedidos mientras dura). Con una bóveda de tamaño normal no se nota. El arreglo va en `redact` y está pendiente.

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
| `vault` | Bóveda cifrada con `age` + passphrase (scrypt), archivo con permisos 0600, escritura atómica, límites contra archivos dañados, ninguna referencia que contenga un valor | ✅ |
| `tty` | Passphrase y confirmaciones por `/dev/tty`, sin eco, con limpieza de typeahead | ✅ |
| `redact` | Tapa el valor crudo, en hex, base64 y con escape JSON o URL | ✅ |
| `audit` | Registro JSONL de qué secreto se usó, qué host se bloqueó y quién aprobó. Nunca valores; si el registro falla, el proxy se detiene | ✅ |
| `dotenv` | Lee un `.env` en un subconjunto estricto: saltea lo que la app podría leer distinto y rechaza lo que no sabe dónde termina. Errores con número de línea, nunca con el contenido | ✅ |
| `cli` | `init`, `secret set/gen/ls/rm/import-env`, `doctor`, `policy check/approve/summary`, `proxy`, `run`, `setup` (y `setup --undo`). Flujo real probado con `curl` contra un servidor TLS local | ✅ |
| `proxy` | CONNECT con token, control de salida, túnel o intercepción según la política, sustitución escapada en headers y body (JSON y form), redacción de la respuesta, aprobación humana por la TTY e importación de variables (`bitgote.invalid/import/<nombre>`) | ✅ |
| `provider` | Adaptadores fijos de Railway y Vercel para importar variables: pedido armado en el código, respuesta leída con tipos fijos, nunca devuelve el cuerpo | ✅ |
| `isolate` | El plan que imprime `setup` (usuario, nftables, sudoers, ACL) y el que lo deshace, la verificación que hace `run` antes de lanzar al agente y el lanzamiento con `sudo -n -u`. Nunca ejecuta nada con privilegios ni corre como root | ✅ tests y prueba de red a mano |

## Qué falta para v0.1

Ordenado por las fases de [`docs/plan-mvp.md`](docs/plan-mvp.md).

| Fase | Qué | Pilar |
|---|---|---|
| 5b | Aislamiento por usuario (`bitgote-agent`, nftables, `bitgote setup`): hecho, con tests y prueba de red a mano | 4 |
| 6 | Pruebas de seguridad de punta a punta y prueba real: rotar las variables de Sistema Zona en Railway y Vercel (la importación ya está, con tests) | 1 |
| 7 | `docs/threat-model.md`, licencia, demo grabada, landing (repo y landing el mismo día) | — |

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

## Diagnóstico sin cambiar la configuración

```sh
bitgote doctor                         # no abre la bóveda ni pide passphrase
bitgote doctor --policy bitgote.yaml --seal  # consulta el sello por /dev/tty

bitgote policy explain --host api.vercel.com --method PATCH \
  --path /v10/projects/sistemazona-web/env \
  --ref sistemazona/prod/API_URL --in body
```

`doctor` muestra `[OK]`, `[FALLO]` y `[NO COMPROBADO]` por condición y sigue después de un fallo. Revisa el YAML, el binario y sus ancestros, el usuario del agente, los controles existentes de aislamiento y los metadatos de la bóveda. Si hay archivos privados del proxy, valida sus permisos y el formato PEM del certificado y comprueba que su puerto local acepte TCP, sin enviar el token. **Eso no autentica el proceso ni verifica su política o salud, ni comprueba la vigencia del certificado o su aptitud como CA.** No crea archivos, repara permisos ni ejecuta sudo. Solo `--seal` desbloquea la bóveda para consultar la huella aprobada, sin mostrar valores ni guardar cambios. No comprueba nftables, ACL, sudoers, sockets Unix ni privilegios administrativos de grupos.

`policy explain` evalúa un pedido hipotético contra el archivo indicado por `--policy` (por defecto `bitgote.yaml`). Reutiliza el motor de políticas y muestra las reglas de secreto que coinciden y la aprobación requerida. Sin `--ref` ni `--in`, evalúa un pedido sin referencias. Una conexión por túnel permite el host sin inspeccionar método o ruta; `ask` sigue necesitando aprobación humana. No abre la bóveda, resuelve DNS ni envía tráfico. No verifica el sello, la existencia del secreto ni las aprobaciones de la sesión activa. Las importaciones de `bitgote.invalid` no se simulan.

Ambos comandos devuelven código 1 ante un fallo detectado o una denegación y 2 ante uso incorrecto. Código 0 significa que las comprobaciones realizadas pasaron (o que la política exige preguntar); lo marcado como no comprobado sigue pendiente. `--path` recibe la ruta sin query string. El resultado describe la política del archivo, no certifica que la operación real vaya a poder ejecutarse.

## Desarrollo

```
make check     # gofmt, vet, tests con -race, test-kdf y govulncheck
make test      # tests con el tag bitgote_fastkdf (scrypt barato, solo para tests)
make test-kdf  # sin el tag: el factor real de la bóveda y que un binario con el tag no arranque
make build     # bin/bitgote
make install   # a /usr/local/bin, que es de root: el agente no puede reemplazar el binario; btg es el nombre corto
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
