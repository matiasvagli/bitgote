# Lanzar el agente en una jaula

Estado: **decidido el 2026-10-28**. Jaula y login persistente de Claude validados
con el spike original. El experimento de PTY con proxy y bóveda reales de prueba
está implementado en [`experiments/ptyapproval`](../experiments/ptyapproval/README.md).
Todavía no está integrado en la CLI: `run` sigue usando la fase 5b
(`bitgote-agent`). Esta decisión reemplaza el diseño de aislamiento de esa fase
y de [`arranque-agentes.md`](arranque-agentes.md).

## Por qué cambiamos de rumbo

Las pruebas reales de la 5b pasaron: como `bitgote-agent`, el agente no sale a
internet sin el proxy ni lee la bóveda. El problema es usarlo:

- El agente es otro usuario: no tiene tu login, tu config, tus skills ni tus
  herramientas. Hay que loguearlo aparte y su binario no puede vivir en tu home.
- `setup` pide sudo para crear un usuario, un sudoers, una regla de nftables
  con su unidad de systemd y ACLs en cada carpeta de trabajo. `setup --undo`
  es igual de largo.
- El proyecto tiene que tener permiso de escritura para los dos usuarios.
- El proxy va en una terminal y el agente en otra.

Si usarlo es un caos, nadie lo usa, y el producto no sirve aunque sea seguro.
Además tiene que servir igual para Claude, Codex, Gemini, Cursor o un agente
local.

## La decisión

El agente corre **con tu mismo usuario, dentro de bubblewrap** (`bwrap`), y
BitGoTe lo lanza con **un solo comando**:

```sh
cd mi-proyecto
bitgote abrir claude        # nombre provisorio
```

Ese comando levanta el proxy, pide la passphrase por `/dev/tty` y abre el
agente en la misma terminal.

- **Red:** la jaula no tiene red (`--unshare-all`). Su única salida es un
  puente que escucha en `127.0.0.1` adentro y lleva cada conexión a un socket
  unix del proxy, afuera. El agente ve un `HTTPS_PROXY` común.
- **Archivos:** se monta solo lo necesario: `/usr` y `/etc` de solo lectura,
  el proyecto con escritura y las herramientas del agente de solo lectura.
  `/tmp`, `/run` y `/proc` son propios. No se ven la bóveda, el estado de
  BitGoTe, `~/.ssh` ni el resto de tu home.
- **`.env` tapados:** cada `.env*` del proyecto se tapa con un archivo vacío.
  La lista se arma de nuevo cada vez que se abre una sesión.
- **Home propio y persistente por agente:** el login, la config y las charlas
  del agente quedan en su home de la jaula y se conservan entre sesiones. Lo
  que se comparte con tu home (CLAUDE.md, skills, `.gitconfig`) se copia al
  abrir, no se monta.
- **BitGoTe en el medio de la terminal:** el agente corre en una pty de
  BitGoTe, y BitGoTe muestra ahí las aprobaciones: pausa la salida del agente,
  pregunta y después le pide que redibuje. Si los dos leyeran la misma
  terminal, el agente podría leer o contestar la pregunta; así, la terminal
  real la lee solo BitGoTe.
- **Un perfil chico por agente, como datos:** comando, hosts que necesita y
  qué se copia al abrir. El núcleo no tiene código por proveedor.

### Interfaz mínima acordada, todavía pendiente

Preparar el proyecto y aprobar la política se hace **fuera** de la jaula.
Después se trabaja adentro con un solo comando:

```sh
cd mi-proyecto
bitgote init --agent codex
bitgote policy approve
bitgote run                  # recuerda el agente
bitgote run claude           # elige otro agente
```

- `init --agent` propone los hosts del agente en la política; no los aprueba ni
  amplía permisos en silencio. Si ya hay bóveda y política, debe reutilizarlas.
  Hoy `init` se niega si existe la bóveda: eso todavía hay que cambiarlo.
- No se agrega `new` ni un registro global de proyectos y rutas para esta
  primera entrega. Se usa la carpeta actual y su `bitgote.yaml`.
- El home persistente es **por agente**, no por proyecto y agente: un login
  sirve entre proyectos. Eso comparte también las charlas y el contexto entre
  esos proyectos; no se promete aislamiento de historiales ni que estén libres
  de cualquier dato sensible que el cliente haya visto.
- Las skills propias de BitGoTe se vuelven a colocar en cada sesión desde una
  fuente confiable: el agente puede haber modificado su copia. Las skills
  explican cómo operar; la política sellada autoriza.
- El nombre corto, `btg`, forma parte de **la instalación del producto para
  quien lo descargue**. No es un alias personal en `.zshrc` o `.bashrc`.
  `make install` deja `btg` como enlace a `bitgote` en la misma carpeta, sin
  tocar los archivos de inicio de la shell. Si ya hay un `btg` que no es ese
  enlace, no lo pisa: avisa y sigue sin nombre corto. `make uninstall` solo
  borra el enlace si es el nuestro. (al 30/10/2026, `btg` no lo usa ningún paquete conocido:
  lo más parecido es un cliente de BitTorrent abandonado, que instala `btgcli`
  y no `btg`.)

### La frontera, dicha claramente

Se protegen los **secretos del proyecto** (bóveda, `.env`) de lo que corre
**dentro de la sesión**. No se protege la credencial del propio agente: su
token de login está en su home de la jaula y cualquier proceso de la sesión
lo puede leer.

Para ocultarla, BitGoTe tendría que inyectar la API key en tránsito. Eso queda
para después: hoy la intercepción junta la respuesta entera antes de pasarla y
corta a los dos minutos, así que no sirve para respuestas en streaming.

## Por qué bubblewrap y no otra cosa

| Opción | Qué pasa |
|---|---|
| Usuario aparte (5b, lo actual) | Es seguro, pero es el caos de arriba |
| Mismo usuario, sin jaula | El agente lee los `.env` y el estado de BitGoTe, y sale por donde quiere: el control es cooperativo |
| Servidor MCP o integraciones del agente | No controlan lo que el agente hace por shell, archivos o red propia |
| Harness propio | Hay que mantener otro agente y se pierden las suscripciones |
| **bubblewrap** | Sin root ni sudo y sin servicio de fondo; el agente usa su cliente oficial con su login |

bubblewrap viene en el paquete `bubblewrap` (es lo que usa Flatpak). No es una
dependencia de Go: BitGoTe lo lanza como programa externo.

Además cierra dos huecos que la 5b deja abiertos (sección "Control de salida"
de [`plan-mvp.md`](plan-mvp.md)):

- **Sockets unix.** Por construcción, con red propia los sockets abstractos
  quedan aislados. Con `/run` y `/tmp` propios no se ven D-Bus ni X11.
  Probado: adentro, `/run` solo tiene lo de BitGoTe.
- **El firewall.** No hay sudo, nftables ni unidades de systemd que otra
  herramienta pueda borrar con un `flush ruleset`.

## Qué probamos el 28/10

Usamos un script descartable (`jaula.sh`) y un proxy de prueba que solo anota
hosts, todo con datos falsos y sin la bóveda real.

| Prueba | Resultado |
|---|---|
| `curl` por el proxy | pasa (200) |
| `curl --noproxy` directo a una IP | falla: no hay red |
| Leer `.env` y `apps/web/.env` | vacíos |
| Mover un `.env` tapado | falla (`EBUSY`) |
| `~/.config/bitgote`, `~/.local/state`, `~/.ssh`, `/run/user` | no existen adentro |
| Procesos visibles | solo los de la sesión |
| `git status`, node, `claude`, `codex`, `gemini` | andan |
| Claude Code: login con la suscripción y respuesta en streaming | anda |
| Salir y volver a entrar | sigue logueado; las charlas quedan (`claude --continue`) |

Hosts que usó Claude Code en esa sesión, que son la base de su perfil:

| Host | Para qué (deducido) |
|---|---|
| `api.anthropic.com` | el modelo |
| `platform.claude.com` | el login |
| `downloads.claude.ai` | actualizaciones |
| `mcp-proxy.anthropic.com` | conectores de claude.ai |
| `http-intake.logs.us5.datadoghq.com` | telemetría |
| `raw.githubusercontent.com` | sin identificar |

## Matices y cómo los resolvemos

**bubblewrap de Ubuntu 22.04 sin el arreglo de CVE-2026-87766.** La versión
instalada, `0.6.1-1ubuntu0.3`, revirtió ese arreglo por una regresión en
Flatpak (LP: #2167621), y apt no ofrece otra. El arreglo rechazaba montajes
sobre destinos que son symlinks.

Regla de diseño: **a bwrap no se le pasa ninguna ruta que controle el
agente**.

- Los orígenes son directorios enteros nuestros.
- Los destinos dentro del home del agente se rehacen como directorios reales
  antes de cada sesión.
- En el proyecto, los únicos destinos son los `.env`, sin symlinks en la ruta.

En la prueba, un symlink que dejó el agente en un destino (`~/.nvm`) hizo
fallar el arranque, que es lo correcto.

**Renombrar la carpeta de un `.env`.** El agente no puede mover un `.env`
tapado, pero sí la carpeta que lo contiene (`apps/web` → `apps/web2`). En esa
sesión sigue tapado, y en la siguiente también, porque se buscan otra vez. Una
lista guardada que dé por bueno un archivo que falta (como `checkEnvFiles`
hoy) lo dejaría a la vista. Por eso **se busca en cada sesión y no hay "si
falta, OK"**.

**El agente deja symlinks en su home.** Probado: con un symlink `.claude` que
apunta afuera, la copia de CLAUDE.md y skills escribe fuera del home del
agente. Como antes de copiar se borra, también podría borrar. Arreglo:

- Tocar el home del agente solo con `os.Root`, que no sigue symlinks que
  salgan de él.
- Un lock por home, porque dos sesiones del mismo agente se pisarían.

**Hooks de git.** Es un hueco que ya tenía la 5b: el agente puede escribir
`.git/hooks` y `.git/config` (`core.fsmonitor`, `core.hooksPath`), y eso corre
fuera de la jaula con tu próximo `git status`. Propuesta: montarlos de solo
lectura. Falta probar que el agente pueda seguir commiteando.

**Portapapeles.** Adentro, Claude Code no puede copiar: en X11 copia con
`xclip`, y la jaula no tiene acceso a X11. No se abre, porque con X11 el
agente podría leer lo que tipeás en cualquier ventana, passphrase incluida, y
escribir comandos en otra terminal.

El camino es OSC 52, un código que le pide a la terminal "poné esto en el
portapapeles". Como BitGoTe está en la pty del medio, deja pasar la escritura
y bloquea la lectura. Falta probar si tu terminal lo soporta y si los agentes
lo usan. Mientras tanto: Shift + arrastrar y Ctrl+Shift+C.

**Memoria del agente.** La memoria y las charlas del agente quedan en su home
de la jaula, y el agente no ve las de tu home. Propuesta:

- La primera vez que se abre un proyecto, se copia su memoria de afuera hacia
  adentro.
- Se copia en un solo sentido. Lo que el agente escribe adentro no vuelve a tu
  home, porque ahí lo leería un agente sin jaula.
- Qué se copia va en el perfil de cada agente.

**¿Estoy adentro o afuera?** En la prueba, `claude` a secas abrió el de
siempre, sin jaula y en la misma carpeta, y solo se notaba por el modelo. El
comando final tiene que dejar claro que estás adentro, por ejemplo con el
título de la terminal o una línea fija.

## Experimento de aprobación en la misma terminal

El 28/10 se agregó `experiments/ptyapproval`, aislado por el build tag
`bitgote_ptyprobe`: no entra en el binario normal ni cambia la CLI actual.
Tiene un agente sintético con PTY propio dentro de bubblewrap, un puente TCP
interno hacia un socket Unix y los paquetes reales `proxy`, `vault`, `policy`,
`audit` y `tty`. La bóveda, la passphrase y el valor son de prueba; no usa
cuentas de modelos ni servicios externos.

Los tests comprueban:

- Durante una aprobación, el puente deja de leer el teclado humano y de
  mostrar salida del agente; la pregunta la responde solo `internal/tty`.
- Permitir hace llegar el valor ficticio al upstream TLS autorizado y devuelve
  `[BITGOTE:REDACTED]` al agente. Denegar o cancelar no llama al upstream.
- El agente continúa leyendo su `/dev/tty` y produciendo salida mientras espera:
  ni recibe la respuesta humana ni contamina la pregunta.
- Al volver se emite `SIGWINCH` al grupo de la terminal del agente, y el agente
  sintético confirma que recibió la señal. Esto **no prueba** el redibujado de
  Claude o Codex reales.
- Un agente que deja de leer no bloquea para siempre el puente: la escritura
  tiene un plazo y la sesión se cierra ante el error.

Pasaron los tests con `-race`, `go vet` del experimento y `make check` del repo.
Se hicieron tres mutaciones de una línea y los tests fallaron al quitar la
pausa, invertir la aprobación y omitir `SIGWINCH`. Después se restauró el código
y se ejecutaron otra vez los tests.

Matías ejecutó también el binario de prueba en su terminal y mostró el resultado
`RESPUESTA:200 [BITGOTE:REDACTED]`. Las líneas `SALIDA-NO-CONFIABLE` son ruido
intencional del agente sintético; se puede acumular mientras la pantalla está
pausada y aparecer al reanudar. No es la interfaz final de producto.

## Siguiente sesión

1. Probar el redibujado de Claude y Codex reales al devolverles la terminal.
2. Codex y Gemini adentro: login, una tarea, salir y volver. Se verificó que
   Codex instalado admite `login --device-auth`; aún no se completó ese login
   dentro de esta jaula. El código de dispositivo evita depender del callback
   de localhost, pero debe estar habilitado en la cuenta o workspace.
3. Probar OSC 52 y los hooks/config de git de solo lectura. Mantener las reglas
   de rutas, `os.Root`, lock por home y búsqueda de `.env` de los matices.
4. Proponer el árbol de archivos de la implementación y reemplazar
   `internal/isolate`. Lo crítico va con tests primero y mutaciones a mano.
5. Integrar `init --agent` y `run` en la instalación del producto (el nombre
   corto ya está). Retirar la 5b cuando la jaula la reemplace, no antes.
