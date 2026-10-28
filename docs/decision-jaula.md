# Lanzar el agente en una jaula

Estado: **decidido el 2026-10-28** y validado con una prueba descartable (datos
falsos, sin la bóveda real). Sin implementación todavía. Reemplaza el
aislamiento por usuario de la fase 5b (`bitgote-agent`) y la parte de
aislamiento de [`arranque-agentes.md`](arranque-agentes.md).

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

## Qué falta antes de codear

1. Codex y Gemini de verdad adentro: login, una tarea, salir y volver.
2. El proxy real de BitGoTe con una bóveda de prueba, a través del puente.
3. La pty en el medio: una aprobación con el agente corriendo, y que el agente
   redibuje bien después.
4. OSC 52, y los hooks de git de solo lectura.
5. Recién ahí, proponer el árbol de archivos y reescribir `internal/isolate`.
   La 5b (`setup`, sudoers, nftables, ACL) se saca cuando la jaula la
   reemplace, no antes.
