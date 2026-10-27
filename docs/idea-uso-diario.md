# Uso diario: conectar una vez, deployar sin ver valores

Estado: **decidido el 2026-10-27**, sin código todavía salvo el paso 1. El flujo es de Matías, con tres ajustes que salieron de la discusión. Railway y Vercel son los casos de ejemplo, no el diseño: el núcleo no depende de ningún proveedor.

## El problema

BitGoTe protege las credenciales solo si el agente corre aislado (`bitgote run`: usuario `bitgote-agent`, única salida de red por el proxy, sin leer el home ni las CLIs con sesión iniciada). En una sesión normal el agente lee el `.env`, usa la CLI del proveedor ya logueada y ve las variables. Ahí BitGoTe no cambia nada.

Además, usar el modo aislado hoy cuesta demasiado: tokens cargados a mano, IDs copiados de la web, aprobar la política y una sesión aparte. Con ese costo nadie lo usa a diario.

Requisito que fijó Matías:
- no pedirle al usuario que cargue tokens por todos lados;
- que el agente no se trabe esperando aprobaciones;
- poder ver qué hace;
- que las variables que maneja no salgan a la web;
- que sirva para cualquier proveedor (AWS, Render, Google, …), no solo para los dos que usa hoy.

## Qué se descartó y por qué

| Idea | Por qué no (por ahora) |
|---|---|
| Filtro sin aislamiento: el proxy tapa valores conocidos en los pedidos al modelo | No frena un borrado ni un cambio de variables: el agente usa las sesiones y credenciales del humano y no necesita conocer la contraseña. No frena a un agente manipulado (lee el `.env` y lo manda por otro lado). Tapa solo lo que conoce. Lo más que se puede prometer es "filtra valores conocidos en los pedidos al modelo que pasan por BitGoTe", y eso se confunde fácil con protección. Si algún día se hace, va como comando aparte, con su descripción, y se prueba mirando los bytes de red. |
| Acceso a la base desde la sesión aislada (vistas, rol de solo lectura, portero de Postgres) | Para deployar y rotar, el agente no necesita consultar datos. Queda para cuando haga falta; los datos personales siguen siendo un problema de ese caso, no de este. |
| CLIs de los proveedores dentro de `run` con referencias en los headers | Depende de cada CLI (proxy, CA, dónde lee el token) y no resuelve las APIs que las reglas no pueden filtrar. Ver "Niveles". |
| Adaptadores como plugins que se cargan en tiempo de uso | Un plugin es código que no revisamos con acceso a los valores. Los adaptadores van compilados en el binario (decisión de la fase 6). |
| Modelo local que prepare o decida | Fuera del MVP (`vision.md` §7). |

## El flujo

1. **Conectar la cuenta una vez.** Desde la terminal del humano, fuera del agente, BitGoTe usa la sesión que ya tiene la CLI del proveedor. Nadie copia tokens.
2. **Elegir destinos por proyecto.** Por ejemplo: "backend en este servicio, frontend en este otro". BitGoTe descubre los IDs con la sesión, los escribe en `bitgote.yaml` y el humano aprueba la política como siempre. Usar una conexión en un proyecto no autoriza los demás.
3. **Importar el `.env` desde la terminal.** BitGoTe guarda los valores en la bóveda; el agente solo ve nombres y referencias:
   ```
   DATABASE_URL → {{bitgote:miapp/prod/DATABASE_URL}}
   JWT_SECRET   → {{bitgote:miapp/prod/JWT_SECRET}}
   ```
   También se pueden importar las variables que ya están en el proveedor (fase 6).
4. **Pedir el deploy en la sesión protegida.** El agente prepara el cambio con referencias. BitGoTe pone los valores solo en el destino autorizado y pregunta una vez, mostrando proyecto, entorno, versión de código y variables que cambian.

El modelo sabe que existe `DATABASE_URL` y que la app usa PostgreSQL; no recibe la contraseña ni la cadena.

Los pasos 1, 2 y el deploy del 4 son **comodidad que da un adaptador**. Sin adaptador el flujo igual anda, con más trabajo a mano: el token se carga una vez con `secret set` y los IDs se escriben en la política.

## Niveles de soporte

Lo genérico ya existe: bóveda, referencias, reglas de `secrets` por host, método y ruta, aprobación, redacción y `run`. El paso 1 (`import-env`) también es genérico.

| Nivel | Qué tiene que cumplir el proveedor | Qué da | Ejemplos |
|---|---|---|---|
| **Genérico** | API REST con el token en un header, y operaciones que se distinguen por método y ruta | Referencias, reglas, aprobación, redacción. Token e IDs a mano, una vez | Render, Vercel, Netlify, Fly, DigitalOcean |
| **Con adaptador** | Lo que el genérico no cubre, o comodidad encima | Las capacidades que el adaptador implemente (abajo), cada una opcional | Railway (obligatorio: GraphQL en una sola ruta), AWS (obligatorio: firma de pedidos), Vercel y Render (por comodidad) |
| **Sin soporte** | Ni REST con token ni adaptador | Se rechaza, como hoy | — |

"Cualquier proveedor" no sale gratis: cada forma nueva de autenticar es un adaptador. Lo que sí se promete: todo lo REST con token anda sin adaptador, y el resto entra con un adaptador de contrato fijo.

## Contrato del adaptador

Un adaptador es código del binario, en `internal/provider`. Declara qué capacidades tiene; el núcleo usa las que estén y, para las que faltan, cae al nivel genérico o al trabajo a mano.

| Capacidad | Qué hace | Quién la corre |
|---|---|---|
| **Firmar** (obligatoria) | Pone la credencial en un pedido: header con prefijo, o firma del pedido entero | el proxy |
| **Conectar** | Lee la sesión local de la CLI y crea una credencial propia, lo más acotada que permita el proveedor; nunca guarda la de la cuenta | el humano, por la TTY |
| **Renovar** | Vuelve a crear la credencial cuando vence, con la misma sesión local | el humano (`proxy start`) |
| **Descubrir** | Lista los destinos posibles (proyectos, servicios, entornos) para que el humano elija | el humano |
| **Importar** | Lee las variables del destino (fase 6) | el proxy, con aprobación |
| **Operar** | Operaciones con nombre (`vars.set`, `vars.delete`, `deploy`) que el adaptador traduce a pedidos fijos. La aprobación se arma con la descripción de la operación, no con el texto del agente | el proxy, con aprobación |

Reglas que valen para todos:
- **Credencial de varias partes, con vencimiento opcional.** Un token suelto es el caso simple; AWS necesita tres partes (clave, secreto y token de sesión) y vence.
- Una credencial creada por **Conectar** no puede aparecer en `secrets`: es error de parseo. Solo la usan las capacidades del adaptador.
- Lo que el agente manda nunca elige host, ruta ni query: los pone el adaptador. El agente solo nombra la operación y pasa referencias.
- Lo que no se puede verificar falla cerrado: un vencimiento desconocido, un destino que no está en la política o una respuesta con otra forma son error.

### Prueba en papel

Para que el contrato no tenga forma de Railway, se lo pasa por cinco proveedores muy distintos. "Verificar" quiere decir que falta confirmarlo con la documentación o con una prueba descartable.

| | Railway | Vercel | Render | AWS | Google Cloud |
|---|---|---|---|---|---|
| Firmar | header | header | header | **firma SigV4** del pedido entero | header (Bearer) |
| Nivel genérico alcanza | no (GraphQL, una ruta) | sí | sí | no (firma; muchas operaciones por la misma ruta) | depende de la API |
| Conectar desde la CLI | sesión de `railway login` → token de proyecto y entorno (verificar) | sesión de `vercel login` → token de equipo con vencimiento (verificar) | verificar si la API deja crear claves; si no, una vez a mano | sesión de `aws sso login` o perfil → credenciales temporales con permisos recortados (STS) | sesión de `gcloud` → token de una cuenta de servicio (impersonación) |
| Credencial acotada | proyecto y entorno | a lo sumo un equipo | no (toda la cuenta, verificar) | sí, por permisos | sí, por cuenta de servicio |
| Vence (Renovar) | no | sí | no | **sí, en horas** | **sí, en una hora** |
| Descubrir | proyectos, servicios, entornos | proyectos | servicios | depende del servicio de AWS que se use | proyectos y servicios |
| Operar | obligatorio | opcional | opcional | obligatorio | según la API |

Lo que la prueba cambió en el contrato, y que con Railway y Vercel solos no aparecía:
- **Firmar** no es "header + prefijo": AWS firma el pedido entero, así que la capacidad recibe el pedido completo.
- La credencial tiene **varias partes** y puede **vencer**: hace falta **Renovar**, y renovar usa la sesión local del humano, nunca algo que tenga el agente.
- **Descubrir** en AWS no tiene un "proyecto": el adaptador de AWS tiene que elegir qué servicio cubre (por ejemplo, variables en ECS o en Lambda). Un adaptador de AWS "para todo" no existe.

## Los tres ajustes

**1. BitGoTe no guarda la credencial de la cuenta.** La sesión de la CLI alcanza toda la cuenta. **Conectar** la usa un momento, desde la terminal del humano, para crear una credencial propia por destino, lo más acotada que deje el proveedor, y guarda solo esa. Un logout de la CLI no la rompe, cada una se revoca sola y una filtrada no alcanza toda la cuenta. Donde el proveedor no deja crear credenciales, el humano carga una una vez, como hoy.

**2. Operaciones fijas donde las reglas no alcanzan.** Si el proveedor no deja distinguir operaciones por método y ruta (GraphQL, pedidos firmados), el agente no escribe los pedidos: nombra una operación en `bitgote.invalid`, como la importación de la fase 6, y el adaptador arma el pedido. Así la aprobación muestra lo que va a pasar de verdad.

**3. Que el `.env` quede fuera del alcance del agente se verifica, no se confía.** `import-env` anota la ruta del archivo que importó. `run` se niega a arrancar si el agente puede leer alguno de esos archivos. Lo comprueba el kernel, corriendo como el agente, porque las ACL del workspace no se ven en el modo del archivo.

## Límites

- **Lo que ya se mandó, se mandó.** BitGoTe no retira secretos que una sesión anterior ya le pasó al modelo: esos se rotan.
- **Variables públicas del frontend** (`NEXT_PUBLIC_*` y similares): quedan en el JS que baja el navegador, aunque las cargue BitGoTe. No son secretos y no se tratan como tales.
- **Fuera de `run` no hay protección.** La CLI sigue logueada en la máquina: cualquier agente que corra con el usuario del humano la usa. Recomendación: que fuera de `run` no haya credenciales de producción con permiso de escritura.
- **Deploy de código** (de `import.md`): si el agente sube código que imprime el entorno en los logs, ningún proxy lo frena. La aprobación del deploy muestra el commit, pero revisar el diff es del humano.
- **Backups.** Nada de esto reemplaza tener backups de la base y haber probado un restore.

## Orden

Cada paso sirve solo, sin esperar al siguiente.

| Paso | Qué saca | Riesgo principal |
|---|---|---|
| 1. `secret import-env` + chequeo en `run` | cargar variables una por una | el parser de `.env` (valores) |
| 2. Contrato del adaptador en código; Railway y Vercel lo implementan; **Conectar** y **Descubrir** | tokens e IDs a mano | que cada proveedor deje crear credenciales acotadas con la sesión de la CLI |
| 3. **Operar**: variables y deploy | pedidos libres donde las reglas no alcanzan | cubrir lo que el agente necesita sin abrir la API entera |
| Después | adaptadores nuevos (AWS, Google, Render) | cada uno es código revisado, con tests sobre respuestas grabadas |

Antes del paso 2, una prueba descartable fuera del repo: crear un token de proyecto de Railway con la sesión de la CLI, sin imprimirlo, y revocarlo. Para la rotación del 2026-10-31 no se depende de nada de esto: la fase 6 alcanza.

## Paso 1: `secret import-env`

```
bitgote secret import-env [--except NOMBRE]... <archivo> <proyecto>/<entorno>
```

Por qué es así (saltear y avisar, la `\`, `--except`, nombres que contienen un valor): [README, "Importar un `.env`: por qué así"](../README.md#importar-un-env-por-qué-así).

Todo lo que puede fallar sin la bóveda se chequea antes de pedir la passphrase:

1. Argumentos y destino (`proyecto/entorno`, con las reglas de `secret.Ref`; los nombres salen del `.env`). Cada `--except` tiene que ser un nombre válido y no repetirse.
2. Proxy cerrado (como `secret set`: la bóveda no se escribe con el proxy corriendo).
3. Que la lista de archivos anotados se pueda leer y que la ruta del archivo entre: si no, la importación no podría anotarlo.
4. El archivo: ruta absoluta con los links resueltos y en UTF-8 (la que `run` va a comprobar), archivo común (no un directorio ni un FIFO), hasta 1 MiB. Se lee en un buffer fijo que se borra al salir.
5. Lo parsea **entero**. Una línea que toda librería termina en el mismo lugar pero que la app podría leer distinto se saltea y se avisa; cualquier otra que no entiende rechaza todo. El error y el aviso dan el archivo y el número de línea, nunca el contenido. Cada `--except` tiene que ser una de las variables que se importarían: un nombre que no está, o el de una línea salteada, rechaza todo (un error de tipeo importaría la variable que se quería dejar afuera). Si no queda ningún valor de 8 bytes o más, no se pide nada (y se avisa qué líneas quedaron afuera).

Después:

6. Passphrase. Antes de preguntar, `vault.CheckNew` hace la misma revisión que `AddNew` sin guardar, y revisa también los nombres que se muestran sin guardarse (las cortas y las de `--except`) contra todos los valores de la bóveda y de lo importado: la pregunta nombra las variables, y un nombre que contiene un valor de la bóveda no puede llegar a mostrarse. Si uno choca, se rechaza todo antes de preguntar. Después, la pregunta por la TTY con los nombres, no los valores: "¿Importar A, B de `<archivo>` a `miapp/prod`? Las que ya están en la bóveda no se tocan. No se guardan por cortas: PORT. No se importan por pedido: NODE_ENV. Quedan afuera: línea 6 (tiene $ o comillas invertidas, …). Si alguna es un secreto, cargala con bitgote secret set, con el valor que lee tu app."
7. **Anota el archivo antes de guardar.** Un archivo anotado sin valores guardados solo hace que `run` compruebe uno de más; al revés, valores guardados de un archivo que `run` no comprueba podrían llegarle al agente por ahí.
8. Vuelve a chequear el proxy (pudo abrirse mientras el humano escribía) y llama a `vault.AddNew`: no pisa, todo o nada. Lo que ya estaba vuelve como `kept`; para reemplazar está `secret set`. `AddNew` rechaza todo si una referencia nueva contendría un valor de la bóveda (proyecto y entorno incluidos), o un valor nuevo está en una referencia que ya está: es el chequeo del paso 5, ahora contra toda la bóveda, y el mismo del paso 6: `AddNew` lo repite porque no depende de que quien lo llama haya revisado. El error no nombra a ninguna.
9. Muestra las referencias guardadas, las que ya estaban, las cortas, las de `--except`, las líneas que quedaron afuera y qué hacer con el archivo: sacarlo de donde trabaja el agente o quitarle el acceso (`chmod o-rwx`).

**Formato que acepta** (subconjunto estricto):

| Acepta | Saltea la línea y avisa |
|---|---|
| `NOMBRE=valor`, con `export ` adelante o sin | `$` o comillas invertidas en un valor, también entre comillas simples o dobles: Next.js y Vite expanden `$` aun entre simples, y la app vería otro valor que el guardado. El aviso da solo la línea: sin nada para importar sale antes de abrir la bóveda, y el nombre no se podría revisar contra ella |
| | un nombre que contiene un valor del archivo, el suyo o el de otra variable (también de una línea salteada), también en hex o base64: los nombres se muestran sin tapar, así que el aviso da solo la línea |

Lo salteado cuenta igual para los nombres repetidos, y su valor se sigue buscando en los nombres. Si una línea cumple las dos, el aviso es el del nombre.

| Rechaza el archivo entero |
|---|
| un valor sin comillas que empieza con comilla invertida: node lo lee hasta la próxima, aunque esté varias líneas más abajo |
| un nombre repetido, aunque una de las dos líneas se saltee: no se adivina cuál gana |
| una `\` fuera de un `\n` entre dobles: node deja la barra de `\"` y `\\` y no termina un valor entre simples en `\'`, python la saca y también desescapa entre simples. Con `\"` o `\'` cada librería termina el valor en otro lugar, así que no se puede saltear la línea sin arriesgar leer mal las siguientes (las demás `\` también se rechazan, por simpleza) |
| cualquier `\r`: un `.env` con CRLF se convierte antes con `dos2unix` |
| comillas sin cerrar; valores sin comillas con varias líneas, espacios, `#`, comillas, `\` o algo fuera del ASCII visible |
| texto después de la comilla de cierre, aunque sea un comentario (`KEY='abc' # nota`) |
| NUL, UTF-8 inválido, más de 1 MiB, más de 1000 variables o un valor de más de 64 KiB (los nombres se revisan todos juntos contra los valores, y ese costo crece con nombres por valores); nombres que no cumplen `secret.ValidateName` |

Acepta además comentarios `#` en línea propia y líneas vacías; valores entre comillas simples (sin `\`) o dobles (con `\n` como único escape); y sin comillas, solo ASCII visible sin espacios, `#`, comillas ni `\`.

La regla es que se guarde lo mismo que lee cualquier librería de `.env`. Un `.env` que se carga con el shell (`set -a; . .env`) no entra: el shell lee `$(`, `${` y comillas invertidas a través de varias líneas, y ni el formato ni lo salteado están pensados para eso. Lo salteado y lo rechazado se carga aparte con `bitgote secret set`, con el valor que lee la app: lo salteado sin tocar el archivo; con lo rechazado, se saca esa línea, se importa el resto y después se carga la variable.

Valores de menos de 8 bytes: `short`, no se guardan (igual que la fase 6). Lo guardado queda con origen `file` en `secret ls`.

**La lista de archivos anotados:** `$XDG_STATE_HOME/bitgote/envfiles.json`, rutas y nunca valores, 0600 en un directorio privado. Se escribe con un `flock` sobre el directorio (dos importaciones a la vez no se pisan), en un archivo nuevo que reemplaza al anterior con `rename`, sin seguir links y hasta 64 KiB; si la ruta nueva no entra, la importación se niega antes de pedir la passphrase. Para hacer lugar se copia la lista, se borra y se vuelve a importar cada `.env` de la copia que exista, sin usar `run` mientras tanto: sin lista no comprueba nada. Una lista que no es byte por byte lo que escribe `import-env` (campos de más, claves en otra caja o repetidas, espacios, escapes, una ruta dos veces, ninguna ruta, rutas relativas o sin limpiar, permisos abiertos, un link) es un error: `run` no arranca y la importación no la reescribe. Si el archivo no existe, la lista está vacía; por eso la carpeta, si existe, también tiene que ser del humano, privada y no un link: quien pudiera escribir en ella podría borrar la lista y `run` arrancaría sin comprobar nada.

**Chequeo en `run`** (después de `checkIsolation`, antes del firewall): por cada archivo anotado corre `sudo -n -u bitgote-agent bitgote probe-read <ruta>`. La sonda abre el archivo como el agente (sin bloquearse en un FIFO) y sale con un código propio: 4 si lo pudo abrir, 5 si se le negó, 6 si no existe. Solo 5 y 6 dejan seguir; 4 frena con "el agente puede leer un `.env` importado", y cualquier otro código, incluido el 1 de un `sudo` que falla, frena con "no se pudo comprobar". Así un error nunca se lee como "no puede leerlo". Lo comprueba el kernel, así que cuentan las ACL y los grupos.

`doctor` muestra cuántos archivos hay anotados, dónde está la lista y si se puede leer, pero no corre `sudo`: la comprobación como el agente la hace `run`.

**Límites del paso 1:**

- Se comprueba la **ruta**, no el archivo. Una copia o un hardlink del `.env` en otro lado no se ve; si el humano lo mueve, la ruta anotada deja de existir y no frena nada.
- Se comprueba al arrancar `run`. Si después alguien le da acceso al agente, no se nota hasta el próximo `run`.
- Un directorio o un FIFO en una ruta anotada cuentan como legibles: `run` no arranca (falla cerrado).
- No hay forma de "olvidar" un archivo anotado (ver preguntas abiertas).
- De la carpeta de estado se mira ella misma, no sus ancestros (igual que con la bóveda). Si el agente puede escribir en `~/.local/state` o en el `$XDG_STATE_HOME` elegido, puede reemplazar la carpeta entera.
- Lo que mide la sonda vale para ese momento. Si el `.env` está bajo una carpeta del agente, un proceso suyo que ya esté corriendo puede cerrarla mientras corre la sonda y abrirla después. El `.env` importado no va en carpetas del agente.

### Árbol del paso 1

```
internal/
├── dotenv/                       nuevo; crítico (valores): no se delega
│   ├── parse.go                  Parse([]byte) ([]Entry, []Skip, error); Entry{Name, Value secret.Value, Line}; Skip{Line, Name, Err}; MaxFileLen = 1 MiB
│   ├── parse_test.go             table-driven: lo que acepta y lo que rechaza
│   ├── skip_test.go              lo que saltea
│   ├── names.go                  checkNames/markHolders: qué nombres contienen un valor (vía redact)
│   ├── names_test.go
│   └── errors.go                 LineError{Line, Err} y un sentinel por regla
├── secret/secret.go              + OriginFile = "file": que `secret ls` diga de dónde vino
├── vault/                        crítico: no se delega
│   ├── add.go                    AddNew y CheckNew (la misma revisión sin guardar, antes de la pregunta)
│   ├── refcheck.go               checkRefs: ninguna referencia contiene un valor, en las dos direcciones, solo pares con algo nuevo (vía redact); lo llaman Put y AddNew
│   ├── refcheck_test.go
│   └── errors.go                 + ErrRefHoldsValue
└── cli/
    ├── secret_import_env.go      el comando; terminal y valores: no se delega
    ├── secret_import_env_test.go
    ├── secret_import_env_except_test.go
    ├── secret_import_env_vault_test.go   nombres y destino contra los valores de la bóveda
    ├── secret_set.go, secret_gen.go      devuelven ErrRefHoldsValue sin la referencia
    ├── envfiles.go               la lista: leer, validar, anotar con flock y rename
    ├── envfiles_test.go
    ├── readprobe.go              probe-read (oculto) y checkEnvFiles: sudo como el agente, códigos 4/5/6
    ├── readprobe_test.go
    ├── paths.go                  + stateDir()
    ├── run.go                    + checkImportedFiles, después de checkIsolation
    ├── doctor.go                 + línea ".env importados", sin sudo
    └── errors.go, message.go     + sentinels y mensajes en castellano
```

Delegación del paso 1: nada del código (valores, terminal, rutas del estado y un chequeo de seguridad). Se puede delegar después la parte de usuario del README.

## Preguntas abiertas

1. ¿Qué operaciones fijas necesita el deploy en cada proveedor? Unos deployan desde git, otros suben código o una imagen. Se define en el paso 3, con dos proveedores a la vez para no copiar la forma de uno.
2. ¿Se deja que el humano "olvide" un archivo anotado (por ejemplo, si lo reemplazó con valores de desarrollo)? Por ahora no: si el archivo ya no existe, no frena nada.

## Contexto de la prueba real

- `~/bitgote-zona/bitgote.yaml` existe, proyecto `sistemazona`, etapa 1 (solo `import`, sin reglas en `secrets:`). Quedan dos `PENDIENTE` (ID de proyecto y de entorno de Railway); no se aprobó ni se cargó ningún token.
- La rotación de las variables está prevista para el fin de semana del 2026-10-31, con la fase 6 tal como está.
