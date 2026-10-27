# Importar variables de un proveedor (fase 6)

Implementado. El porqué de cada decisión está en el README ("Importar variables: por qué así"); acá va el cómo.

## Para qué

Rotar las variables de Sistema Zona en Railway (backend) y Vercel (frontend) después del incidente de Railway. El agente tiene que saber **qué** variables hay sin ver **cuánto** valen. BitGoTe trae el inventario completo de la fuente, guarda los valores en la bóveda y al agente le devuelve solo los nombres, como referencias.

Además, todo lo importado entra en la redacción: si después una respuesta trae uno de esos valores (crudo, base64, URL o JSON escapado), el agente ve `[BITGOTE:REDACTED]`.

## Flujo

```
1. Humano: escribe la sección `import` en bitgote.yaml y corre `bitgote policy approve`.
2. Agente: POST https://bitgote.invalid/import/railway-api   (cuerpo vacío)
3. Proxy:  .invalid nunca resuelve: el proxy abre el TLS con su CA y contesta él,
           sin conectarse a nada. Solo en el puerto 443.
4. Proxy:  revisa el pedido: host, POST, /import/<nombre>, sin cuerpo.
           ¿`railway-api` está en la política? No → 403 (sin repetir el nombre).
           ¿La auditoría anda? ¿El token está en la bóveda? Si no, falla antes de preguntar.
5. Proxy:  pregunta por la TTY, con los datos de la política (no del agente):
           "¿Importar railway-api desde railway (proyecto …, entorno …, servicio …)
            a sistemazona/prod-api/, con el token … enviado a backboard.railway.com? [s]í / [n]o"
           Se pregunta cada vez: no hay "toda la sesión". La respuesta va a la auditoría,
           y si la auditoría falló al grabarla, el token no sale.
6. Proxy:  arma el pedido al proveedor (host, ruta y query fijos en el código), con el
           token en su header, y lo manda. Tope de 60 s, sin seguir redirecciones, y el
           host del proveedor tiene que resolver a una IP pública.
7. Proxy:  el adaptador lee la respuesta → entradas (NOMBRE, estado, valor).
           Suma los valores a la redacción, guarda los nuevos en la bóveda (todo o nada,
           sin pisar) y graba un evento por variable en la auditoría (solo referencias).
8. Agente recibe (también pasa por la redacción):
   {"import":"railway-api","refs":[
     {"ref":"sistemazona/prod-api/DATABASE_URL","status":"new"},
     {"ref":"sistemazona/prod-api/DEBUG","status":"short"},
     {"ref":"sistemazona/prod-api/SECRET_KEY","status":"kept"},
     {"ref":"sistemazona/prod-api/RAILWAY_ENVIRONMENT_NAME","status":"system"}]}
```

| Status | Qué pasó |
|---|---|
| `new` | Se guardó en la bóveda y se tapa desde ahora |
| `kept` | La bóveda ya la tenía: no se tocó. El valor del proveedor igual se tapa |
| `short` | Menos de 8 bytes (vacía incluida): no es un secreto. No se guarda ni se tapa |
| `unreadable` | El proveedor no la entrega (Vercel `sensitive`). No se guarda; igual se rota |
| `system` | Del proveedor, no un secreto (Railway `RAILWAY_*`). No se guarda ni se tapa |

Después, la rotación:

| Clase | Ejemplos | Qué se hace |
|---|---|---|
| Generable | `SECRET_KEY`, firmas JWT, tokens internos | `bitgote secret gen` y el agente la sube con la referencia |
| De terceros | Postgres, Mercado Pago, SMTP, ARCA, notificaciones | El humano la regenera en el proveedor, `bitgote secret set` por la TTY, y el agente la sube |
| No secreta | URLs, `DEBUG` | No se rota |

El agente propone la clasificación con los nombres; el humano decide. `secret set` sobre un valor importado lo pasa a `previous`, así queda el valor viejo para volver atrás.

## Política

```yaml
import:
  railway-api:
    provider: railway
    token: sistemazona/prod/RAILWAY_TOKEN
    project: 0f3c…                    # IDs de Railway
    environment: 9a1b…
    service: 5d2e…                    # opcional: sin servicio, las variables compartidas
    into: prod-api
  vercel-web:
    provider: vercel
    token: sistemazona/prod/VERCEL_TOKEN
    project: sistemazona-web
    team: team_abc123                 # opcional
    target: production                # production | preview | development
    into: prod-web
    rename:
      db-url: DB_URL                  # ejemplo: tiene que existir en el proveedor
```

| Campo | Regla |
|---|---|
| clave (`railway-api`) | `[a-z0-9][a-z0-9-]*`, hasta 63. Es lo único que manda el agente. |
| `provider` | `railway` o `vercel`. Otro valor es error de parseo. |
| `token` | Referencia del mismo `project`. Va solo en el pedido que arma el proxy hacia el host fijo del proveedor: en Railway en el header `Project-Access-Token` (token de proyecto, sin prefijo); en Vercel en `Authorization: Bearer`. No necesita regla en `secrets` para eso, y esta entrada no la habilita para nada más. |
| `project`, `environment`, `service`, `team`, `target` | Los que pida el proveedor, ni uno más: un campo de otro proveedor es error. Solo `[A-Za-z0-9_-]`, hasta 128. |
| `into` | Entorno de BitGoTe. Dos importaciones con el mismo `into` son error: dos fuentes con el mismo nombre se pisarían. |
| `rename` | Opcional. Nombre del proveedor → NOMBRE válido. Una clave que no aparece en la respuesta es error: el humano leería un renombre que no pasa. |

El host **no** se escribe: sale del adaptador. La sección entra en el sello de `policy approve` como el resto del archivo, y `policy summary` la muestra.

## Adaptadores

Uno por proveedor, código del binario, con tests sobre respuestas grabadas (sin red). Nunca se cargan, configuran ni generan en tiempo de uso.

**Railway** — `POST https://backboard.railway.com/graphql/v2`

```graphql
query($projectId: String!, $environmentId: String!, $serviceId: String) {
  variables(projectId: $projectId, environmentId: $environmentId, serviceId: $serviceId)
}
```

- Respuesta: `{"data":{"variables":{"NOMBRE":"valor",…}}}`. Se lee con un tipo fijo; `errors` presente (aunque sea `null`), `data` nulo o un valor que no sea string → error.
- Todo nombre que empieza con `RAILWAY_` (en mayúsculas) es de Railway: dominios, IDs, `RAILWAY_GIT_*`, etc. Sale como `system`, sin valor: no se guarda ni se tapa. Es por prefijo para no mantener una lista. El precio: una variable que uno crea a mano **en Railway** con nombre `RAILWAY_…` (por ejemplo `RAILWAY_API_TOKEN`) volvería como `system`, sin guardarse ni taparse; en Railway no se crean variables con ese prefijo. En la bóveda no hay restricción: `sistemazona/prod/RAILWAY_TOKEN` está bien. Un `rename` de una de estas es error.
- Sin `unrendered`: se importa el valor resuelto (`${{Postgres.DATABASE_URL}}` ya expandido), que es el que hay que tapar.
- El agente nunca escribe esta query: en GraphQL, con alias o anidando, podría darle a la respuesta la forma que quiera.

**Vercel** — `GET https://api.vercel.com/v10/projects/{project}/env?decrypt=true[&teamId=…]`

- Respuesta: `{"envs":[{"key","value","target","type","decrypted","gitBranch",…}],…}`. Sin lista `envs` → error.
- Se queda con las que tienen `target` igual al de la política (`target` puede venir como string o lista) y sin `gitBranch`.
- Por `type`: `plain` y `encrypted` descifrada se leen; `sensitive`, `secret` o `encrypted` sin descifrar → `unreadable`; `system` se ignora; un tipo desconocido → error.
- Paginación: si `pagination.next` no es nulo, la importación falla (`ErrPaginated`). El parámetro de página no está documentado y no se adivina.
- Si Vercel avisa que oculta variables de `production` a este token → error (`ErrHidden`): lo que no se ve no se puede tapar.

**Reglas comunes**

- Respuesta del proveedor: status 200, hasta 4 MiB, `Content-Encoding` solo identidad, `Content-Type` JSON. Cualquier otra cosa → error, y **el cuerpo nunca se devuelve al agente ni va al error**.
- Nombres: tienen que cumplir `[A-Za-z_][A-Za-z0-9_]*` (o estar en `rename`). Uno inválido o repetido rechaza toda la importación. El error lo nombra solo si el nombre no contiene ningún valor de la respuesta; si no, dice "a variable whose name holds a value". El proxy tapa sus errores, pero con los valores que tenía antes del pedido: los de esta respuesta todavía no están. Cuentan todos los que el adaptador se queda como texto, de 8 bytes o más y no `system`, también los de la variable que falló. En Vercel no cuentan los de otro `target` ni los de una rama, que se descartan antes: un nombre que contenga uno de esos saldría en el error. Lo mismo para un valor inválido o que no es texto, y un tipo desconocido de Vercel.
- Un nombre que contiene un valor (de esta importación o de la bóveda, en cualquier mayúscula) rechaza toda la importación antes de guardar nada, y el error no dice cuál: el nombre iría a la auditoría y a la bóveda, donde nada lo tapa.
- Si la auditoría falla mientras graba las variables, el agente recibe 503 y no las referencias.
- Valores: menos de 8 bytes → `short`. Un valor con NUL, UTF-8 inválido o de más de 64 KiB rechaza toda la importación (`ErrBadValue`).

## Bóveda y redacción

- **No pisa.** `vault.AddNew` agrega solo lo que no está y guarda todo o nada. Lo que ya existe vuelve como `kept`. El valor del proveedor igual se suma a la redacción de la sesión (en memoria, sin guardarlo): si difiere del de la bóveda, también se tapa. Al agente no se le dice si son iguales.
- Primero se suma a la redacción y después se guarda: si guardar falla, los valores igual quedan tapados.
- Origen nuevo: `imported`, junto a `set` y `generated`.
- `redact.Redactor.Add` suma valores durante la sesión, con lock.
- Lo importado **no habilita nada**: para usar una referencia en un pedido sigue haciendo falta su regla en `secrets`.

## Errores (sentinels)

- `proxy`: `ErrImportRequest` (no es `POST /import/<nombre>` sin cuerpo), `ErrImportNotAllowed` (nombre que no está en la política), `ErrImportDenied` (el humano dijo que no, o la terminal falló), `ErrImportFailed` (token, proveedor, formato, nombre que contiene un valor o bóveda; sin el cuerpo).
- `provider`: `ErrBadResponse`, `ErrBadName`, `ErrBadValue`, `ErrDuplicateName`, `ErrPaginated`, `ErrHidden`.
- `policy`: errores de parseo de la sección, como los demás.

## Árbol

```
internal/
├── policy/import.go          sección `import`: parseo y validación
├── provider/                 crítico (no se delega)
│   ├── provider.go           Entry{Name, State, Value}, Fetch, Doer, Source
│   ├── field.go              una variable tal como la leyó el adaptador; cómo la nombra un error
│   ├── railway.go            pedido fijo + lectura
│   ├── vercel.go             pedido fijo + lectura
│   ├── errors.go
│   └── testdata/             respuestas grabadas, con valores inventados
├── proxy/import.go           host reservado bitgote.invalid, aprobación, bóveda, redacción
├── redact/                   Add con lock
├── secret/                   OriginImported, ValidateName
├── vault/add.go              AddNew: sin pisar, todo o nada
└── cli/approver.go           la pregunta por la TTY
```

`provider` importa `secret` y `net/http`; no importa `vault` ni `proxy`. El proxy le pasa un `Doer` que agrega el token, fija el host y no sigue redirecciones.

## Límites

- **El token puede leer más de lo importado.** Lo que no está en la bóveda no se tapa. Por eso se importa todo lo que el token ve (un token de Railway por proyecto y entorno), y la regla del token en `secrets` se limita a los métodos y rutas de escritura. En Vercel: `POST`/`PATCH`/`DELETE` en `/v10/projects/<p>/env*`, sin `GET`. En Railway no alcanza: todo es `POST /graphql/v2`, y el agente puede consultar otros entornos si el token llega; usar un token de proyecto y entorno.
- **Deploy de código.** Si el agente puede subir código que imprima el entorno en los logs, ningún proxy lo frena. En la sesión de rotación el agente no tiene permiso de escritura en el repo ni en los deploys de código (solo el redeploy que dispara el cambio de variables).
- **Valores cortos.** Lo que tiene menos de 8 bytes no se tapa: taparía cada `true` o `1234` de las respuestas.
- **AWS, GCP y otros:** sin adaptador en v0.1. Se rechazan.
