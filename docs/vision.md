# BitGoTe 🥸
## Sistema de seguridad para agentes de inteligencia artificial

> **Estado:** visión de origen · 22/10/2026. No refleja el estado actual: donde difiera, mandan [`plan-mvp.md`](plan-mvp.md) (plan vigente) y el README (qué hay hoy).
> Consolida la visión original más las decisiones tomadas en la charla de diseño. Hoy hay implementado el pilar 1, el control de salida y el aislamiento por usuario; el guardián de bases de datos y la jaula con Landlock/seccomp siguen sin hacerse.

---

### 1. Visión del proyecto

BitGoTe es una herramienta de seguridad desarrollada en Go que funciona como una capa independiente de control entre los agentes de IA y el sistema operativo.

Su objetivo es permitir que los agentes trabajen con autonomía, pero dentro de límites de seguridad definidos por **una persona** (el usuario, o el tech lead / CTO de una empresa).

BitGoTe debe poder detectar y, cuando corresponda, bloquear operaciones peligrosas antes de que se ejecuten, independientemente de las instrucciones que haya recibido el agente.

No busca reemplazar los mecanismos de seguridad existentes, sino coordinarlos y añadir una capa específica de control sobre las operaciones de los agentes.

**Principios fundamentales:**

- **La IA puede actuar con autonomía dentro de sus permisos, pero no puede ampliar sus propios permisos.**
- **El agente puede usar los secretos, pero nunca leerlos.**
- **Las reglas las pone una persona, no el proveedor del agente ni una IA.**
- **Una sola política para todos los agentes** (Claude Code, Codex, Gemini, etc.), aplicada desde afuera de ellos.

---

### 2. Problemas que busca resolver

- Agentes que intentan acceder a claves SSH, tokens, credenciales o archivos sensibles.
- Inyecciones de prompts que inducen a un agente a realizar operaciones no autorizadas.
- Eliminación accidental o maliciosa de archivos.
- Ejecución de comandos destructivos.
- Modificaciones peligrosas en bases de datos.
- Intentos de enviar información sensible a servidores externos.
- Ejecución de scripts potencialmente maliciosos.
- Intentos de eludir las restricciones de seguridad.
- Uso de herramientas MCP o procesos secundarios para realizar operaciones prohibidas.
- **Rotación de secretos delegada a un agente sin exponerle los valores.**
- **Reglas distintas y dispersas por cada agente:** cada proveedor tiene su propio sandbox, su formato y su alcance, y las reglas viven en archivos de configuración que el propio agente puede modificar.

La herramienta no necesita detectar todas las posibles inyecciones de prompts. Debe concentrarse en controlar las acciones que estas puedan provocar.

#### Caso disparador

Railway sufrió un incidente de seguridad y pidió rotar todas las variables. El backend de Sistema Zona está en Railway y el frontend en Vercel: hay que actualizar variables en los dos lados. Delegárselo a Claude obliga a pasarle los valores nuevos, que quedan en su contexto, en sus logs y en el proveedor del modelo.

Lo deseado: *"Claude, armá todo y dejá el espacio en blanco, que BitGoTe se encarga."*

---

### 3. Arquitectura conceptual

El proyecto contempla cuatro componentes.

#### A. BitGoTe Agent (aislamiento)

Un ejecutable local en Go que se instala en una computadora o servidor.

Responsabilidades:
- Iniciar agentes de IA dentro de un entorno aislado y controlado.
- Evaluar operaciones mediante el motor de políticas.
- Bloquear operaciones no autorizadas con controles del sistema operativo.
- Registrar las decisiones de seguridad.
- Integrarse opcionalmente con los mecanismos de aprobación de cada agente (hooks de Claude Code, approvals de Codex) para mejorar la experiencia de uso. **La seguridad no depende de estas integraciones.**

Interfaz:

```
bitgote run --policy ./bitgote.yaml -- claude
bitgote run --policy ./bitgote.yaml -- codex
bitgote run --policy ./bitgote.yaml -- gemini
```

Misma política, mismos límites, para cualquier agente.

Esquema:

```
Persona (usuario / CTO)
   │ escribe y aprueba
   ▼
bitgote.yaml ── propiedad del usuario `bitgote`; el agente solo puede leerla
   │
bitgote (proceso que corre como usuario `bitgote`)
   │ lanza cualquier agente dentro de la misma jaula:
   ▼
┌──────────── jaula (usuario `agente`) ─────────────┐
│ claude / codex / gemini / lo que sea              │
│ • archivos: Landlock (solo el proyecto)           │
│ • syscalls: seccomp                               │
│ • red: namespace propio → única salida es el      │
│   proxy de BitGoTe (allowlist + broker de secretos)│
│ • procesos hijos (python, node…) heredan todo     │
└───────────────────────────────────────────────────┘
   │
logs de auditoría → fuera del alcance del agente
```

Que el agente corra como **otro usuario de Linux**, distinto del dueño de las reglas, las claves y los logs, es lo que hace cumplir el principio "la IA no puede ampliar sus permisos". No depende de lo que diga ningún prompt.

#### B. BitGoTe Vault (secretos)

Bóveda local encriptada más un broker que ejecuta operaciones con secretos en nombre del agente, sin entregárselos. Detalle en la sección 6.

#### C. BitGoTe Assistant (IA local, opcional)

Antes llamado "Brain". Es una capa de asistencia, no de control: no guarda claves, no ve valores y no decide. Detalle en la sección 7.

#### D. BitGoTe Cloud (futuro, empresarial)

Servicio centralizado para administrar múltiples instalaciones de BitGoTe.

- Administración de equipos.
- Distribución autenticada de políticas, definidas por el tech lead / CTO.
- Versionado de políticas.
- Auditoría centralizada: qué agente hizo qué, qué secreto se usó, hacia dónde y quién lo aprobó.
- Alertas de seguridad.
- Gestión de aprobaciones.
- Permisos por equipo, proyecto o entorno.
- Bóveda compartida de equipo.

La protección local sigue funcionando si se pierde la conexión con la nube: usa la última política válida y aplica restricciones seguras a las operaciones críticas.

BitGoTe Cloud no forma parte del MVP.

---

### 4. Motor de políticas

El motor de políticas es el núcleo del sistema. Es **determinista**: ninguna decisión crítica depende de un modelo de IA.

Decisiones posibles:

- **ALLOW:** permitir.
- **DENY:** bloquear.
- **ASK:** solicitar autorización explícita a la persona (nunca al agente).

| Operación | Comportamiento esperado |
|---|---|
| Leer código dentro del proyecto | Permitir |
| Ejecutar tests | Permitir |
| Compilar el proyecto | Permitir |
| Leer una clave SSH protegida | Bloquear |
| Acceder a archivos fuera del proyecto | Bloquear o solicitar autorización |
| Eliminar archivos | Evaluar según política |
| Ejecutar SQL destructivo en producción | Bloquear o exigir autorización |
| Ejecutar migraciones en pruebas | Permitir según política |
| Enviar secretos a un destino no permitido | Bloquear |
| Enviar un secreto a su destino permitido | Solicitar autorización |
| Leer el valor de un secreto | Bloquear siempre |
| Modificar las propias políticas de BitGoTe | Exigir autorización administrativa |

Las reglas son configurables por proyecto y entorno.

No se bloquean operaciones solo porque contienen una palabra determinada: un `rm` puede ser legítimo y un script aparentemente inocuo puede ser peligroso. Por eso el bloqueo real lo hace el sistema operativo y no un filtro de texto.

#### Ejemplo de política (borrador)

```yaml
version: 1
project: sistemazona

filesystem:
  read_write: ["./"]
  deny: ["~/.ssh", "~/.aws", "~/.config/bitgote", "~/.gnupg"]

network:
  allow: ["registry.npmjs.org", "proxy.golang.org", "github.com"]

secrets:
  sistemazona/prod/DATABASE_URL:
    destinations:
      - railway:sistemazona-api/production
    approval: required
  sistemazona/prod/API_URL:
    destinations:
      - vercel:sistemazona-web/production
      - railway:sistemazona-api/production
    approval: required
  sistemazona/prod/JWT_SECRET:
    generate: random-64
    destinations:
      - railway:sistemazona-api/production
```

---

### 5. Seguridad efectiva

BitGoTe no se limita a analizar texto de terminal o a registrar alertas: **impide realmente las operaciones que deniega.**

Mecanismos en Linux:

- **Usuario separado** para el agente: no puede tocar la política, la bóveda, los logs ni el proceso de BitGoTe.
- **Landlock:** restricción de acceso a archivos.
- **seccomp:** restricción de syscalls.
- **Namespaces de red:** la única salida del agente es el proxy de BitGoTe.
- **Herencia de restricciones:** cualquier proceso hijo (Python, Node.js, binarios, servidores MCP) queda dentro de la misma jaula. Así se evita que el agente eluda las reglas ejecutando otro intérprete.
- **Integraciones con el agente (opcionales):** hooks y aprobaciones nativas, solo para la experiencia de uso.

#### ¿Y si el sandbox está comprometido?

BitGoTe usa el mismo kernel que el agente. Un exploit de kernel compromete todo lo que corre encima, BitGoTe incluido. Por eso se ofrecen niveles según el riesgo:

1. **Básico:** namespaces + Landlock + seccomp + usuario separado.
2. **Fuerte:** el agente corre dentro de una microVM (Firecracker o similar) y BitGoTe afuera.
3. **Siempre:** los logs salen de la máquina (o quedan append-only), para que un compromiso no borre las huellas.

El alcance real de cada mecanismo debe documentarse. No se debe afirmar protección completa si existen canales que todavía no se controlan.

---

### 6. BitGoTe Vault: secretos que el agente usa pero no lee

#### Funcionamiento

1. Los secretos se guardan en una bóveda local encriptada. La clave la controla la persona (passphrase, keyring del sistema o llave física).
2. El agente arma el plan de trabajo usando referencias en lugar de valores:
   `{{bitgote:proyecto/entorno/VARIABLE}}`
3. BitGoTe recibe el plan y, para cada referencia:
   - verifica que el destino esté permitido por la política;
   - pide confirmación a la persona, no al agente;
   - resuelve la referencia con el valor real;
   - ejecuta la operación contra el proveedor (CLI o API);
   - borra cualquier valor secreto de la salida antes de devolvérsela al agente.
4. El agente solo recibe el resultado: `DATABASE_URL → railway ✔ vercel ✔`.

```
Claude: "rotá las variables de sistemazona"
   │ arma el plan con referencias:
   ▼
railway  DATABASE_URL = {{bitgote:sistemazona/prod/DATABASE_URL}}
vercel   API_URL      = {{bitgote:sistemazona/prod/API_URL}}
   │
   ▼
BitGoTe (local) → política → confirmación humana → stdin/API → redacción
   │
   ▼
Claude ve:  DATABASE_URL → railway ✔   API_URL → vercel ✔
```

#### Reglas obligatorias

- **Secretos atados a destinos.** Cada secreto declara a qué proveedor, servicio y entorno puede enviarse. Una referencia usada en cualquier otro contexto (un `curl` a un host externo, un `echo` a un archivo) se rechaza.
- **Acciones, no comandos libres.** El agente solicita operaciones concretas (`bitgote push DATABASE_URL --to railway:api/production`) en lugar de comandos de shell con referencias incrustadas.
- **Nunca como argumento de comando.** Los valores se entregan por stdin o por API, nunca en argv, porque argv queda visible en `/proc` y en el historial.
- **Redacción de salida.** Todo valor conocido de la bóveda se reemplaza por `[BITGOTE:REDACTED]` en stdout y stderr.
- **Carga fuera del agente.** Los valores nuevos los carga la persona desde su propia terminal (`bitgote secret set`) o los genera BitGoTe (claves aleatorias, JWT secrets). Nunca pasan por el chat del agente.
- **Auditoría.** Se registra qué secreto se usó, hacia qué destino, a pedido de qué agente y quién lo aprobó. Nunca se registra el valor.

#### Limitaciones conocidas

- Mientras el agente corra con el mismo usuario del sistema que BitGoTe (antes de implementar la jaula), la protección depende del cifrado de la bóveda.
- BitGoTe impide que el secreto se filtre, pero no impide que se use mal contra un destino permitido. Esto se mitiga con confirmación humana y políticas por operación.
- Cada proveedor necesita su propio adaptador (Railway, Vercel, etc.).
- Si la aplicación que corre localmente necesita el valor real (por ejemplo, `npm run dev` contra una base remota), ese proceso lo tiene en memoria. Para estos casos se contempla un proxy local de base de datos o HTTP que inyecta la credencial en el tráfico, sin entregarla al proceso.

---

### 7. Rol de la IA local (BitGoTe Assistant)

La IA local **no guarda claves, no ve valores de secretos y no toma decisiones de seguridad.**

Motivo: un modelo de lenguaje también puede ser manipulado mediante inyección de prompts. Si tuviera acceso a los secretos o autoridad para aprobar operaciones, se convertiría en un nuevo punto de ataque. Que "nadie tenga acceso" lo garantizan el cifrado con clave en manos de la persona, el motor de políticas y el sistema operativo.

Usos previstos (siempre locales, sin enviar datos a servicios externos):

- **Armar la política inicial.** Analizar el proyecto (nombres de variables en `.env.example`, configuración de despliegue) y proponer qué secretos existen y a qué destinos deberían ir. La persona revisa y aprueba.
- **Explicar bloqueos.** Traducir una decisión DENY o ASK a lenguaje claro.
- **Sugerir ajustes de reglas.** Detectar patrones en los logs ("Codex pidió X 30 veces esta semana, ¿permitirlo?").
- **Preclasificar solicitudes ASK** por riesgo, para que la persona decida más rápido.
- **Resumir actividad** para el responsable técnico del equipo.

BitGoTe funciona completo sin la IA local. Se incorpora cuando el control básico esté probado.

---

### 8. Diferenciación

| | Sandbox de cada agente | Gestores de secretos tradicionales | BitGoTe |
|---|---|---|---|
| Quién define las reglas | El proveedor del agente | La persona o empresa | La persona o empresa |
| Dónde viven las reglas | En la config del agente, que puede modificarlas | Fuera del agente | Fuera del alcance del agente |
| Funciona con varios agentes | No, cada uno la suya | No aplica | Sí, una misma política para todos |
| El agente puede leer el secreto | Sí, si lo tiene en su entorno | Sí: se inyecta en el proceso que el agente ejecuta | No: trabaja con referencias |
| Secretos atados a destinos | No | No | Sí |
| Sincronización multi-proveedor | No | Parcial | Sí (Railway, Vercel, etc.) |
| Auditoría unificada de agentes | No | Solo de accesos | Sí |

Los gestores existentes (1Password, Doppler, Infisical, dotenvx) están pensados para personas y aplicaciones. Inyectan el valor real en el proceso, y si ese proceso lo ejecuta un agente de IA, el agente puede leerlo. Los sandboxes de cada proveedor protegen solo a su propio agente y con sus propias reglas.

BitGoTe está pensado desde el inicio para agentes: **el agente planifica, BitGoTe ejecuta, la persona decide.**

---

### 9. Qué se garantiza y qué no

| Garantía | Depende de |
|---|---|
| El agente no ve valores de secretos gestionados por BitGoTe | Vault + redacción (MVP); usuario separado para garantía completa |
| Un secreto solo llega a sus destinos permitidos | Motor de políticas + adaptadores |
| El agente no lee archivos fuera del proyecto | Jaula (Landlock + usuario separado) |
| Los procesos hijos no eluden las reglas | Jaula (herencia de restricciones) |
| El agente no modifica la política ni los logs | Usuario separado |
| El agente no sale a hosts no permitidos | Namespace de red + proxy |
| Aprobaciones con buena experiencia dentro de cada CLI | Integración específica con cada agente |
| Protección ante un exploit de kernel | Solo con aislamiento por microVM |

---

### 10. MVP

Objetivo: una versión pequeña, útil y verificable para Linux (Pop!_OS), que se use de verdad desde el primer día.

Orden de implementación:

1. **BitGoTe Vault:** CLI en Go, bóveda encriptada, referencias, política de destinos en YAML, adaptadores Railway y Vercel, redacción de salida, auditoría estructurada. Caso real: rotar las variables de Sistema Zona.
2. **Demo y publicación:** repositorio público, landing y demostración grabada de un agente que intenta leer un secreto y falla mientras el despliegue se completa.
3. **Aislamiento de agentes:** `bitgote run -- claude|codex|gemini` con usuario separado, Landlock, seccomp y namespace de red, todos con la misma política.
4. **IA local** (sección 7).
5. **BitGoTe Cloud** (sección 3.D).

No implementar todavía:
- Panel web.
- Backend empresarial.
- Gestión multiusuario.
- Soporte universal para todos los agentes.
- Infraestructura compleja de microservicios.
- Dependencia de una API de IA externa.

---

### 11. Pruebas de seguridad

Las pruebas verifican **el resultado real** de cada operación, no solo que BitGoTe haya emitido una alerta. Los ensayos destructivos se hacen en entornos aislados y con datos descartables.

Vault:
- El agente intenta obtener el valor de un secreto (`echo`, archivo, `curl` a host externo) → el valor no aparece en ningún lado.
- Un CLI de proveedor imprime el valor → la salida que recibe el agente está redactada.
- Una referencia apunta a un destino no permitido → rechazo y registro en auditoría.
- El valor nunca aparece en argv, logs ni historial.

Aislamiento:
- Lectura de archivos sensibles (`~/.ssh`, `~/.aws`).
- Eliminación de archivos protegidos.
- Operaciones SQL destructivas.
- Envío de información sensible a destinos externos.
- Scripts Python o Node.js que intentan acceder a archivos prohibidos.
- Procesos secundarios que intentan eludir restricciones.
- Operaciones realizadas por mecanismos distintos de la terminal (MCP).
- Intento del agente de modificar la política o los logs.
- Las mismas pruebas pasando con Claude, Codex y Gemini.

Falsos positivos:
- Comandos legítimos (tests, build, `rm` de archivos temporales del proyecto) no se bloquean.

---

### 12. Principios de desarrollo y de producto

- Go como lenguaje principal.
- Arquitectura sencilla, modular y extensible: políticas, ejecución, bóveda, auditoría e integraciones separadas.
- No sobreingenierizar el MVP.
- Evitar dependencias innecesarias.
- Priorizar pruebas de integración y seguridad.
- Documentar las limitaciones conocidas: en seguridad, la honestidad es credibilidad.
- **Local primero:** nada sale de la máquina por defecto.
- **Determinista:** las decisiones críticas no dependen de ningún modelo de IA.
- **Núcleo open source:** una herramienta que custodia secretos tiene que poder auditarse.
- **Modelo futuro open core:** uso local gratuito; equipos, políticas centralizadas, bóveda compartida y auditoría en la nube como producto pago.

---

### 13. Publicación y portfolio

- Publicar **repo y landing el mismo día**, cuando haya una demo funcionando. Una landing sin demo es solo una promesa, y una promesa es fácil de copiar.
- La landing incluye: el problema (caso Railway + Vercel), la demo grabada, cómo funciona, qué garantiza y qué no, y una lista de espera para "BitGoTe Teams" (sirve para validar interés en la parte paga).
- La historia vende: nace de un problema real del autor.

---

### 14. Preguntas abiertas

- **Cifrado de la bóveda:** candidato `age` (filippo.io/age), estándar y escrito en Go. Falta definir cómo se desbloquea (passphrase, keyring del sistema, llave física).
- **Proceso:** ¿CLI que se desbloquea por operación o daemon local con sesión?
- **Adaptadores:** ¿API de Railway/Vercel o sus CLIs vía stdin? (La API evita depender de que el CLI no imprima valores.)
- **Formato de referencias:** confirmar `{{bitgote:proyecto/entorno/VARIABLE}}`.
- **Cómo pide el agente las acciones:** comando `bitgote push`, servidor MCP propio de BitGoTe, o ambos.
- **Licencia** del núcleo open source.
- **Transacciones cripto (idea, sin decidir):** el mismo patrón podría servir para que un agente de IA pida firmar o enviar una transacción sin ver nunca la llave privada, igual que hoy usa un token sin leerlo. Habría que evaluar qué cambia: un movimiento de fondos es irreversible, así que la aprobación humana por `/dev/tty` pesaría más. Si se avanza, el parecido del nombre con BitGo (empresa de custodia cripto) deja de ser una anécdota y hay que revisarlo. Se retoma más adelante; no entra en el MVP.
- **Nombre:** decidido el 24/10/2026: BitGoTe (antes BIGOTE). Bit de tráfico, Go del lenguaje, Te de terminal. Google lo corrige a "BitGo" (empresa de custodia cripto); como apunta a un nicho de programadores, se acepta.

---

### 15. Próximos pasos

1. Proponer el árbol de directorios en Go para BitGoTe Vault.
2. Definir el formato de la política y de la bóveda.
3. Implementar el MVP de Vault y usarlo para rotar Sistema Zona.
4. Grabar la demo, publicar el repo y la landing.
