# Arranque sencillo de agentes

Estado: **propuesta del 2026-10-28**, sin implementación. Complementa
[`idea-uso-diario.md`](idea-uso-diario.md): ese documento conecta proveedores
de infraestructura; este resuelve cómo iniciar el agente que los opera.

**Actualización del mismo día:** el aislamiento con un usuario aparte que
asume este documento quedó reemplazado por la jaula de
[`decision-jaula.md`](decision-jaula.md). Eso abarca el login como usuario
aislado, `setup`, las dos terminales y el árbol propuesto. Siguen vigentes los
requisitos, la separación entre autenticación y secretos, el transporte y el
papel de MCP.

## Requisitos confirmados por Matías

- Conservar las suscripciones existentes. Una API key no las reemplaza.
- Admitir también API keys y agentes locales o comandos propios.
- Claude Code es un ejemplo: el diseño debe servir para Codex, Cursor y otros.
- Preparar una vez y arrancar con un comando; no configurar proxy, certificados
  y permisos a mano en cada sesión.
- Mantener la política y las aprobaciones humanas fuera del alcance del agente.

## Propuesta

Extender el lanzador existente, con perfiles pequeños por agente. Mantener el
cliente oficial y su interfaz: BitGoTe controla su ejecución desde afuera.
El núcleo sigue sin depender de un modelo ni de su SDK.

Experiencia objetivo; **estos argumentos nuevos todavía no existen**:

```sh
bitgote setup --agent claude --workspace /ruta/proyecto
bitgote login claude
bitgote run claude

bitgote login codex
bitgote run codex
bitgote run cursor
bitgote run -- /ruta/mi-agente --opcion
```

`cursor` nombraría al perfil de **Cursor CLI**. El editor gráfico requiere una
integración distinta; lanzar su ejecutable no demuestra que su agente y sus
procesos hayan quedado aislados.

La preparación detectaría el ejecutable real y sus dependencias, comprobaría
acceso como usuario aislado y propondría los pasos privilegiados necesarios.
No abriría el home del humano para alcanzar un binario: un enlace dentro de
ese home tampoco resuelve el acceso. Las actualizaciones de una instalación
compartida deben quedar a cargo del humano, fuera del agente.

El perfil define comando de arranque y login, directorio de configuración,
variables de proxy/CA, ajustes de transporte y destinos necesarios. Propone
reglas concretas para revisar y sellar: no amplía la política en silencio.
Los perfiles iniciales serían código revisado del binario, sin plugins nuevos.

## Autenticación y secretos son dos problemas distintos

| Modalidad | Primera solución | Alcance real |
|---|---|---|
| Suscripción | Login nativo del cliente oficial en la cuenta aislada; configuración persistente separada por herramienta | Conserva la suscripción; la credencial debe estar disponible para el cliente |
| API key | Referencia de bóveda e inyección en el destino autorizado, cuando el cliente y el protocolo lo permitan | El proceso puede trabajar sin recibir la clave real; requiere pruebas por integración |
| Agente local o script | Comando genérico dentro del mismo aislamiento | No presupone un proveedor de modelos ni autenticación |

Los secretos de Railway, Vercel, AWS y del proyecto siguen en la bóveda y se
usan por referencias u operaciones controladas. No se copian sesiones de esas
CLIs al entorno del agente para hacer más cómodo el arranque.

**Limitación que hay que mostrar:** un login de suscripción en el home aislado
no oculta su token frente a herramientas que corren con el mismo usuario.
Separar carpetas tampoco aísla procesos que comparten UID. Hoy BitGoTe usa
un único usuario de agente y un proxy por máquina: este diseño no agrega
aislamiento entre sesiones ni promete ejecución concurrente independiente.

Para ocultar también el token de suscripción habría que probar un mecanismo
específico por cliente, con renovación, metadatos de cuenta y almacenamiento.
Por ejemplo, Claude documenta `CLAUDE_CODE_OAUTH_TOKEN`: usar una referencia en
esa variable e inyectarla en tránsito es una **hipótesis pendiente de prueba**,
no soporte confirmado ni una solución universal para Codex o Cursor.

## Transporte: aprovechar lo que ya existe

1. **Login e inferencia con credencial nativa:** considerar los destinos de
   modelo como túneles TLS cuando la política lo permita. El proxy ya tiene
   este modo; no necesita leer ni reconstruir el stream. No inspecciona cuerpos,
   rutas ni credenciales dentro del túnel, y no redacta ese tráfico.
2. **Operaciones con secretos gestionados:** mantener la intercepción y las
   comprobaciones actuales. Un perfil no puede forzar un túnel sobre un host
   que necesita intercepción por sus reglas o secretos.
3. **Inferencia con clave inyectada:** requiere resolver streaming interceptado.
   Hoy `internal/proxy/forward.go` lee la respuesta completa antes de enviarla
   y limita toda la respuesta a dos minutos. No alcanza agregar una variable
   a `run`: hay que entregar datos progresivamente conservando redacción,
   límites, cancelación y auditoría. La intercepción actual también rechaza
   upgrades y sirve HTTP/1.1; no promete WebSockets interceptados.
4. **Modelo servido localmente:** es otro caso de transporte. No habilitar
   localhost ni la red privada completos. Autorizar un servicio concreto por
   dirección y puerto. El proxy actual solo admite HTTPS: un backend HTTP local
   necesita un relay controlado u otra implementación explícita. Un agente
   con modelo embebido no necesita ese acceso de red.

Esto permite probar primero las suscripciones por túnel sin convertir el
streaming interceptado en requisito de todas las modalidades.

## Un comando y un canal humano confiable

El lanzador debe coordinar proxy y agente, comunicar fallos y limpiar la sesión
al terminar. Se reutilizarían `startProxy`, el lanzamiento aislado y sus
comprobaciones; no hace falta introducir un servicio permanente para empezar.

El objetivo de un comando no significa que proxy y agente lean simultáneamente
la misma terminal. La interfaz del agente y las aprobaciones necesitan canales
separados. Primero se prueba con las dos terminales actuales; después se
automatiza su apertura o se diseña una consola que controle el PTY del agente.
Una aprobación de BitGoTe nunca se responde desde una herramienta MCP ni desde
el chat del agente. Tampoco se considera confiable un prompt impreso por él.

## Qué papel tienen MCP y un harness

- **MCP:** interfaz opcional para inventario y operaciones concretas, reutilizando
  política, bóveda y aprobación humana. Un servidor MCP por sí solo no controla
  lo que el agente hace mediante shell, archivos o conexiones propias.
- **Hooks e integraciones nativas:** ayudan a explicar bloqueos y coordinar la
  interfaz. La seguridad sigue dependiendo de controles externos.
- **Harness propio:** solo si se decide construir otra experiencia de agente.
  Obliga a mantener sesiones, herramientas y protocolos; no conserva por sí
  mismo las suscripciones. No es necesario para resolver este arranque.

## Árbol propuesto antes de implementar

```text
internal/agent/
  profile.go                 # datos comunes y validación
  claude.go                  # perfil del cliente oficial
  codex.go
  cursor.go                  # CLI; editor gráfico por separado
  profile_test.go
internal/cli/
  login.go                   # login oficial mediante lanzamiento aislado
  login_test.go
  session.go                 # coordinación; reutiliza run y startProxy
  session_test.go
  run.go                     # selección de perfil y comando genérico
  setup.go                   # preparación y diagnóstico del ejecutable
docs/
  arranque-agentes.md
```

No agregar un SDK ni un sistema de plugins para esta etapa. Las modificaciones
de streaming tendrán su propio árbol y revisión cuando empiece esa etapa.

## Pruebas que deciden el soporte

1. Claude Code y Codex con suscripción: login como usuario aislado, arranque,
   respuesta progresiva, reinicio y renovación del login. Cursor CLI después,
   con su protocolo y configuración propios.
2. Ninguna salida directa de red del agente o de sus hijos; denegación de un
   destino no permitido. El perfil no cambia el sello ni agrega permisos solo.
3. Binario y dependencias accesibles sin abrir el home del humano; secretos
   importados, bóveda y sesiones de infraestructura inaccesibles para el agente.
4. Claves de API con credenciales ficticias y upstream local controlado: destino
   y header exactos, sin valores en entorno, argv, logs o respuesta al agente.
5. Streaming interceptado: entrega antes del fin, valores partidos entre lecturas,
   límites de tamaño, pausas, cancelación y cierre del proxy. Conservar el alcance
   documentado de redacción; no prometer detectar transformaciones arbitrarias.
6. Agente personalizado y modelo local: destino específico permitido y otros
   puertos bloqueados; sin abrir excepciones generales al firewall.

Hasta completar estas pruebas, la compatibilidad indicada por documentación
no cuenta como integración real validada. Esta investigación solo ejecutó
`claude --version` (2.1.312); no inició logins ni consumió APIs.

## Fuentes verificadas

- [Claude: proxy y CA](https://code.claude.com/docs/en/network-config).
- [Claude: variables](https://code.claude.com/docs/en/env-vars): API key y OAuth
  token son modalidades diferentes. `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`
  apaga tráfico opcional, pero tiene efectos sobre funciones y no cubre por sí
  sola el registro automático del marketplace.
- [Claude: launcher nativo](https://code.claude.com/docs/en/corporate-launcher):
  posible integración futura para procesos en background; su contrato exige
  preservar el entorno, así que no se puede conectar directamente al `run`
  actual, que lo reconstruye con una lista permitida.
- [OpenAI: autenticación de Codex](https://learn.chatgpt.com/docs/auth): cuenta
  ChatGPT, API key y login por código de dispositivo; caché local de credenciales.
- [Cursor CLI: autenticación](https://cursor.com/docs/cli/reference/authentication).
- [Cursor CLI: proxy y transporte](https://cursor.com/docs/cli/reference/configuration):
  documenta `NODE_USE_ENV_PROXY=1`, CA adicional y fallback HTTP/1.1 con SSE.
