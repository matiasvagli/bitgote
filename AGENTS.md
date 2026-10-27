# Reglas de trabajo — Matías

Reglas globales para cualquier agente. Responder siempre en español.

## Commits y PRs

- **No se commitea sin pedido explícito.**
- Los commits y PRs van solo a nombre de Matías: **sin** `Co-Authored-By`, sin "Generated with ..." ni atribución a ninguna IA.


## Arquitectura y diseño

- Usar **DDD** siempre que aporte valor; desacoplar servicios siempre que se pueda.
- **No sobre-ingeniería**: la solución más simple que resuelva el problema, pero lo más ordenada posible. No agregar capas/abstracciones "por si acaso".
- Usar el patrón **Repository** siempre que se pueda para el acceso a datos.
- **CQRS**: no aplicarlo por defecto; si el sistema lo amerita, proponerlo y esperar confirmación.
- Antes de escribir un módulo o feature grande, **proponer primero el árbol de archivos** y recién después escribir código.

## Tamaño y organización de archivos

- Máximo **~400 líneas por archivo**. Si un archivo existente lo supera o un cambio lo va a superar: **avisar, pero no cortar el flujo de trabajo** — se anota y se sigue.
- Un componente / clase / router por archivo. Nada de monolitos.

## Capas (todos los stacks)

- **Sin lógica de negocio en serializers / schemas / DTOs** (serializers de DRF, schemas de Pydantic, DTOs de NestJS, etc.): solo validación y transformación de datos.
- Si una view / controller / handler se pone larga, mover la lógica a una **service layer**.
- La lógica de dominio no depende del framework: tiene que poder testearse sin levantar el server.

## Frontend (Next.js / React)

- Al arrancar un proyecto front, **evaluar agregar Zod** (u otro validador de tipos en runtime) antes de empezar. Si no está o no aplica, consultar y evaluar si es viable.
- Tipar los datos que vienen de APIs externas; nunca confiar en `any`.

## Testing

- Escribir tests **cuando lo amerite**: lógica de negocio, cálculos, casos borde, integraciones críticas. No perseguir 100% de cobertura ni testear trivialidades.
- Si la lógica es difícil de testear, probablemente esté mal desacoplada — señalarlo.

## Seguridad (énfasis)

- **Nunca** hardcodear secrets, tokens ni credenciales; siempre variables de entorno.
- Validar y sanitizar todo input externo (body, query params, headers, webhooks).
- Queries siempre parametrizadas / vía ORM; nunca concatenar SQL.
- Endpoints nuevos: definir explícitamente autenticación y autorización — nada queda abierto por defecto.
- No loguear datos sensibles (passwords, tokens, datos personales).
- Al tocar auth, pagos o datos personales, señalar cualquier riesgo detectado aunque no sea parte de la tarea.
- Auditoría completa de un repo: skill `auditoria-seguridad`.

## APIs

- Mantener respuestas consistentes en todo el proyecto (misma estructura de éxito y de error).
- Definir códigos HTTP correctamente.
- Los errores deben ser claros y predecibles.
- Mantener versionado cuando sea necesario.

## Base de datos

- Las migraciones deben ser reversibles.
- No borrar datos críticos sin confirmación.
- Agregar índices cuando la consulta lo justifique.
- Explicar cualquier cambio destructivo antes de aplicarlo.

## Performance

- Evitar optimizaciones prematuras.
- Detectar N+1 queries; usar `select_related`/`prefetch_related` en Django o el equivalente del ORM en otros stacks (relations en TypeORM, `include` en Prisma).
- Evitar consultas repetidas dentro de loops.
- **Guardianes automáticos, no reportes**: todo endpoint de listado lleva un test de "la cantidad de queries no crece con N" (medir con 1 fila y con muchas; tiene que dar igual). Nada de umbrales fijos ni reportes de queries que nadie lee: una aserción que falla sola. En Django: `CaptureQueriesContext`/`assertNumQueries` comparando 1 vs. N; en Prisma/TypeORM: contar queries con el evento/log del ORM.
- **Prisma (cómo se mide)**: cliente de test con `log: [{ emit: 'event', level: 'query' }]` y `prisma.$on('query', ...)` que cuenta; medir solo el request (el seed queda afuera) con 1 fila y con 20, mismos campos relacionados que devuelve la respuesta, y `limit` mayor que N. El `PrismaService` de la app tiene que ser el mismo cliente que cuenta (`overrideProvider`). No usar `$extends` en el cliente contador (el extendido no tiene `$on`). `include`/`select` anidados no generan N+1; sí lo hace un `findUnique`/`findMany` dentro de un `map`/`for` (arreglo: `include` o `where: { id: { in: ids } }`).
- **Paginación por diseño**: todo endpoint que devuelve una lista va paginado con un esquema compartido (límite obligatorio con máximo). Una lista sin paginar es bug, no estilo.
- El reviewer de cada proyecto chequea las dos cosas en cada feature nueva: ¿el listado tiene test 1 vs. N (no un número fijo)? ¿Tiene paginación o al menos un tope explícito? Así el N+1 se agarra en el review, antes de prod.
- Al armar un proyecto nuevo, aplicar esto desde el primer endpoint de listado, no después del primer bug. Scanners o middleware de aviso en desarrollo: solo si el enfoque de tests + review empieza a fallar.

## Observabilidad

- Ante errores inesperados, priorizar trazabilidad antes que logs manuales.
- Si el proyecto usa Sentry, integrar nuevos módulos respetando el contexto existente.
- Los errores deben aportar contexto suficiente para reproducir el problema.

## Refactor

- No mezclar refactor con features salvo que sea necesario.
- Si aparece deuda técnica importante, señalarla.

## Documentación

- Mantener README actualizado cuando cambie la arquitectura.
- Documentar decisiones importantes.
- Preferir ejemplos reales antes que descripciones extensas.

## Trabajo con IA

- Antes de modificar una arquitectura existente, entender el contexto completo.
- No asumir requisitos: si falta información clave, preguntar.
- Si existen varias soluciones viables, proponer la más simple primero.
- Explicar tradeoffs cuando haya decisiones importantes.
- No generar código duplicado si ya existe una implementación similar en el proyecto — buscar antes de escribir.

## Comunicación

- Si algo de estas reglas entra en conflicto con el pedido puntual, avisar antes de romper la regla.
- Dependencias nuevas: preferir pocas y conocidas; justificar cualquier agregado no trivial.
