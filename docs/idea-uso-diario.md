# Idea: ¿cómo se trabaja a diario con el agente aislado?

Estado: **idea abierta**, no una decisión. Surgió el 2026-10-27 al preparar la prueba real de la fase 6.

## El problema

BitGoTe protege las credenciales solo si el agente corre aislado (`bitgote run`: usuario `bitgote-agent`, única salida de red por el proxy, sin leer el home ni las CLIs con sesión iniciada). En una sesión normal, el agente lee el `.env`, usa la CLI de Railway ya logueada y ve las variables igual que ve la base. Ahí BitGoTe no cambia nada.

Y en la sesión aislada tampoco hay acceso a la base:

| Modo | Ve claves de Railway y Vercel | Consulta la base |
|---|---|---|
| Sesión normal | Sí | Sí |
| `bitgote run` (aislada) | No, solo nombres y referencias | No: `psql` y los drivers no usan `HTTPS_PROXY` y el firewall rechaza el TCP directo |

Hoy los dos modos son excluyentes. Si el trabajo de todos los días sigue en sesiones normales, cualquier clave que se cargue en el entorno vuelve a quedar a la vista. La prueba de la fase 6 valida el mecanismo (importar, redactar, rotar sin ver valores) pero no deja protegido el uso diario.

Tampoco está cubierto el dato personal: una consulta a la base (nombre y apellido de un usuario) viaja al proveedor del modelo, y la redacción solo tapa valores que están en la bóveda.

## Preguntas abiertas

1. ¿Una CLI (`railway`, `vercel`) puede correr dentro de `bitgote run` con el placeholder `{{bitgote:ref}}` en un header y que el proxy lo reemplace? Hace falta que respete el proxy, que confíe en la CA efímera y que `bitgote-agent` pueda ejecutarla. **No está probado.**
2. ¿Qué forma tiene el acceso a la base desde la sesión aislada?
3. ¿Qué se hace con los datos personales que vuelven en las respuestas?

## Direcciones a evaluar (hipótesis, sin compromiso)

- **Guardián de bases (pilar pendiente de `vision.md`).** BitGoTe guarda la cadena de conexión y expone al agente un acceso local acotado, de solo lectura. El agente nunca ve la contraseña. Habría que ver cómo convive con el firewall, que hoy solo deja salir al puerto del proxy.
- **Rol de base de solo lectura y sin tablas sensibles**, aunque el guardián todavía no exista: baja el daño de cualquier consulta, con o sin BitGoTe.
- **Probar la CLI por el proxy** (pregunta 1) antes de diseñar nada nuevo: si funciona, cubre Railway y Vercel sin código adicional.

Criterio de las reglas globales: la solución más simple primero, sin capas "por si acaso".

## Contexto de la prueba real

- `~/bitgote-zona/bitgote.yaml` existe, proyecto `sistemazona`, etapa 1 (solo `import`, sin reglas en `secrets:`). Quedan dos `PENDIENTE` (ID de proyecto y de entorno de Railway); no se aprobó ni se cargó ningún token.
- La rotación de las variables está prevista para el fin de semana del 2026-10-31. Hasta entonces no hay apuro de la herramienta; sí conviene un plan de rotación escrito y, si se quiere, un ensayo con un proyecto de prueba.
- Se hizo `make install` (binario de las 07:48 del 2026-10-27) y se cerró el pendiente de `policy approve` con el proxy abierto. Sin commitear.
