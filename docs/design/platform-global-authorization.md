# Autorización global de plataforma

**Proyecto:** TIVM Core v2

**Versión:** 0.4

**Fecha:** 2026-08-29

**Estado:** IMPLEMENTADO EN CÓDIGO Y VALIDADO EN POSTGRESQL DISPOSABLE

## Propósito y límites

Este documento registra la extensión mínima de IAM implementada para
representar al **Administrador de la Plataforma** mediante capabilities
globales explícitas.
La revisión `20260828_0031` materializó el diseño en código y fue validada en
PostgreSQL disposable. Este estado no afirma ni presupone que `0031` haya sido
aplicada a PostgreSQL real.

Los seeds iniciales de infraestructura son `platform.authorization.manage` e
`imports.classification_rules.manage`. Son independientes: poseer uno no
implica poseer el otro. La capability `imports.classification_rules.read` queda
pendiente de aprobación. Una capability global no concede por sí sola acceso a
activos, findings, observations, imports o evidencia tenant.

`PLATFORM_ADMIN` describe únicamente un mecanismo heredado de transición. No es
el modelo objetivo y ninguna operación de negocio nueva debe autorizarse por
ese flag, por un nombre de rol o por una etiqueta visible.

## Baseline histórico anterior a `0031`

Antes de `20260828_0031`, la auditoría IAM confirmó:

* `CapabilityScope` solo admite `TENANT`.
* `iam.capabilities` exige `scope = 'TENANT'`, catálogo cerrado, `ACTIVE` y
  `version_no = 1`.
* `iam.tenant_role_capabilities` exige `tenant_id` y asigna capabilities a
  roles tenant.
* No existe asignación global principal-capability ni `GlobalAccessContext`.
* `require_capability()` exige `TenantAccessContext`.
* `principals.platform_role = 'PLATFORM_ADMIN'` es un bypass global binario.
  Al entrar a cualquier tenant activo recibe todas las capabilities tenant
  activas.
* `iam.platform_audit_events` admite algunos eventos globales, pero su catálogo
  no cubre grants/revocaciones de capabilities globales.
* No existe señal física IAM para distinguir single-tenant de multi-tenant.

Estos hechos se conservan como evidencia histórica del problema resuelto por
`0031`; no describen el estado implementado actual ni ordenan volver a crear la
infraestructura.

## Estado implementado posterior a `0031`

`20260828_0031` implementó y validó en PostgreSQL disposable:

- catálogo unificado `TENANT`/`PLATFORM`, preservando capabilities tenant;
- capabilities `platform.authorization.manage` e
  `imports.classification_rules.manage` con scope `PLATFORM`;
- assignments globales directos principal–capability, sin `tenant_id`;
- `GlobalAccessContext` y resolución global por sesión/request, separados de
  `TenantAccessContext`;
- receipts IAM globales append-only e idempotencia por correlation ID;
- auditoría global append-only con actores `HUMAN`/`SYSTEM`;
- bootstrap y recuperación local migrator-only, auditables y sin exposición
  HTTP;
- guardrail transaccional del último administrador efectivo;
- ACL sin escritura directa de la aplicación y separación global/tenant;
- ausencia de fallback `PLATFORM_ADMIN` en autorización global nueva;
- downgrade seguro condicionado a ausencia de dependencias e historial.

La validación disposable cubrió upgrade/downgrade, catálogo y scopes,
assignments, resolución, grant/revoke, replay, concurrencia, bootstrap,
recuperación, guardrail, auditoría y ACL. PostgreSQL real puede no haber
recibido la migración; su estado operativo debe comprobarse por separado antes
de un despliegue y no se infiere de este documento.

## Principios

* deny by default;
* mínimo privilegio;
* capabilities antes que nombres de roles;
* asignación explícita y revocable;
* separación estricta plataforma/tenant;
* ninguna elevación implícita por membership tenant;
* auditoría append-only con actor y correlation ID;
* replay idempotente;
* optimistic locking;
* sesiones coherentes y fail-closed;
* mismo modelo para single-tenant y multi-tenant.

## Modelo implementado

### Catálogo unificado

`0031` amplió `iam.capabilities` para admitir los scopes `TENANT` y
`PLATFORM`, manteniendo un catálogo único. El catálogo conserva:

* código único y cerrado;
* validación de código compatible con su scope;
* estado explícito;
* versionado y fechas;
* compatibilidad sin alterar las capabilities tenant existentes.

Las nuevas capabilities globales no deben ser copiadas a
`tenant_role_capabilities`.

### Administración IAM global

La capability elegida es `platform.authorization.manage`. Sigue la convención
vigente `dominio.recurso.acción`, usa minúsculas y separadores por punto, y
distingue la administración IAM de `imports.classification_rules.manage`.

`platform.authorization.manage` autoriza exclusivamente grant, revoke y
operaciones relacionadas con asignaciones globales. No concede acceso tenant.
`imports.classification_rules.manage` administra reglas universales, pero no
puede conceder ni revocar capabilities.

### Asignaciones globales directas

El MVP implementado usa `iam.principal_platform_capabilities`:

| Campo | Regla |
|---|---|
| `id` | UUIDv7, PK inmutable |
| `principal_id` | FK a principal global, inmutable |
| `capability_id` | FK a capability, inmutable |
| `capability_scope` | valor fijo `PLATFORM` |
| `status` | `ACTIVE` o `REVOKED` |
| `version_no` | optimistic locking, positivo |
| `grant_actor_kind` | `HUMAN` o `SYSTEM` |
| `granted_by_principal_id` | obligatorio para actor humano; NULL para sistema |
| `grant_system_authority` | autoridad controlada para actor sistema |
| `granted_at` | `timestamptz` UTC |
| `grant_reason` | motivo de concesión sanitizado |
| `grant_correlation_id` | referencia del comando de concesión |
| `revoke_actor_kind` | nullable hasta revocación |
| `revoked_by_principal_id` | actor humano nullable hasta revocación |
| `revoke_system_authority` | autoridad controlada para recuperación local |
| `revoked_at` | nullable hasta revocación |
| `revoke_reason` | obligatorio al revocar |
| `revoke_correlation_id` | referencia del comando de revocación |

No contiene `tenant_id`. `iam.capabilities` debe exponer `UNIQUE (id, scope)` y
la asignación conserva `capability_id` más `capability_scope`.
`capability_scope` tiene
`CHECK (capability_scope = 'PLATFORM')` y una FK compuesta
`(capability_id, capability_scope)` hacia
`iam.capabilities(id, scope)`. Así PostgreSQL garantiza que una asignación
global no apunte a una capability tenant; un `CHECK` no consulta otra tabla.
La asignación no necesita `UNIQUE (id, capability_scope)`: `id` ya es su PK y
esa unicidad adicional no aporta enforcement relacional.

Una asignación nace `ACTIVE`, puede pasar una sola vez a `REVOKED` y nunca vuelve
a `ACTIVE`. Un re-grant crea otra fila y conserva el historial anterior. La
identidad, principal, capability y datos de concesión son inmutables; revoke
solo modifica estado, campos de revocación y versión.

Constraints e índices conceptuales:

* FK de `principal_id` y de los actores a `iam.principals`, con `ON DELETE
  RESTRICT`;
* clave única `(id, scope)` en `iam.capabilities` y FK compuesta desde la
  asignación;
* checks de `capability_scope`, estados, fechas de revocación y versiones
  positivas;
* checks de forma que exijan principal para actor `HUMAN`, autoridad de sistema
  para actor `SYSTEM`, y campos de revocación todos nulos en `ACTIVE` o todos
  completos en `REVOKED`;
* índice único parcial `WHERE status = 'ACTIVE'` por
  `(principal_id, capability_id)`;
* índice por `(principal_id, status)` para resolver acceso;
* índice por `(capability_id, status)` para auditoría y administración;
* correlation ID único en receipts y eventos, no como sustituto del receipt en
  la asignación.

La unicidad y el check de scope deben imponerse en PostgreSQL, no solamente en
la capa Python.

La etiqueta “Administrador de la Plataforma” se deriva de sus capabilities y
es solo presentación. No es una clave de autorización.

### Roles o perfiles globales

Los perfiles globales se difieren. El número esperado de administradores,
auditores y operaciones no demuestra todavía que las combinaciones repetidas
justifiquen otra jerarquía. Si posteriormente aparecen perfiles, deberán estar
identificados por UUID y componerse de capabilities; su nombre nunca podrá
participar en la autorización.

## Contextos de acceso

Se implementó un `GlobalAccessContext` independiente de
`TenantAccessContext`:

```mermaid
flowchart TD
    S[Sesión] --> G[GlobalAccessContext]
    G --> GP[Capabilities PLATFORM vigentes]
    T[tenant_id explícito] --> C[TenantAccessContext]
    C --> TC[Capabilities TENANT efectivas]
    G -. no concede .-> C
    GP --> D[require_global_capability]
    TC --> E[require_capability]
```

El contexto global contiene:

* `principal_id`;
* identidad de sesión;
* capabilities globales efectivas;
* `security_epoch` o mecanismo equivalente;
* correlation ID.

Valida sesión activa y principal `ACTIVE`, consulta asignaciones no revocadas y
falla cerrado. Puede existir solo, junto al contexto tenant, o ninguno. Tener
contexto global no selecciona un tenant ni amplía su acceso.

## Dependencias HTTP

La dependencia implementada `require_global_capability(code)`:

* aceptar únicamente capabilities `PLATFORM`;
* validar sesión y principal;
* consultar asignaciones vigentes;
* rechazar revocaciones;
* no consultar roles tenant;
* no aceptar nombres de roles;
* no usar `PLATFORM_ADMIN` como fallback;
* registrar denegaciones relevantes.

Una operación que necesita datos tenant debe exigir además una dependencia
tenant explícita. La capability global por sí sola nunca debe resolver un
batch tenant.

## Sesiones, revocación y proyección

No se debe incrementar `security_epoch` por cada grant o revoke. La auditoría
confirmó que no existe caché Python de capabilities, por lo que el diseño
preferido es resolver las capabilities globales vigentes en cada request
protegido. Grants y revokes son efectivos en el request siguiente y la
proyección se refresca; no se incluyen capabilities globales confiables en una
cookie ni en un snapshot controlado por el cliente.

`security_epoch` conserva su propósito vigente para principal deshabilitado,
invalidación de seguridad y credenciales o sesión comprometida. Solo se
introduciría una versión global adicional si una implementación futura
demostrara que la resolución por request no basta.

La proyección de acceso debe separar visual y contractualmente:

* capabilities tenant del tenant activo;
* capabilities globales;
* perfil funcional derivado;
* sin detalles sensibles de actores, motivos o evidencia.

La UI podrá mostrar “Administrador de la Plataforma”, pero el backend seguirá
autorizando por capability.

La proyección es no autoritativa: puede quedar temporalmente desactualizada y
una capability revocada debe ser rechazada aunque la UI aún muestre la opción.

## Receipts e idempotencia de comandos

La auditoría encontró tres familias vigentes:

| Tabla | Tenant | Clave de correlación | Payload/resultados | ACL/RLS |
|---|---:|---|---|---|
| `ingestion.command_receipts` | obligatorio | PK `(tenant_id, correlation_id)` | fingerprint SHA-256, batch/record, tipo/estado/ID de resultado; sin actor | RLS tenant; app `SELECT, INSERT`; append-only |
| `asset.asset_command_receipts` | obligatorio | PK `(tenant_id, correlation_id)` | fingerprint, asset y versión; sin actor | RLS tenant; app `SELECT, INSERT`; append-only |
| `finding.command_receipts` | obligatorio | PK `(tenant_id, correlation_id)` | comando cerrado de publicación, finding y versión; sin actor | RLS tenant; app `SELECT, INSERT`; append-only |

Los servicios comparan command type, fingerprint y versión: misma correlación y
misma semántica es replay; una semántica distinta produce conflicto. Sin
embargo, las tablas tienen FKs y resultados propios de sus dominios, correlation
ID único solo dentro del tenant y no representan actor global ni subject IAM.

Decisión implementada: receipts IAM globales separados en
`iam.platform_command_receipts`. No es un ledger de auditoría paralelo: es el
registro idempotente de comandos IAM y referencia los eventos de
`platform_audit_events`. Hacer nullable el tenant de los receipts existentes o
extender Ingestion mezclaría dominios y debilitaría sus invariantes.

El receipt global, sin `tenant_id`, contiene command type cerrado, actor
kind, actor principal nullable según el tipo, autoridad de sistema controlada,
principal objetivo, capability, fingerprint SHA-256 y versión, correlation ID
globalmente único, resultado, `assignment_id` y timestamp. Los comandos
iniciales son:

* `GRANT_PLATFORM_CAPABILITY`;
* `REVOKE_PLATFORM_CAPABILITY`.

La idempotencia pertenece al comando, no a la asignación:

* misma correlación y payload: replay del mismo receipt;
* misma correlación y payload distinto: conflicto;
* grant ya activo con otra correlación: `NO_CHANGE` o resultado explícito;
* revoke ya revocado: replay/`NO_CHANGE`;
* no se duplican eventos de auditoría.

El receipt es append-only, migrator-owned, sin privilegios de `PUBLIC` y sin
RLS tenant. La aplicación no escribe directamente: usa la operación
administrativa autorizada.

## Bootstrap y transición

El bootstrap inicial debe separar:

1. creación del primer principal;
2. autenticación inicial;
3. asignación explícita de capabilities globales;
4. auditoría;
5. autorización efectiva;
6. revocación posterior.

La opción implementada es un comando administrativo explícito, idempotente y
auditable, coordinado con el bootstrap. No se recomienda un backfill silencioso
de todos los `PLATFORM_ADMIN`: convertiría un bypass amplio en privilegios
futuros sin una decisión explícita.

Antes del primer grant no existe todavía un principal autorizado por el modelo
global. El mecanismo de transición implementado es un comando local explícito,
ejecutado con autoridad de migración durante el despliegue, únicamente mientras
no exista una asignación activa y efectiva de
`platform.authorization.manage`. El objetivo debe ser un principal existente,
activo y reconocido por el mecanismo transitorio; el conjunto de capabilities
debe estar limitado y aprobado.

El actor auditado del primer grant es `SYSTEM`, con autoridad cerrada
`DEPLOYMENT_MIGRATOR`; `actor_principal_id` es NULL y el beneficiario solo es
`target_principal_id`. Esto describe procedencia, no autentica al invocador.
En una función `SECURITY DEFINER`, `current_user` representa al propietario
efectivo de la función y no prueba quién abrió la conexión.

El comando local usa una identidad PostgreSQL de despliegue controlada. La ACL
de `EXECUTE` excluye a `PUBLIC` y al rol normal de aplicación, y la función
valida la identidad original mediante `session_user` o un mecanismo equivalente
verificado. Su owner es un rol controlado, preferentemente sin login. Actor,
autoridad e identidad PostgreSQL no se aceptan desde payload, argumento CLI o
header. Assignment, receipt y evento registran el origen bootstrap.
`platform_audit_events` admite actor `SYSTEM` de forma condicional y conserva
actor principal obligatorio para `HUMAN`.

La implementación seleccionada usa fronteras `SECURITY DEFINER` endurecidas;
bootstrap y recuperación local nunca se exponen por HTTP. Una alternativa
futura sin `SECURITY DEFINER` solo sería compatible si preserva conexión
migrator-only, ACL mínima y transacción completa.

Una vez creada la primera asignación, el modo bootstrap queda cerrado y los
grants posteriores requieren la capability global. El comando debe ser
idempotente, auditable y transaccional: un fallo parcial revierte asignación,
receipt y evento. Debe tomar un bloqueo transaccional estable sobre el estado
de bootstrap/catálogo antes de comprobar ausencia y crear el grant, evitando dos
primeros grants concurrentes.

La recuperación cuando no quede ninguna asignación efectiva es otro comando
local, migrator-only, con actor `SYSTEM`, motivo obligatorio, receipt y evento.
No se expone por HTTP ni permanece habilitado si ya existe una asignación
efectiva. Su transacción completa revierte ante cualquier fallo.

Durante la transición:

* `PLATFORM_ADMIN` se conserva solo para rutas existentes que aún dependan de él;
* ninguna ruta nueva de reglas universales o ML lo utiliza;
* se asignan capabilities globales mediante una operación explícita;
* se evita bloquear al único administrador, con precondición de que exista una
  asignación alternativa antes de revocar la anterior;
* las rutas existentes migran gradualmente;
* el flag se retira únicamente cuando ninguna ruta dependa de él.

Los seeds canónicos de `0031` son `platform.authorization.manage`, para
administrar IAM global, e `imports.classification_rules.manage`, ligado al
siguiente caso de uso aprobado. Ninguno concede automáticamente privilegios a
principals `PLATFORM_ADMIN`. `0031` añade soporte para `PLATFORM`, pero no
realiza asignaciones silenciosas. Cualquier otra capability global queda fuera.

### Invariante del último administrador

“Administrador de la Plataforma” es una etiqueta funcional. El ancla técnica
es una asignación `ACTIVE` de `platform.authorization.manage` cuyo principal
también está `ACTIVE`. Una asignación activa de un principal deshabilitado no es
efectiva.

No se puede revocar la última asignación efectiva. Revocar una asignación o
deshabilitar un principal comparten un advisory lock transaccional determinista
derivado de la identidad canónica de `platform.authorization.manage`. Después
de adquirirlo recalculan el conjunto efectivo: assignment `ACTIVE`, capability
exacta y principal `ACTIVE`. La operación se rechaza si el estado resultante
deja cero administradores efectivos.

El enforcement físico elegido combina:

* funciones de mutación controladas que toman el mismo
  `pg_advisory_xact_lock` antes del cambio;
* constraint triggers diferidos sobre cambios de estado en assignments y
  principals, que toman ese lock y validan el conteo al final de la transacción;
* ACL que revoca escrituras directas del rol de aplicación.

Así, dos revokes, dos disables o un revoke concurrente con disable no pueden
confirmar simultáneamente dejando cero. El trigger cubre rutas SQL que intenten
evadir el servicio y evita depender de que Python recuerde la comprobación.

La ruta vigente `iam.disable_principal` es `SECURITY DEFINER`, migrator-owned y
no concede `EXECUTE` a `PUBLIC` ni al rol de aplicación; este tampoco puede
escribir directamente `iam.principals`. No existe una ruta HTTP vigente que la
exponga. `0031` incorporó el lock y guardrail a esa frontera sin crear una
segunda ruta de disable.

La recuperación migrator-only usa el mismo lock y solo procede si el conteo
efectivo ya es cero; se rechaza cuando existe al menos un administrador
efectivo. `imports.classification_rules.manage` no participa en este invariante
y nunca autoriza administración IAM.

## Acceso tenant del Administrador de la Plataforma

Las capabilities globales no conceden acceso tenant. Para operar dentro de un
tenant se requiere membership/rol tenant explícito, o una operación global
específica, limitada y auditada que no exponga datos operativos innecesarios.

Para aprobar reglas universales se debe usar información semántica sanitizada,
sin activos, IP, hostname, URL ni evidencia de otros tenants.

## Administrador, auditor y worker

### Administrador de la Plataforma

Requiere `imports.classification_rules.manage` y puede crear, aprobar, activar,
suspender y reemplazar reglas universales. No recibe acceso tenant implícito.

### Auditor global

Requerirá una capability read-only global explícita cuando se apruebe. No tendrá
`manage` ni evidencia tenant por defecto. `0031` solo prepara
la infraestructura; no crea todavía un auditor global funcional.

### Worker

No es Administrador de la Plataforma. Debe tener acceso técnico mínimo para
leer reglas `ACTIVE`, registrar aplicación, incompatibilidad y drift. El MVP
debe preferir una interfaz de dominio o función controlada; un service
principal dedicado se difiere hasta demostrar necesidad. El worker queda fuera
del alcance de `0031`, nunca recibe `manage` ni la capability
humana `read`; su mecanismo read-only se decidirá con el diseño de reglas
universales.

## ACL y RLS

Las estructuras globales no deben usar RLS tenant como mecanismo de aislamiento;
su separación es global y debe estar protegida por ACL y funciones controladas.

Controles implementados y requisitos que deben preservarse:

* revocar acceso de `PUBLIC`;
* migrador separado del rol de aplicación;
* aplicación sin escritura directa en tablas sensibles;
* worker con lectura mínima de reglas activas;
* operaciones de grant/revoke mediante servicio o función SECURITY DEFINER
  migrador-owned;
* auditoría global accesible solo mediante proyección controlada.

No se debe otorgar `BYPASSRLS` ni herencia desde roles tenant.

Matriz conceptual de privilegios:

| Actor técnico | SELECT | INSERT | UPDATE/revoke | DELETE |
|---|---:|---:|---:|---:|
| Migrator | Sí, controlado | Sí, migraciones/operaciones de transición | Sí | Solo downgrade seguro |
| Aplicación HTTP | No directo; proyección | No directo | No directo | No |
| Función/servicio administrativo | Mediante función autorizada | Grant/revoke transaccional | Grant/revoke transaccional | No |
| Worker futuro | Solo reglas `ACTIVE` mediante interfaz limitada | Solo eventos técnicos permitidos | No | No |
| PUBLIC | No | No | No | No |

La tabla no debe confundirse con los privilegios de ejecución de funciones o
proyecciones: estos últimos deben concederse por firma explícita y mínima.

## Auditoría global

`0031` reutilizó `iam.platform_audit_events` y amplió de forma mínima y
explícita su catálogo para:

* `PLATFORM_CAPABILITY_GRANTED`;
* `PLATFORM_CAPABILITY_REVOKED`;
* principal deshabilitado;
* replay.

El ledger auditable registra grants, revokes, intentos de mutación global
sensible, bootstrap no autorizado, cambios de estado relevantes y principal
deshabilitado cuando afecte operaciones globales. No debe registrar todos los
`403` rutinarios.

Las denegaciones rutinarias, capability ausente, scope incorrecto y patrones
repetidos se registran como logs técnicos estructurados, con retención limitada,
rate limiting o agregación futura. No se pierde el correlation ID. Los eventos
de reglas universales pertenecen a una fase posterior. Cada evento del ledger
conserva actor, subject, capability, estado anterior/nuevo, motivo, correlation
ID, timestamp y datos sanitizados. El ledger permanece append-only y no acepta
un actor humano distinto del principal autenticado. Para bootstrap o
recuperación local admite `actor_kind = 'SYSTEM'`, principal NULL y autoridad
cerrada validada contra el rol PostgreSQL real. El correlation ID enlaza evento,
receipt y assignment sin crear duplicados en replay.

## Hardening de SECURITY DEFINER

Si una operación usa `SECURITY DEFINER`, debe exigir owner controlado,
`search_path` fijo y seguro, nombres schema-qualified, `PUBLIC` sin
`EXECUTE`, validación interna de actor y sesión, allowlist de capabilities y
operaciones, permisos mínimos, auditoría transaccional y rollback completo.
El owner debe ser preferentemente un rol sin login. La función distingue
`current_user` —owner efectivo bajo `SECURITY DEFINER`— de `session_user`, que
identifica el origen de conexión, y autoriza mediante ACL más identidad original
verificada. Ninguna identidad proviene de parámetros manipulables. Debe
probarse explícitamente search-path hijacking. No todas las operaciones necesitan
una función si el servicio vigente puede ofrecer las mismas garantías.

## Idempotencia y concurrencia

Resultados conceptuales:

* doble grant con la misma correlación: mismo recibo, sin duplicado;
* grant repetido con otra correlación: `NO_CHANGE` o conflicto explícito;
* doble revoke: idempotente;
* grant/revoke concurrentes: optimistic locking y un único estado ganador;
* dos revokes o deshabilitaciones concurrentes del último conjunto efectivo:
  uno se rechaza para conservar al menos un administrador;
* principal deshabilitado durante grant: rechazo y rollback transaccional;
* capability con scope incorrecto: rechazo;
* correlation ID reutilizado con payload distinto: conflicto;
* replay no genera auditoría duplicada ni cambia el estado operativo.

## Alcance implementado por `20260828_0031`

La migración independiente incluyó únicamente:

* scope `PLATFORM` en el catálogo unificado;
* seeds canónicos `platform.authorization.manage` e
  `imports.classification_rules.manage`;
* asignaciones globales;
* `iam.platform_command_receipts` global y append-only;
* constraints, FKs, índices y estados;
* funciones de resolución necesarias y `GlobalAccessContext` en aplicación;
* advisory lock transaccional común, constraint triggers diferidos y guardrail
  del último administrador en revoke/disable;
* protocolo local del primer grant y recuperación;
* ACL de aplicación, migrador y operación administrativa;
* ampliación mínima de auditoría para grant/revoke y actor `SYSTEM`;
* downgrade seguro.

No incluyó reglas universales, fingerprints, ML, predicciones, jobs, UI ni
endpoints de reglas. Esta frontera queda cerrada: `0032` implementará primero
el fundamento del contrato universal y una migración posterior podrá consumir
la capability de reglas ya existente.

## Downgrade

El downgrade vacío puede eliminar exclusivamente los seeds canónicos creados
por esta migración, siempre que sus códigos, scopes, estados y versiones sean
exactos y no tengan referencias. Debe rechazar el downgrade si existen
asignaciones activas o revocadas, receipts IAM, eventos globales no
representables o capabilities `PLATFORM` adicionales/no canónicas.

Todas las precondiciones se verifican antes de alterar constraints. Luego se
eliminan solo los seeds canónicos sin referencias, se comprueba que no quede
ninguna capability `PLATFORM` y se restauran exactamente el catálogo y checks
`TENANT` anteriores. No se borra historial, no se usa `CASCADE` y cualquier
desviación detiene el downgrade.

## Matriz de autorización vigente y extensiones diferidas

| Actor | Administrar IAM global | Leer catálogo global | Administrar reglas | Resolver batch tenant | Aplicar automáticamente | Ver evidencia de otros tenants |
|---|---:|---:|---:|---:|---:|---:|
| Administrador de la Plataforma | Solo con `platform.authorization.manage` | Como parte de `manage` | Solo con `imports.classification_rules.manage` | Solo con permisos tenant explícitos | No en el MVP | No por defecto |
| Auditor global | No | Pendiente | No | No | No | No por defecto |
| Administrador tenant | No | Proyección segura | No | Sí, según capabilities tenant | No | No |
| Analista tenant | No | Proyección segura | No | Según permisos actuales | No | No |
| Worker | No | Interfaz técnica futura | No | No decide revisiones humanas | Solo en fase futura separada | No |
| Principal sin tenant | Solo con asignación explícita | Solo con capability futura explícita | Solo con asignación explícita | No | No | No |

## Cobertura validada y pruebas de regresión

### Migración

* base nueva y upgrade desde `0030`;
* downgrade vacío elimina solo seeds canónicos exactos;
* downgrade rechazado con assignments, receipts, eventos o seeds divergentes;
* replay y ausencia de drift;
* único head Alembic.

### Autorización

* grant/revoke mediante `platform.authorization.manage`;
* separación frente a `imports.classification_rules.manage`;
* administrador tenant, analista, auditor y principal sin tenant;
* cambio de tenant y ausencia de tenant;
* principal deshabilitado;
* sesión stale;
* single-tenant y multi-tenant.

### Seguridad

* ningún nombre (`super_admin`, `PLATFORM_ADMIN` o etiqueta funcional) concede
  acceso;
* tenant admin sin capability global;
* IDOR y scope incorrecto;
* acceso directo a tablas;
* worker intentando administrar;
* evidencia cross-tenant;
* herencia accidental desde membership tenant;
* bootstrap HTTP prohibido y autoridad migrator verificada;
* llamada a función `SECURITY DEFINER` desde rol de aplicación;
* llamada desde `PUBLIC`;
* diferencia comprobada entre `current_user` y `session_user`;
* intento de falsificar `SYSTEM` o `DEPLOYMENT_MIGRATOR`;
* actor de payload falsificado;
* escrituras directas intentando evadir el guardrail.

### Concurrencia y auditoría

* grant simultáneo;
* grant/revoke concurrentes;
* dos primeros grants concurrentes;
* último administrador revocado o deshabilitado concurrentemente;
* revoke concurrente con disable;
* recuperación permitida cuando el conteo efectivo es cero;
* recuperación rechazada cuando existe un administrador efectivo;
* replay;
* conflicto de versión;
* correlation ID conflictivo;
* actor falsificado;
* receipts y eventos no duplicados;
* append-only, sanitización y search-path hijacking.

## Decisiones y pendientes

### Decisiones aprobadas

* nombre funcional: Administrador de la Plataforma;
* capabilities globales explícitas;
* catálogo unificado con scopes;
* asignaciones globales directas principal-capability, sin perfiles globales en
  el MVP;
* separación global/tenant;
* ningún acceso tenant implícito;
* `platform.authorization.manage` separado de
  `imports.classification_rules.manage`;
* receipts IAM globales separados de receipts tenant;
* resolución de capabilities por request;
* `security_epoch` reservado para invalidación de seguridad;
* `imports.classification_rules.read` pendiente;
* worker fuera de `0031`;
* transición temporal desde `PLATFORM_ADMIN`;
* ninguna función nueva autorizada por el flag vigente;
* migración IAM independiente `0031` completada antes del fundamento universal
  y de las reglas universales.

### Controles implementados que deben preservarse

* `GlobalAccessContext` y `require_global_capability`;
* reutilizar `platform_audit_events`;
* FK compuesta para enforcement de scope;
* UUIDv7 y ciclo `ACTIVE -> REVOKED`;
* hardening de `SECURITY DEFINER`;
* proyección segura para usuarios tenant como extensión controlada.

### Pendientes

* aprobación de `imports.classification_rules.read`;
* estrategia técnica definitiva del worker;
* momento de retirar `PLATFORM_ADMIN`;
* política de auditor global.

## Criterio de avance

**GO:** la infraestructura IAM de `20260828_0031` está implementada en código y
validada en PostgreSQL disposable, incluidas las pruebas de bootstrap, replay,
último administrador, concurrencia, ACL y seguridad negativa. Este veredicto no
afirma despliegue en PostgreSQL real.

Las reglas universales ya no esperan otra migración IAM, pero continúan
**NO-GO** hasta implementar y validar primero el fundamento universal `0032` y
sus identidades, timestamps, multi-CVE y Snapshot V2. Machine Learning continúa
**NO-GO** y fuera de ambas migraciones. Los pendientes de read-only, auditor y
worker no reabren `0031` porque permanecen expresamente fuera de su alcance.
