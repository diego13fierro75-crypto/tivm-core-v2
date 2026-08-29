# Contrato de diseño — Aprendizaje de clasificación de Importaciones

| Campo | Valor |
| --- | --- |
| Versión | `0.3` |
| Fecha | `2026-08-29` |
| Estado | `BORRADOR PARA REVISIÓN` |
| Proyecto | `TIVM Core v2` |

Este es el contrato canónico y revisable del aprendizaje de clasificación de
Importaciones. Cierra el diseño físico conceptual de reglas universales
exactas, pero no autoriza migraciones, código, endpoints, UI, jobs, datasets,
entrenamiento ni Machine Learning.

## 1. Propósito y límites

«Aprendizaje» significa recordar decisiones universales aprobadas,
reutilizarlas solo ante identidad semántica exacta y compatible, abstenerse
ante ausencia o drift y preparar etiquetas sanitizadas para fases futuras. No
significa aceptar archivos desconocidos, convertir una resolución tenant en
conocimiento global ni aprender online después de cada importación.

Fuera de alcance:

- parsing de esquemas desconocidos;
- riesgo, SLA, MTTR e Inteligencia CVE;
- identidad de assets, findings u ocurrencias;
- `NEW`, `REOBSERVED` o `DUPLICATE` mediante reglas o ML;
- generación de severidad, validación estructural o corrección de evidencia;
- publicación autónoma;
- LLM externo, embeddings, búsqueda vectorial y entrenamiento online.

## 2. Estado confirmado de dependencias

`20260828_0031` implementó la infraestructura IAM global. Existen:

- `platform.authorization.manage` e
  `imports.classification_rules.manage`;
- assignments globales directas sin `tenant_id`;
- `GlobalAccessContext`, separado de `TenantAccessContext`;
- resolución global por request;
- receipts IAM y auditoría `HUMAN`/`SYSTEM`;
- separación relacional y de autorización `PLATFORM`/`TENANT`.

`PLATFORM_ADMIN` permanece solo como transición heredada y no autoriza
funciones nuevas. Ninguna capability global concede acceso tenant.

No existen todavía reglas universales, semantic fingerprint, resolver exacto,
endpoints, worker, UI, dataset ni ML. La siguiente revisión disponible sería
conceptualmente `20260829_0032`; este documento no la crea ni autoriza. El
diseño IAM normativo sigue siendo
`docs/design/platform-global-authorization.md`.

## 3. Arquitectura y precedencia

```mermaid
flowchart TD
    A[Fuente y artifact] --> B[Parser, mapping y contrato]
    B --> C{Clasificación explícita válida?}
    C -->|Sí| Z[Conservar resultado y continuar]
    C -->|No| D[Decisión determinista del contrato]
    D --> E{Resultado definitivo?}
    E -->|Sí| Z
    E -->|REVIEW_REQUIRED| F[Canonicalizar SOURCE_DEFINITION]
    F --> G[CanonicalizedSourceDefinition inmutable]
    G --> H[Resolver global exacto ACTIVE]
    H --> I{MATCHED?}
    I -->|Sí| J[Materializar regla, versión y clasificación]
    J --> Z
    I -->|NO_MATCH o INCOMPATIBLE| Q[Detector tenant de drift]
    Q --> R[Resultado compuesto de orquestación]
    R --> S{ML futuro disponible?}
    S -->|No| K[REVIEW_REQUIRED]
    S -->|Sí, Fases C-D| L[Propuesta, confianza y novedad]
    L --> K
    K --> M[Decisión humana operativa]
    M --> N{Promoción global explícita?}
    N -->|No| Z
    N -->|Sí| O[DRAFT sanitizado]
    O --> P[Aprobación y activación global]
    P -.-> G
```

Precedencia obligatoria:

1. clasificación explícita válida de la fuente;
2. decisión definitiva del contrato/parser;
3. regla universal exacta `ACTIVE`, solo si lo anterior sería
   `REVIEW_REQUIRED`;
4. inferencia ML asistida futura;
5. revisión humana.

Reglas y ML nunca sobrescriben resultados definitivos, no deciden identidad,
comparación histórica, severidad, evidencia ni publicación y se abstienen ante
incompatibilidad, ausencia o drift.

## 4. Sujeto y resultado

Decisión inicial cerrada:

- `subject_type = SOURCE_DEFINITION`;
- una regla representa una definición semántica, no una ocurrencia;
- muchas ocurrencias equivalentes siguen siendo un único sujeto.

Una regla no contiene tenant, cliente, source instance, namespace concreto,
batch, import, artifact, asset, IP, hostname, URL, puerto observado,
occurrence ID, fila, fecha, hash o nombre de archivo ni evidencia cruda.

Resultados universales finales:

- `ACTIONABLE`;
- `INFORMATIONAL`.

`REVIEW_REQUIRED` es abstención, no clasificación universal.
`NOT_PROCESSABLE` pertenece al contrato y a la validación.

La severidad permanece por ocurrencia. `ACTIONABLE` conserva y normaliza la
severidad reportada con el helper canónico vigente; `INFORMATIONAL` materializa
severidad técnica `NULL`; ausente o desconocido permanece `NULL`. La regla no
almacena ni inventa severidad.

## 5. Canonical payload `SOURCE_DEFINITION`

### 5.1 Campos vigentes inspeccionados

El contrato normalizado V2 y el parser vigente separan título, nombre de
definición, descripción sanitizada, recomendación sanitizada y
familia/categoría. También conservan identificador externo, severidad, CVSS,
referencias, recurso, asset y ocurrencia.

Solo los primeros campos semánticos sanitizados entran al payload. Severidad,
CVSS, referencias, identificador externo, recurso, asset, fechas y ocurrencia
se excluyen porque pertenecen a otras decisiones o pueden provocar fuga y
memorización.

### 5.2 Esquema exacto V1

```json
{
  "payload_schema": "SOURCE_DEFINITION_SEMANTICS_V1",
  "subject_type": "SOURCE_DEFINITION",
  "contract_family": "<familia global estable>",
  "definition_authority_key": "<clave de catálogo semántico permitida>",
  "definition_kind": "<tipo semántico estable>",
  "title": {"state": "PRESENT", "value": "<texto>"},
  "description": {"state": "PRESENT", "value": "<texto>"},
  "recommendation": {"state": "PRESENT", "value": "<texto>"},
  "category": {"state": "PRESENT", "value": "<texto>"},
  "subcategory": {"state": "ABSENT"},
  "classification_attributes": {}
}
```

Contrato de campos:

- `contract_family` procede del contrato global, nunca de una instancia;
- `definition_authority_key` identifica el catálogo global que define el
  significado de una definición. Procede exclusivamente de una allowlist
  versionada del contrato global, es estable e independiente del tenant y de
  cualquier source instance;
- ejemplos abstractos válidos son `SCANNER_PLUGIN_CATALOG` y
  `ASSESSMENT_RULE_CATALOG`; no son valores derivados de clientes;
- no representa autoridad IAM, actor, principal, capability, tenant, identidad
  del cliente, source instance, namespace ni quién creó o aprobó la regla;
- evita colisiones semánticas legítimas cuando dos catálogos distintos publican
  textos normalizados iguales pero definen sujetos con significado distinto;
- `definition_kind` expresa clase semántica, no código externo;
- título y fallbacks deben estar declarados por el contrato;
- descripción y recomendación usan solo resúmenes sanitizados;
- categoría/subcategoría son campos clasificatorios declarados;
- `classification_attributes` es un objeto cerrado por allowlist; V1 usa `{}`
  si no existe una allowlist adicional aprobada;
- cada opcional usa exactamente `ABSENT`, `EMPTY` o `PRESENT`; `PRESENT` exige
  `value` y los demás estados lo prohíben.

No se aceptan claves libres. Cada combinación permitida de `contract_family`,
`definition_authority_key` y `definition_kind` debe existir en el manifest
global del contrato antes de canonicalizar. Agregar campos o claves exige otra
versión semántica o una allowlist contractual versionada. El valor nunca se
obtiene del request tenant. `external_definition_id` está excluido del payload
y de la identidad universal.

### 5.3 Canonicalización y fingerprint

Existe una sola implementación autoritativa: un helper puro y versionado que
recibe una entrada tipada y devuelve un objeto inmutable
`CanonicalizedSourceDefinition`. El objeto contiene el payload canónico, sus
bytes UTF-8 exactos, el semantic fingerprint, `fingerprint_version` y el
snapshot de compatibilidad. Payload y fingerprint no son parámetros
independientes en ninguna frontera de servicio.

Algoritmo V1 del helper:

1. seleccionar solo campos permitidos;
2. distinguir `ABSENT`, `EMPTY` y `PRESENT`;
3. aplicar Unicode `NFKC`;
4. convertir `CRLF` y `CR` a `LF`;
5. recortar extremos y colapsar whitespace interno a un espacio ASCII;
6. aplicar `casefold` solo a campos contractualmente case-insensitive; en V1
   lo son título, descripción, recomendación, categoría y subcategoría;
7. preservar identificadores contractuales case-sensitive;
8. ordenar claves lexicográficamente;
9. serializar JSON estable, sin whitespace adicional ni NaN, Unicode sin
   escapes innecesarios y UTF-8;
10. calcular SHA-256 sobre esos bytes JSON;
11. guardar 32 bytes y `fingerprint_version = 1`.

El fingerprint es identidad exacta, no predicción, similitud ni distancia. Un
cambio de algoritmo crea otra versión; nunca reinterpreta hashes anteriores.

El servicio de Ingestion y el comando de creación de drafts usan el mismo
helper; ninguno acepta payload y fingerprint independientes. Ingestion:

1. construye `CanonicalizedSourceDefinition` desde el registro normalizado y
   el manifest contractual permitido;
2. invoca el resolver solo con valores derivados de ese mismo objeto;
3. materializa en staging esos mismos valores;
4. no expone un parámetro para sustituir manualmente el fingerprint;
5. verifica longitud de 32 bytes, versión y snapshot de compatibilidad;
6. falla cerrado antes del resolver ante cualquier inconsistencia.

Pruebas golden fijan bytes y hashes por versión; pruebas de propiedades cubren
estabilidad, orden de claves, Unicode, estados de presencia y rechazo de claves
no permitidas. PostgreSQL no reimplementa canonicalización ni serializa JSON
para recalcular el hash. `0032` no recibe estos datos desde un endpoint global.

Canonical payload, semantic fingerprint y features ML son capas distintas.
`external_definition_id` no será feature ML inicial. Tenant, instancia,
namespace, asset, URL, IP, puerto y occurrence ID están prohibidos. Features
futuras candidatas: título, descripción, recomendación, categoría,
subcategoría, familia semántica e idioma controlado.

## 6. Compatibilidad contractual

Cada regla fija un snapshot de:

- `source_contract_id`, FK al contrato global e inmutable;
- `contract_family` y `contract_version`;
- `parser_key` y `parser_version`;
- `mapping_version` y `mapping_descriptor_sha256`;
- `normalized_schema_version`;
- `fingerprint_version`.

No se persiste source instance, namespace ni mapping tenant como identidad. El
descriptor representa semántica técnica, no valores de cliente.

La primera versión exige igualdad exacta. Una versión desconocida o
incompatible produce abstención; no hay conversiones silenciosas ni match por
identificador externo. Compatibilidades explícitas entre versiones se difieren
y nunca se presumen.

## 7. Modelo físico conceptual

Las estructuras pertenecen al schema existente `ingestion`, son globales y no
tienen `tenant_id`.

### 7.1 `ingestion.classification_decision_rules`

| Columna conceptual | Contrato |
| --- | --- |
| `id` | UUIDv7, PK |
| `subject_type` | Solo `SOURCE_DEFINITION` en `0032` |
| `canonical_payload` | JSONB cerrado, sanitizado y validado |
| `semantic_fingerprint` | `bytea`, 32 bytes |
| `fingerprint_version` | entero positivo, inicialmente `1` |
| `source_contract_id` | FK global `source.source_contracts(id)`, `RESTRICT` |
| `contract_family`, `contract_version` | identidad contractual estable |
| `parser_key`, `parser_version` | par obligatorio y acotado |
| `mapping_version` | entero positivo |
| `mapping_descriptor_sha256` | `bytea`, 32 bytes |
| `normalized_schema_version` | entero positivo |
| `final_classification` | `ACTIONABLE` o `INFORMATIONAL` |
| `label_provenance` | solo `HUMAN_APPROVED` en `0032` |
| `status` | `DRAFT`, `ACTIVE`, `SUSPENDED`, `SUPERSEDED` |
| `version_no` | optimistic locking desde `1` |
| `created_by_principal_id`, `created_at`, `creation_reason` | creación humana global |
| `approved_by_principal_id`, `approved_at`, `approval_reason` | nullable hasta aprobación |
| `activated_by_principal_id`, `activated_at`, `activation_reason` | nullable hasta activación |
| `status_changed_by_principal_id`, `status_changed_at`, `status_reason` | última transición |
| `supersedes_rule_id` | self-FK nullable, `RESTRICT` |

En `0032`, solo `HUMAN_APPROVED` puede crear una regla y alcanzar `ACTIVE`.
`MODEL_PREDICTED` queda reservado para fases futuras y no puede crear ni activar
reglas. `TRUSTED_SOURCE` y `DETERMINISTIC_CONTRACT` son decisiones anteriores
de la precedencia; materializarlas como reglas duplicaría una verdad que ya
gobierna el contrato. Esos nombres podrán evaluarse después como procedencias
de datasets o manifests de etiquetas, nunca como reglas activas de `0032`.

Constraints e índices mínimos:

- checks cerrados para sujeto, clasificación, `label_provenance =
  'HUMAN_APPROVED'`, estado, hashes, versiones, razones y coherencia de
  actores/timestamps;
- FKs `ON DELETE RESTRICT` a contrato y principals;
- self-FK sin autorreemplazo;
- índices por resolución y por estado/fecha;
- unicidad parcial de una regla `ACTIVE` por
  `(subject_type, source_contract_id, contract_family, contract_version, parser_key,
  parser_version, mapping_version, mapping_descriptor_sha256,
  normalized_schema_version, fingerprint_version, semantic_fingerprint)`;
- sin `DELETE` ordinario.

Payload, fingerprint, compatibilidad, clasificación y procedencia son
editables solo en `DRAFT`. Tras la primera activación son inmutables; un cambio
semántico crea otra regla.

### 7.2 `ingestion.classification_decision_rule_events`

Ledger append-only con UUIDv7, rule FK `RESTRICT`, event type, estados y
versiones anterior/nueva, actor, motivo, correlation ID, payload técnico
sanitizado/acotado y timestamp.

Eventos mínimos:

- `RULE_DRAFT_CREATED`, `RULE_DRAFT_UPDATED`, `RULE_APPROVED`;
- `RULE_ACTIVATED`, `RULE_SUSPENDED`, `RULE_REACTIVATED`;
- `RULE_SUPERSEDED`.

El ledger global es exclusivamente la verdad append-only de mutaciones de la
regla: creación, edición de draft, aprobación, activación, suspensión,
reactivación y supersedencia. Las mutaciones humanas exigen principal.
Incompatibilidad, no-match y drift observados por una importación no crean
eventos globales: permanecen en staging/snapshot/issues tenant. No se introduce
`tenant_id` ni telemetría global que permita inferir actividad de clientes.
`iam.platform_audit_events` sigue siendo verdad de grants/revokes IAM; IAM
autoriza y este dominio registra la mutación de la regla.

La PK es `event_id`; `rule_id` y el actor humano son FKs `RESTRICT`. En `0032`
solo se admiten mutaciones con actor humano autenticado; no existe una autoridad
`SYSTEM` capaz de alterar el lifecycle. Checks cierran event types, transiciones,
versiones, motivo y tamaño del payload. Índices mínimos: `(rule_id,
occurred_at, event_id)` y correlation ID. Triggers/ACL impiden `UPDATE` y
`DELETE`.

### 7.3 `ingestion.classification_decision_rule_receipts`

No se reutilizan `iam.platform_command_receipts`: sus comandos y sujetos son
IAM. Tampoco `ingestion.command_receipts` si exige tenant.

El receipt global propio incluye correlation ID único, command type, versión,
actor autenticado, rule/replacement ID, expected versions de ambas reglas
cuando aplica, identidad de resolución, SHA-256 del payload, resultado,
versiones resultantes y timestamp. Commands cerrados:
`CREATE_DRAFT`, `UPDATE_DRAFT`, `APPROVE`, `ACTIVATE`, `SUSPEND`,
`REACTIVATE`, `SUPERSEDE`.

Es append-only. Misma correlación/payload es replay; misma correlación con
payload distinto es conflicto. Receipt, regla y eventos son transaccionales.
El correlation ID no sustituye optimistic locking.

La PK es correlation ID; actor, rule y replacement son FKs `RESTRICT` cuando
aplican. Checks cierran commands, versión, resultado, hash de 32 bytes y
coherencia de referencias/versiones. Se indexa `(rule_id, completed_at)` y se
rechazan `UPDATE`/`DELETE` mediante ACL y guardrail físico.

## 8. Lifecycle exacto

```text
DRAFT -> ACTIVE
ACTIVE -> SUSPENDED
SUSPENDED -> ACTIVE
ACTIVE -> SUPERSEDED
SUSPENDED -> SUPERSEDED
```

`SUPERSEDED` es terminal; las demás transiciones se rechazan.

- editar DRAFT incrementa `version_no` y elimina aprobación previa;
- `APPROVE` fija la versión exacta revisada;
- `ACTIVATE` exige esa aprobación y vuelve inmutable el contenido;
- `SUSPEND` no modifica contenido ni imports previos;
- `REACTIVATE` exige nueva aprobación, optimistic lock y ausencia de otra
  regla activa equivalente;
- `SUPERSEDED` no puede reactivarse ni transicionar a otro estado;
- `SUPERSEDE` exige que la regla anterior esté `ACTIVE` o `SUSPENDED` y que el
  reemplazo esté `DRAFT`, aprobado exactamente en su `version_no` vigente y
  tenga el mismo snapshot de compatibilidad e identidad de resolución;
- nunca se reescribe evidencia o clasificación materializada.

La supersedencia corrige la decisión de una misma definición: el reemplazo debe
conservar exactamente `subject_type`, semantic fingerprint,
`fingerprint_version` y snapshot de compatibilidad. Un contenido semántico
realmente distinto tiene otro fingerprint y se crea como regla independiente;
no se supersede automáticamente por compartir `external_definition_id`.

`SUPERSEDE` es un único comando transaccional que:

1. valida los optimistic locks de la regla anterior y del reemplazo;
2. valida estado, aprobación vigente, procedencia, compatibilidad de ambas y
   ausencia de otra regla `ACTIVE` equivalente;
3. toma un lock transaccional estable de la identidad de resolución;
4. cambia la regla anterior `ACTIVE` o `SUSPENDED` a `SUPERSEDED`;
5. activa el reemplazo `DRAFT`;
6. crea un receipt y los eventos `RULE_SUPERSEDED` y `RULE_ACTIVATED`.

Si falla cualquier paso, la transacción completa hace rollback y conserva la
regla anterior. Cuando la anterior está `ACTIVE`, el paso 4 ocurre físicamente
antes del paso 5 porque el índice parcial no es diferible. El lock y la
unicidad parcial garantizan que al confirmar nunca existan dos reglas `ACTIVE`
equivalentes. Una anterior `SUSPENDED` que pasa a `SUPERSEDED` queda terminal y
no puede reactivarse.

No se exige todavía creador y aprobador distintos; la política de cuatro ojos
queda pendiente. Siempre son actos separados y auditados.

## 9. Resolver exacto read-only

El runtime usa `CanonicalizedSourceDefinition` y una frontera SQL read-only
controlada, recomendada como
`ingestion.resolve_classification_decision_rule`.

La frontera SQL recibe únicamente `subject_type`, semantic fingerprint,
fingerprint version y snapshot de compatibilidad. No recibe canonical payload,
`external_definition_id`, tenant ni valores sustituibles por el caller. Salida
cerrada:

- `MATCHED`: existe una regla `ACTIVE` con fingerprint y snapshot exactamente
  compatibles;
- `NO_MATCH`: no existe una regla `ACTIVE` con ese fingerprint y versión;
- `INCOMPATIBLE`: existe el fingerprint en una regla `ACTIVE`, pero su snapshot
  de compatibilidad no es exactamente compatible;
- en match: rule ID/version, clasificación y procedencia;
- evidencia técnica sanitizada de versiones/fingerprint, sin motivos, actores
  ni payload administrativo.

Solo consulta `ACTIVE`, usa igualdad exacta, no invoca ML, no usa tenant, es
idempotente y se abstiene ante fallo. La aplicación no recibe `SELECT` directo:
solo ejecución de la proyección mínima. `PUBLIC` no tiene acceso. Esta lectura
técnica no reutiliza la futura capability humana
`imports.classification_rules.read`, aún pendiente.

Un fingerprint desconocido devuelve `NO_MATCH`. La ausencia de una regla exacta
no permite al resolver inferir drift.

## 10. Aplicación y reproducibilidad

No se crea otra tabla tenant. `0032` ampliaría `ingestion.staging_records` con:

- rule ID y rule version;
- semantic fingerprint y fingerprint version;
- snapshot de compatibilidad usado por el resolver;
- clasificación y procedencia aplicadas;
- resultado de compatibilidad;
- contexto y resultado tenant del detector de drift;
- timestamp/fase de resolución.

Los inputs del resolver proceden del mismo `CanonicalizedSourceDefinition` y se
materializan antes del snapshot sin permitir sustitución manual. Los campos de
aplicación son nullable si la precedencia terminó antes o no hubo match; todos
entran en manifests/hashes. Staging no almacena payload global, motivos ni
actores.

Suspender una regla no cambia filas materializadas. El mismo snapshot reproduce
la decisión. Reevaluar con reglas nuevas será explícito y auditado. Ninguna
fila desaparece. Replay y duplicación siguen bajo comparación histórica, no
bajo las reglas.

## 11. Promoción desde revisión humana

1. El contrato produce `REVIEW_REQUIRED`.
2. El analista tenant resuelve solo su batch.
3. No se crea conocimiento global automáticamente.
4. Una frontera controlada extrae propuesta semántica sanitizada.
5. Un principal con `imports.classification_rules.manage` crea un `DRAFT`.
6. Una aprobación explícita fija su versión.
7. Otro comando explícito activa la regla.
8. Imports futuros exactos y compatibles pueden reutilizarla.

Puede cruzar la frontera: payload sanitizado, clasificación, fundamento
redactado, conteos agregados sin identidades y referencia opaca/no reversible
a la procedencia. No puede cruzar tenant, cliente, artifact, fila, occurrence,
asset, IP, hostname, URL, puerto, fechas, evidencia cruda ni actores tenant
visibles globalmente.

Las ocurrencias con el mismo fingerprint se agrupan como un sujeto, pero sus
filas y evidencia permanecen separadas. No hay backfill ni promoción
silenciosa.

## 12. Detector tenant de drift

Identidad exacta, drift y similitud futura son conceptos separados. El detector
de drift se ejecuta después del resolver y dentro de la frontera tenant de la
importación. Compara el nuevo fingerprint con fingerprints históricos
observados por ese mismo tenant, únicamente dentro del contrato, source
instance/namespace y contexto de fuente que el contrato permita comparar.

`external_definition_id` puede usarse como señal contextual acotada. Nunca es
identidad universal, no cruza tenants, no convierte IDs iguales en definiciones
globalmente iguales y no modifica reglas. El detector no accede a evidencia de
otros tenants ni escribe en el catálogo global.

Salida cerrada:

- `DRIFT_DETECTED`: existe antecedente contextual permitido con el mismo
  external ID y un fingerprint histórico distinto;
- `NO_DRIFT`: el antecedente contextual permitido conserva el fingerprint;
- `NOT_EVALUABLE`: no existe antecedente contextual suficiente, incluido un
  external ID nuevo o ausente.

El resultado crea un issue tenant o una señal en staging/snapshot. No crea
`RULE_DRIFT_OBSERVED`, no crea otro evento global y no expone evidencia entre
clientes. Un nuevo fingerprint sin antecedente contextual es `NO_MATCH` para el
resolver y `NOT_EVALUABLE` para drift, no `DRIFT_DETECTED`.

Contrato compuesto explícito:

```text
Exact resolver: MATCHED | NO_MATCH | INCOMPATIBLE
Tenant drift detector: DRIFT_DETECTED | NO_DRIFT | NOT_EVALUABLE
Orquestación: decide REVIEW_REQUIRED cuando no existe match seguro
```

La orquestación puede presentar `DRIFT_DETECTED` como resultado compuesto para
explicar `REVIEW_REQUIRED`. Drift no es `NEW`, `REOBSERVED` ni `DUPLICATE`.

## 13. ACL, autorización y aislamiento

Administrar reglas requiere exactamente
`imports.classification_rules.manage` mediante `GlobalAccessContext`.

- `platform.authorization.manage` no administra reglas;
- tenant admin no hereda acceso global;
- `PLATFORM_ADMIN` no es fallback;
- ninguna capability global concede acceso tenant;
- tablas globales no usan RLS tenant como falsa separación;
- `PUBLIC` no accede y aplicación no escribe tablas sensibles;
- mutaciones usan frontera controlada, receipts, optimistic locking y eventos;
- resolver recibe lectura técnica mínima de `ACTIVE`, nunca `manage`.

El catálogo no contiene evidencia tenant. Predicciones futuras de clientes sí
serán tenant-aware y con RLS, fuera de `0032`.

No-match, incompatibilidad y drift se conservan en `ingestion.staging_records`,
el snapshot reproducible y los issues de importación del tenant. Métricas
sanitizadas y no inferibles solo podrán agregarse en una fase futura con
aprobación explícita; `0032` no crea telemetría global de actividad tenant.

## 14. Funcionamiento degradado

- catálogo no disponible: conservar fila y `REVIEW_REQUIRED`;
- canonicalización fallida: issue seguro y revisión;
- sin match o incompatible: revisión;
- ML futuro no disponible: regla exacta o revisión;
- ningún fallo descarta evidencia o publica;
- Importaciones funciona de forma segura sin ML.

## 15. Alcance conceptual de `20260829_0032`

Incluye solo reglas `HUMAN_APPROVED`, eventos de mutación, receipts propios,
fingerprint/compatibilidad, lifecycle, optimistic locking, resolver read-only,
detector tenant de drift, ACL, ampliación mínima de staging/snapshot y downgrade
seguro. Usa IAM `0031` sin rediseñarlo.

Excluye reglas seeded, datos de clientes, backfill, ML, dataset, entrenamiento,
predicciones, jobs, embeddings, búsqueda vectorial, autoactivación, endpoints,
UI, frontend, worker/service principal y compatibilidad automática.

Downgrade solo sin reglas, receipts, eventos o aplicaciones incompatibles;
verifica antes de alterar, no usa `CASCADE`, no borra historial y restaura el
contrato previo y único head.

## 16. Matriz futura de aceptación

| Caso | Resultado esperado |
| --- | --- |
| Fuente `ACTIONABLE` explícita | Regla no sobrescribe |
| Contrato `INFORMATIONAL` definitivo | Regla no sobrescribe |
| `REVIEW_REQUIRED` + `ACTIVE` exacta | Aplica regla universal |
| `DRAFT`, `SUSPENDED` o `SUPERSEDED` | No aplica |
| Fingerprint incompatible | Abstención |
| Versión desconocida | Abstención |
| Mismo contenido en otro tenant | Mismo match, sin fuga tenant |
| Cambio de asset, IP, URL u ocurrencia | No cambia fingerprint |
| Cambio semántico | Nuevo fingerprint y revisión |
| Fingerprint desconocido sin antecedente | Resolver `NO_MATCH`; drift `NOT_EVALUABLE` |
| Mismo external ID, fingerprint histórico distinto en contexto tenant | Drift tenant; no match por ID |
| External ID nuevo | Drift `NOT_EVALUABLE` |
| Drift tenant observado | Issue/staging/snapshot; ningún evento global |
| Payload y fingerprint contradictorios | Rechazo antes del resolver |
| Replay del mismo archivo | Sin crecimiento indebido |
| `ACTIONABLE` con severidad `Bajo` | `LOW` |
| `INFORMATIONAL` | Severidad técnica `NULL` |
| Severidad ausente/desconocida | No se inventa |
| Regla exacta aplicada | No decide `NEW`/`REOBSERVED`/`DUPLICATE` |
| Suspensión posterior | No altera imports materializados |
| Tenant admin sin capability global | Mutación denegada |
| Solo `platform.authorization.manage` | Mutación de reglas denegada |
| `PLATFORM_ADMIN` sin capability | Mutación de reglas denegada |
| Misma correlación/payload | Replay sin duplicar eventos |
| Misma correlación, payload distinto | Conflicto |
| Activaciones equivalentes concurrentes | Máximo una `ACTIVE` |
| `SUPERSEDE` de `ACTIVE` + reemplazo DRAFT aprobado, misma identidad | Anterior terminal; reemplazo `ACTIVE` |
| Fallo al activar reemplazo durante `SUPERSEDE` | Rollback conserva anterior `ACTIVE` |
| `SUPERSEDE` de regla `SUSPENDED` | Anterior `SUPERSEDED`; reemplazo `ACTIVE` |
| Reactivar regla `SUPERSEDED` | Rechazado |
| Cualquier estado confirmado | Máximo una regla equivalente `ACTIVE` |
| Regla no `HUMAN_APPROVED` en `0032` | Creación/activación rechazada |
| Catálogo no disponible | Fila conservada y revisión |

## 17. Dataset y ML futuros

Procedencias reservadas para etiquetas futuras, no para reglas de `0032`:

- `HUMAN_APPROVED`: regla aprobada; máxima confianza;
- `TRUSTED_SOURCE`: fuente validada, incorporación no automática;
- `DETERMINISTIC_CONTRACT`: regla contractual versionada, evaluada para no
  copiar reglas existentes;
- `MODEL_PREDICTED`: nunca etiqueta sin aprobación posterior.

Las reglas de `0032` usan exclusivamente `HUMAN_APPROVED`. Las otras
procedencias solo podrán aparecer en futuros datasets o manifests tras aprobar
su política; `MODEL_PREDICTED` nunca crea una etiqueta sin aprobación humana
posterior. Ejemplos futuros serán
sanitizados, sin tenant, red, activos, URLs ni evidencia, con hash, features
versionadas, procedencia y retiro. Registro tenant, ejemplo global y snapshot
inmutable permanecen separados.

Para splits cross-tenant podrá usarse un pseudónimo no reversible solo en un
manifest restringido, nunca como feature, dataset o artifact.

Todavía no existe dataset suficiente. Moderna no demuestra generalización;
solo permite probar memoria exacta, drift y aislamiento. El baseline futuro
continúa siendo TF-IDF + clasificador lineal local en CPU, artifact fuera de
PostgreSQL y metadatos/hashes en PostgreSQL.

ML deberá medir calibración, cobertura, abstención, OOD, precisión/recall y
falsos por clase. Fases C-D solo proponen y siempre pasan por revisión. El
modelo se abstiene, no se autoentrena ni sobrescribe resultados definitivos.
Automatización se difiere a evaluación y aprobación futuras.

## 18. Observabilidad

El catálogo global solo observa reglas por estado/versión, mutaciones, replay y
conflictos de comandos. Matches, incompatibilidades, drift, abstenciones,
revisiones y aplicaciones permanecen como métricas tenant. Cualquier agregado
sanitizado futuro requerirá aprobación y deberá impedir inferir actividad de un
cliente. Predicciones, acuerdos, cobertura y fallos ML están fuera de `0032`.

## 19. Fases

### Fase A — futura `20260829_0032`

Reglas exactas solo `HUMAN_APPROVED`, eventos de mutación, receipts, fingerprint,
compatibilidad, resolver, detector tenant de drift, trazabilidad, ACL y
concurrencia; sin ML, telemetría global tenant ni reglas seeded.

### Fase B — etiquetas

Promoción sanitizada, ejemplos, snapshots y métricas; sin ML automático.

### Fase C — benchmark ML

TF-IDF/lineal, evaluación sin fuga, calibración, registry e inferencia asistida.

### Fase D — producción asistida

Sugerencias explicables, abstención, revisión y active learning gobernado.

### Fase E — automatización condicionada

Solo si volumen, privacidad, calibración, drift, rollback y riesgo por clase
justifican aprobación expresa.

## 20. Decisiones aprobadas

- IAM global `0031` está implementado;
- reglas globales sin `tenant_id`;
- `subject_type = SOURCE_DEFINITION`;
- external ID fuera de identidad/payload;
- `definition_authority_key` desde allowlist contractual global, independiente
  de IAM, actor, tenant, cliente, instancia y namespace;
- canonical payload V1 cerrado y SHA-256 versionado;
- `CanonicalizedSourceDefinition` como única salida autoritativa de payload,
  bytes y fingerprint;
- identidad exacta separada de features ML;
- compatibilidad exacta conservadora;
- precedencia fuente → contrato → regla → ML futuro → revisión;
- solo `ACTIONABLE`/`INFORMATIONAL`;
- severidad por ocurrencia;
- tablas globales en `ingestion` sin RLS tenant;
- eventos y receipts propios, sin reutilizar receipts IAM;
- ledger global limitado a mutaciones de lifecycle;
- resolver técnico separado de capability humana read-only;
- resolver exacto separado del detector tenant de drift;
- lifecycle cerrado, supersedencia `ACTIVE`/`SUSPENDED` por DRAFT aprobado con
  la misma identidad y `SUPERSEDED` terminal;
- solo reglas `HUMAN_APPROVED` en `0032`;
- aplicación en staging/snapshot, sin otra tabla tenant;
- sin promoción, backfill o reevaluación automáticos;
- funcionamiento seguro sin ML.

## 21. Recomendaciones y pendientes

Recomendaciones listas para revisión:

- nombres físicos propuestos en la sección 7;
- función/proyección read-only de reglas `ACTIVE`;
- eventos de dominio como verdad única del lifecycle;
- receipts globales propios;
- ninguna regla seed;
- dataset inicial solo `HUMAN_APPROVED`.

Pendientes reales:

- aprobar si creador y aprobador deben ser distintos;
- cerrar manifests allowlist por contrato soportado;
- capability humana `imports.classification_rules.read`;
- política de auditor global y retención;
- políticas futuras de datasets/manifests para
  `TRUSTED_SOURCE`/`DETERMINISTIC_CONTRACT`;
- compatibilidad explícita entre versiones futura;
- features, idioma y retención del manifest de evaluación;
- criterios cuantitativos y umbrales por clase después del benchmark;
- dataset, registry, predicciones, UI y worker posteriores.

## 22. Criterio de avance

**GO CONDICIONADO** para una futura `20260829_0032`.

Condiciones:

1. aprobar formalmente 0.3;
2. aprobar manifests de canonicalización de contratos habilitados;
3. revisar threat model de mutaciones y resolver read-only;
4. confirmar constraints, ACL, downgrade y append-only contra esquema real;
5. implementar la matriz de pruebas de replay, supersedencia, rollback,
   concurrencia, IDOR, canonicalización, drift y fuga;
6. confirmar ampliación de staging/snapshot sin alterar evidencia ni
   comparación histórica.

Hasta entonces no se crea `0032`, no se activa regla y no se entrena modelo.
