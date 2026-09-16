# Contrato de diseño — Aprendizaje de clasificación de Importaciones

| Campo | Valor |
| --- | --- |
| Versión | `0.9` |
| Fecha | `2026-09-12` |
| Estado | `BORRADOR PARA REVISIÓN` |
| Proyecto | `TIVM Core v2` |

Este es el contrato canónico y revisable del aprendizaje de clasificación de
Importaciones. Depende normativamente de
[`universal-ingestion-contract.md`](universal-ingestion-contract.md): ninguna
regla se evalúa antes de producir y validar `CanonicalSecurityObservationV1`.
Cierra el diseño físico conceptual de reglas universales exactas, pero no
autoriza migraciones, código, endpoints, UI, jobs, datasets, entrenamiento ni
Machine Learning.

Las reglas, el resolver, el detector de drift y Machine Learning descritos en
este documento son exclusivamente diseño futuro: no están aprobados ni
implementados. `0032` no crea bindings productivos con esa migración futura.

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

Este documento no redefine asset, exposición, definición, finding,
observation, occurrence, replay, deduplicación ni enriquecimiento. Esas
fronteras pertenecen al contrato universal. Clasificación consume una
proyección semántica inmutable y nunca modifica dichas identidades.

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
endpoints, worker, UI, dataset ni ML. `20260829_0032` se reserva para el
fundamento del contrato universal; las reglas pertenecen a una migración
posterior cuyo número no se reserva aquí. Este documento no crea ni autoriza
ninguna. El
diseño IAM normativo sigue siendo
`docs/design/platform-global-authorization.md`.

## 3. Arquitectura y precedencia

```mermaid
flowchart TD
    A[Fuente y artifact] --> B[Parser, mapping y contrato]
    B --> U[CanonicalSecurityObservationV1 validada]
    U --> ST[Staging mutable]
    ST --> C{Clasificación explícita válida?}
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
    S -->|Sí, Fases D-E| L[Propuesta, confianza y novedad]
    L --> K
    K --> M[Decisión humana operativa]
    M --> N{Promoción global explícita?}
    N -->|No| Z
    N -->|Sí| O[DRAFT sanitizado]
    O --> P[Aprobación y activación global]
    P -.-> G
    Z --> V[Materializar resultado evaluado]
    K --> V
    V --> W[Construir manifests]
    W --> X[Finalizar Snapshot V2 una vez]
    X --> Y[Comparación histórica y publicación]
```

Precedencia obligatoria:

1. producción y validación del contrato universal;
2. clasificación explícita válida de la fuente;
3. decisión definitiva del contrato/parser;
4. regla universal exacta `ACTIVE`, solo si lo anterior sería
   `REVIEW_REQUIRED`;
5. inferencia ML asistida futura;
6. revisión humana.

Reglas y ML nunca sobrescriben resultados definitivos, no deciden identidad,
comparación histórica, severidad, evidencia ni publicación y se abstienen ante
incompatibilidad, ausencia o drift. Tampoco ejecutan enriquecimiento, fusionan
definiciones entre scanners ni contienen lógica por cliente. La herramienta de
origen solo acota interpretación, compatibilidad y alcance de identificadores.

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

### 5.1 Proyección desde el contrato universal

El payload se construye exclusivamente desde `definition` de una
`CanonicalSecurityObservationV1` validada. No lee directamente una fila, CSV,
artifact, parser-specific payload ni evidencia. Título, descripción,
recomendación, categoría y tipo solo entran cuando el manifest de fuente los
declara semántica de definición y no contenido de ocurrencia.

Severidad, CVSS, CVE, identificador externo, exposición, asset, fechas,
ocurrencia y evidencia se excluyen porque pertenecen a otras decisiones. Para
registros con CVE, la convergencia ocurre mediante el catálogo Knowledge de
TIVM; CVE es una asociación many-to-many ortogonal, no reemplaza
`definition_identity_v1`, no constituye finding identity y no fusiona
definiciones o findings. La regla no crea ni sustituye esa relación. Para
registros sin CVE se conserva la definición fuente. Un semantic fingerprint
solo podrá añadirse en la migración futura que apruebe e implemente esa rama;
`0032` no lo calcula, persiste ni usa.

`definition.source_definition_id` es la única ubicación autoritativa de ese ID
en el contrato universal. Provenance solo aporta validación y no guarda otra
copia. Source instance y namespace son contexto tenant de procedencia/drift;
no participan en el semantic fingerprint universal.

Este documento consume sin redefinir la fórmula normativa vigente del contrato
universal: con ID estable, `definition_identity_v1` hashea domain separator,
versión, authority e ID normalizado. En `0032`, una definición sin ID estable
queda `NOT_PROCESSABLE` y no recibe identidad ni semantic fingerprint. La rama
basada en semantic fingerprint descrita más adelante es únicamente diseño
futuro no aprobado ni implementado. Tool y contrato autorizan el transporte
mediante el registry, pero no fragmentan una identidad con ID estable.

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
  "impact": {"state": "PRESENT", "value": "<texto>"},
  "recommendation": {"state": "PRESENT", "value": "<texto>"},
  "category": {"state": "PRESENT", "value": "<texto>"},
  "source_type": {"state": "PRESENT", "value": "<texto>"},
  "subcategory": {"state": "ABSENT"},
  "classification_attributes": {}
}
```

Contrato de campos:

- `contract_family` procede del contrato global, nunca de una instancia;
- `definition_authority_key` identifica el catálogo global que define el
  significado de una definición. Es el namespace global, único, estable e
  inmutable declarado por el authority registry versionado; es independiente
  del tenant y de cualquier source instance;
- el registry declara authority key, definition kind, normalizador del ID,
  tools y contratos autorizados, garantía de unicidad/estabilidad y versión;
- para Qualys la allowlist fija `QUALYS_QID_CATALOG`, con
  `source_tool_key=QUALYS`; un QID normalizado pertenece a esa authority aunque
  después lo transporte CSV, API u otro contrato aprobado;
- ejemplos abstractos adicionales son `SCANNER_PLUGIN_CATALOG` y
  `ASSESSMENT_RULE_CATALOG`; nunca son valores derivados de clientes;
- no representa autoridad IAM, actor, principal, capability, tenant, identidad
  del cliente, source instance, namespace ni quién creó o aprobó la regla;
- tampoco representa automáticamente la plataforma de consolidación o
  exportación: cuando la definición pertenece a un scanner, la clave debe
  identificar el catálogo de ese scanner. El exportador solo es authority si
  el contrato demuestra que es autor de la definición;
- si un export no conserva la herramienta original, su manifest declara una
  authority propia de catálogo normalizado que realmente crea y mantiene sus
  definiciones, o se abstiene; nunca la infiere;
- evita colisiones semánticas legítimas cuando dos catálogos distintos publican
  textos normalizados iguales pero definen sujetos con significado distinto;
- `definition_kind` expresa clase semántica, no código externo;
- título y fallbacks deben estar declarados por el contrato;
- descripción, impacto y recomendación usan solo proyecciones sanitizadas;
- categoría/subcategoría son campos clasificatorios declarados;
- `classification_attributes` es un objeto cerrado por allowlist; V1 usa `{}`
  si no existe una allowlist adicional aprobada;
- cada opcional conserva exactamente uno de `ABSENT`, `EMPTY`, `PRESENT`,
  `INVALID` o `NOT_APPLICABLE`; `PRESENT` exige `value` y los demás estados lo
  prohíben;
- `NOT_APPLICABLE` solo se admite para un campo autorizado expresamente por el
  manifest y nunca se colapsa a `ABSENT`;
- `INVALID` nunca entra al fingerprint ni al resolver: si afecta identidad o
  procesabilidad obligatoria, la observación es `NOT_PROCESSABLE`; si afecta
  solo un campo opcional de clasificación, la observación se conserva pero su
  proyección es `NOT_EVALUABLE`, crea issue y se abstiene.

No se aceptan claves libres. Cada combinación permitida de `contract_family`,
`definition_authority_key` y `definition_kind` debe existir en el manifest y
el authority registry global antes de canonicalizar. Tool, contrato, parser y
mapping validan que el transporte pueda representar la authority; no forman la
`definition_identity_v1` con ID estable ni se aceptan desde un payload tenant.
Si esa autorización no puede probarse, el resultado es
`UNSUPPORTED_SOURCE_CONTRACT` y abstención. Agregar campos o claves exige otra
versión semántica o una allowlist contractual versionada. El valor nunca se
obtiene del request tenant. `external_definition_id` está excluido del payload
y del semantic fingerprint global; permanece en la definición canónica de
origen y puede servir únicamente como señal tenant de drift.

En el descriptor histórico no implementable `QUALYS_SCAN_REPORT_CSV_V1`, la
proyección congelada de `0032` incluye title, description,
impact, recommendation, category y source type confirmados estables por QID.
Aplica el sanitizer contractual, incluido reemplazo de URLs por `[URL]`, y
excluye QID, CVE, severidad y `Results`. Si quedan identificadores de ocurrencia
o evidencia no saneable, no se crea fingerprint global.

### 5.3 Canonicalización y fingerprint

Existe una sola implementación autoritativa: un helper puro y versionado que
recibe una entrada tipada y devuelve un objeto inmutable
`CanonicalizedSourceDefinition`. El objeto contiene el payload canónico, sus
bytes UTF-8 exactos, el semantic fingerprint, `fingerprint_version` y el
snapshot de compatibilidad. Payload y fingerprint no son parámetros
independientes en ninguna frontera de servicio.

Algoritmo V1 del helper:

1. seleccionar solo campos permitidos;
2. serializar de forma distinta `ABSENT`, `EMPTY`, `PRESENT` y el
   `NOT_APPLICABLE` autorizado; rechazar `INVALID` antes de producir bytes;
3. aplicar Unicode `NFKC`;
4. convertir `CRLF` y `CR` a `LF`;
5. recortar extremos y colapsar whitespace interno a un espacio ASCII;
6. aplicar `casefold` solo a campos contractualmente case-insensitive; en V1
   lo son título, descripción, impacto, recomendación, categoría, source type y
   subcategoría;
7. preservar identificadores contractuales case-sensitive;
8. construir el objeto lógico cerrado después de esos normalizadores
   semánticos de campo;
9. producir sus bytes exclusivamente con `TIVM_CANONICAL_JSON_V1` de D2 §20;
10. calcular SHA-256 sobre esos bytes JSON;
11. guardar 32 bytes y `fingerprint_version = 1`.

El fingerprint es identidad exacta, no predicción, similitud ni distancia. Un
cambio de algoritmo crea otra versión; nunca reinterpreta hashes anteriores.
Este fingerprint identifica la proyección exacta consumida por el resolver de
clasificación y puede conservar `contract_family` para compatibilidad
conservadora. No reemplaza `definition_identity_v1`: con ID estable, cambiar
solo entre transports autorizados por el authority registry no fragmenta la
identidad universal de la definición.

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
para recalcular el hash. La primera migración de reglas no recibe estos datos
desde un endpoint global.

Canonical payload, semantic fingerprint y features ML son capas distintas.
`external_definition_id` no será feature ML inicial. Tenant, instancia,
namespace, asset, URL, IP, puerto y occurrence ID están prohibidos. Features
futuras candidatas: título, descripción, recomendación, categoría,
subcategoría, familia semántica e idioma controlado.

Una regla exacta representa clasificación, no equivalencia de definiciones.
Dos scanners pueden producir payloads parecidos o compartir CVE sin que las
reglas exactas los fusionen. Cualquier equivalencia cross-scanner requiere una
definición interna aprobada o, en fases posteriores, una sugerencia ML con
abstención y revisión humana.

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

`QUALYS_SCAN_REPORT_CSV_V1` es un descriptor histórico no implementable: sus 33
columnas combinan dos perfiles Qualys mutuamente excluyentes. Solo explica la
escena congelada de `0032`; no es un manifest aprobado, sembrado ni efectivo y
ninguna revisión futura debe crearlo. Cada formato/perfil real exige un contrato
propio con mapping, normalizadores, occurrence, golden vectors y suite de
conformidad antes de habilitarse.
Tampoco existen manifests universales aprobados para Tenable o Greenbone y no
se inventan sin artifacts/golden vectors. Persistent Pentest conserva su
contrato histórico, pero no habilita reglas universales hasta resolver la
ubicación de descripción/recomendación, la discrepancia entre sus dos claves de
identity policy y la authority de definición. Manifest ausente o desconocido
produce `UNSUPPORTED_SOURCE_CONTRACT` y abstención, nunca un mapping heurístico
o aprendido.

## 7. Modelo físico conceptual

Las estructuras pertenecen al schema existente `ingestion`, son globales y no
tienen `tenant_id`.

### 7.1 `ingestion.classification_decision_rules`

| Columna conceptual | Contrato |
| --- | --- |
| `id` | UUIDv7, PK |
| `subject_type` | Solo `SOURCE_DEFINITION` en la primera migración de reglas |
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
| `label_provenance` | solo `HUMAN_APPROVED` en la primera migración de reglas |
| `status` | `DRAFT`, `ACTIVE`, `SUSPENDED`, `SUPERSEDED` |
| `version_no` | optimistic locking desde `1` |
| `created_by_principal_id`, `created_at`, `creation_reason` | creación humana global |
| `approved_by_principal_id`, `approved_at`, `approval_reason` | nullable hasta aprobación |
| `activated_by_principal_id`, `activated_at`, `activation_reason` | nullable hasta activación |
| `status_changed_by_principal_id`, `status_changed_at`, `status_reason` | última transición |
| `supersedes_rule_id` | self-FK nullable, `RESTRICT` |

En la primera migración de reglas, solo `HUMAN_APPROVED` puede crear una regla
y alcanzar `ACTIVE`.
`MODEL_PREDICTED` queda reservado para fases futuras y no puede crear ni activar
reglas. `TRUSTED_SOURCE` y `DETERMINISTIC_CONTRACT` son decisiones anteriores
de la precedencia; materializarlas como reglas duplicaría una verdad que ya
gobierna el contrato. Esos nombres podrán evaluarse después como procedencias
de datasets o manifests de etiquetas, nunca como reglas activas de esa fase.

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

La PK es `event_id`; `rule_id` y el actor humano son FKs `RESTRICT`. En la
primera migración de reglas solo se admiten mutaciones con actor humano
autenticado; no existe una autoridad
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

Política MVP de cuatro ojos cerrada: el mismo principal puede crear, aprobar y
activar, incluso cuando exista un solo Administrador de la Plataforma, pero
siempre mediante tres comandos separados y correlation IDs distintos. La
aprobación queda ligada a `rule_id + version_no`; editar el DRAFT incrementa la
versión e invalida esa aprobación. Cada comando exige optimistic lock y crea
receipt/evento append-only. No existe auto-approve. Las columnas separadas de
creator, approver y activator, junto con una versión de política, permiten
exigir aprobador distinto en una fase futura sin reinterpretar reglas previas.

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

No se crea otra tabla tenant. El fundamento `0032` incorpora el contrato
universal y Snapshot V2; la migración posterior de reglas ampliará
`ingestion.staging_records` con:

- rule ID y rule version;
- semantic fingerprint y fingerprint version;
- snapshot de compatibilidad usado por el resolver;
- clasificación y procedencia aplicadas;
- resultado de compatibilidad;
- contexto y resultado tenant del detector de drift;
- timestamp/fase de resolución.

Los inputs del resolver proceden del mismo `CanonicalizedSourceDefinition`, que
a su vez solo procede de `CanonicalSecurityObservationV1`, y se materializan
en staging antes de finalizar el snapshot sin permitir sustitución manual. Los
campos de aplicación son nullable solo según el estado explícito de la
precedencia; todos entran en manifests/hashes. Staging no almacena payload
global, motivos ni actores.

Snapshot V1 permanece histórico e intacto. `0032` crea Snapshot V2 con versión
y hash del canonical observation manifest. Staging no equivale a Snapshot
finalizado: durante `0032`, antes de congelarlo, se materializa un submanifest
de clasificación explícito con `NOT_EVALUATED`. La migración de reglas amplía
ese submanifest únicamente para imports nuevos y materializa la resolución
antes de finalizar el snapshot. `NO_MATCH`, `INCOMPATIBLE`,
`REVIEW_REQUIRED` y otras abstenciones son resultados evaluados distintos de
`NOT_EVALUATED`. No existe backfill automático.

El orden normativo es:

```text
Artifact
→ parse contractual
→ validación canónica
→ staging
→ clasificación contractual/reglas/revisión cuando corresponda
→ materialización de resultado o NOT_EVALUATED
→ construcción de manifests
→ finalización inmutable de Snapshot V2
→ comparación histórica
→ publicación
```

Snapshot V2 se congela exactamente una vez. Ningún campo incluido en sus
manifests se modifica después y no existe mutación post-snapshot.
Suspender una regla no cambia filas materializadas; el replay usa los valores
materializados del mismo snapshot. Versiones incompatibles producen abstención
o revisión, nunca reinterpretación. Los campos de clasificación o Snapshot no
recalculan artifact hash, raw record hash, source record fingerprint ni
occurrence identity ya materializados bajo su versión contractual.
Reevaluar con reglas nuevas será explícito y auditado. Ninguna fila desaparece.
Replay, `NEW`, `REOBSERVED` y `DUPLICATE` siguen bajo comparación histórica,
no bajo las reglas.

Antes de esa integración, `0032` debe separar el fingerprint de validación y
mantener `source_record_fingerprint_version/sha256` en `NULL`: hoy el campo
legacy reutiliza el hash del payload normalizado, que contiene clasificación y
severidad. También debe versionar
`historical_identity_key`, `uq_findings_dedup` y `_finding_for_identity` para
retirar `finding_type`; el fingerprint de publicación puede seguir siendo un
digest del comando, pero no una identidad semántica ni de replay. Ninguna
versión histórica se reescribe.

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

Una resolución tenant nunca se convierte automáticamente en regla global, aun
cuando se repita en varios tenants. Promoción, sanitización, aprobación y
activación siguen siendo actos explícitos y separados.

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
serán tenant-aware y con RLS, fuera de la primera migración de reglas.

No-match, incompatibilidad y drift se conservan en `ingestion.staging_records`,
el snapshot reproducible y los issues de importación del tenant. Métricas
sanitizadas y no inferibles solo podrán agregarse en una fase futura con
aprobación explícita; ninguna de estas migraciones crea telemetría global de
actividad tenant.

## 14. Funcionamiento degradado

- catálogo no disponible: conservar fila y `REVIEW_REQUIRED`;
- canonicalización fallida: issue seguro y revisión;
- sin match o incompatible: revisión;
- ML futuro no disponible: regla exacta o revisión;
- ningún fallo descarta evidencia o publica;
- Importaciones funciona de forma segura sin ML.

## 15. Alcance y secuencia de migraciones

### 15.1 `20260829_0032` — fundamento universal

Implementará exclusivamente representación canónica, estados de presencia,
timestamps sin zona, múltiples CVE y relación Observation–referencia, campos
tipados mínimos, separación definición/evidencia, Snapshot V2, trazabilidad,
inmutabilidad, compatibilidad/manifests, identidades sin clasificación o
severidad y downgrade seguro. No crea reglas, resolver, eventos/receipts de
reglas, drift ni IAM nuevo.

### 15.2 Migración posterior — reglas exactas

El número definitivo será la siguiente revisión disponible. Implementará solo
reglas `HUMAN_APPROVED`, semantic fingerprints, lifecycle, optimistic locking,
resolver read-only, receipts/eventos, IAM ya disponible, materialización tenant,
detector de drift, ACL, concurrencia, locks y supersedencia. Recibirá únicamente
definiciones proyectadas desde un contrato universal ya validado.

No hay razón técnica demostrada para conservar ambas fronteras en `0032`.
Separarlas evita fijar reglas sobre identidades, timestamps, multi-CVE o
Snapshot V2 aún no validados físicamente.

Ambas excluyen reglas seeded, datos de clientes, backfill, ML, dataset,
entrenamiento, predicciones, jobs, embeddings, búsqueda vectorial,
autoactivación, endpoints, UI, frontend, worker/service principal,
compatibilidad automática y equivalencias entre scanners. Cada downgrade
verifica ausencia de sus propios datos/dependencias antes de alterar, no usa
`CASCADE` ni borra historial.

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
| Los cinco estados | `ABSENT`, `EMPTY`, `PRESENT` y `NOT_APPLICABLE` autorizado producen bytes distintos; `INVALID` no llega al resolver |
| Campo opcional de reglas inválido | `NOT_EVALUABLE`, issue y abstención sin perder la observación |
| Replay del mismo archivo | Sin crecimiento indebido |
| `ACTIONABLE` con severidad `Bajo` | `LOW` |
| `INFORMATIONAL` | Severidad técnica `NULL` |
| Severidad ausente/desconocida | No se inventa |
| Regla exacta aplicada | No decide `NEW`/`REOBSERVED`/`DUPLICATE` |
| Suspensión posterior | No altera imports materializados |
| Tenant admin sin capability global | Mutación denegada |
| Solo `platform.authorization.manage` | Mutación de reglas denegada |
| `PLATFORM_ADMIN` sin capability | Mutación de reglas denegada |
| Mismo principal crea, aprueba y activa | Permitido mediante tres comandos y correlations distintas |
| DRAFT cambia tras aprobación | Aprobación invalidada; activación rechazada hasta nueva aprobación |
| Auto-approve o comando combinado | Rechazado |
| Misma correlación/payload | Replay sin duplicar eventos |
| Misma correlación, payload distinto | Conflicto |
| Activaciones equivalentes concurrentes | Máximo una `ACTIVE` |
| `SUPERSEDE` de `ACTIVE` + reemplazo DRAFT aprobado, misma identidad | Anterior terminal; reemplazo `ACTIVE` |
| Fallo al activar reemplazo durante `SUPERSEDE` | Rollback conserva anterior `ACTIVE` |
| `SUPERSEDE` de regla `SUSPENDED` | Anterior `SUPERSEDED`; reemplazo `ACTIVE` |
| Reactivar regla `SUPERSEDED` | Rechazado |
| Cualquier estado confirmado | Máximo una regla equivalente `ACTIVE` |
| Regla no `HUMAN_APPROVED` en la primera fase | Creación/activación rechazada |
| Catálogo no disponible | Fila conservada y revisión |
| Tenable, Qualys, Greenbone o pentesting | Regla consume la misma proyección universal |
| ID externo igual en authorities de scanners distintas | Sin colisión ni match por ID |
| Registro con varios CVE | Una observación; reglas no clonan evidencia |
| Mismo CVE en scanners distintos | Convergencia Knowledge; sin equivalencia de finding automática |
| Registro sin CVE | En `0032`, definición fuente conservada y semantic fingerprint `NULL`; la migración futura podrá materializarlo sin reescribir el Snapshot histórico |
| Host-level sin puerto/protocolo | Regla no inventa exposición |
| Fecha sin zona | Regla no inventa UTC ni usa la fecha como identidad |
| Datos o nombre de cliente | Prohibidos en payload, regla y branch de negocio |
| Snapshot V1 | Sin modificación o reevaluación |
| Snapshot V2 en `0032` | Fija contrato universal y `NOT_EVALUATED` antes de congelarse |
| Snapshot V2 con reglas | Fija resultado evaluado antes de congelarse; no admite mutación posterior |

## 17. Dataset y ML futuros

Procedencias reservadas para etiquetas futuras, no para reglas iniciales:

- `HUMAN_APPROVED`: regla aprobada; máxima confianza;
- `TRUSTED_SOURCE`: fuente validada, incorporación no automática;
- `DETERMINISTIC_CONTRACT`: regla contractual versionada, evaluada para no
  copiar reglas existentes;
- `MODEL_PREDICTED`: nunca etiqueta sin aprobación posterior.

Las reglas iniciales usan exclusivamente `HUMAN_APPROVED`. Las otras
procedencias solo podrán aparecer en futuros datasets o manifests tras aprobar
su política; `MODEL_PREDICTED` nunca crea una etiqueta sin aprobación humana
posterior. Ejemplos futuros serán
sanitizados, sin tenant, red, activos, URLs ni evidencia, con hash, features
versionadas, procedencia y retiro. Registro tenant, ejemplo global y snapshot
inmutable permanecen separados.

Para splits cross-tenant podrá usarse un pseudónimo no reversible solo en un
manifest restringido, nunca como feature, dataset o artifact.

Todavía no existe dataset suficiente. Una sola fuente o tenant no demuestra
generalización; solo permite probar memoria exacta, drift y aislamiento. El
baseline futuro continúa siendo TF-IDF + clasificador lineal local en CPU,
artifact fuera de PostgreSQL y metadatos/hashes en PostgreSQL.

ML deberá medir calibración, cobertura, abstención, OOD, precisión/recall y
falsos por clase. Fases D-E podrán sugerir clasificación, mappings o
equivalencias entre definiciones de scanners, pero solo proponen y siempre
pasan por revisión. El modelo se abstiene, no se autoentrena, no sobrescribe
resultados definitivos ni convierte resoluciones tenant en conocimiento global.
Automatización se difiere a evaluación y aprobación futuras.

## 18. Observabilidad

El catálogo global solo observa reglas por estado/versión, mutaciones, replay y
conflictos de comandos. Matches, incompatibilidades, drift, abstenciones,
revisiones y aplicaciones permanecen como métricas tenant. Cualquier agregado
sanitizado futuro requerirá aprobación y deberá impedir inferir actividad de un
cliente. Predicciones, acuerdos, cobertura y fallos ML están fuera de ambas
migraciones iniciales.

## 19. Fases

### Fase A — futura `20260829_0032`

Fundamento del contrato universal y Snapshot V2 descrito en 15.1; sin reglas.

### Fase B — migración posterior de reglas exactas

Reglas solo `HUMAN_APPROVED`, eventos, receipts, fingerprint, compatibilidad,
resolver, detector tenant de drift, materialización, ACL y concurrencia; sin ML,
telemetría global tenant ni reglas seeded.

### Fase C — etiquetas

Promoción sanitizada, ejemplos, snapshots y métricas; sin ML automático.

### Fase D — benchmark ML

TF-IDF/lineal, evaluación sin fuga, calibración, registry e inferencia asistida.

### Fase E — producción asistida

Sugerencias explicables, abstención, revisión y active learning gobernado.

### Fase F — automatización condicionada

Solo si volumen, privacidad, calibración, drift, rollback y riesgo por clase
justifican aprobación expresa.

## 20. Decisiones conceptuales congeladas para revisión

- IAM global `0031` está implementado;
- `universal-ingestion-contract.md` es dependencia normativa previa;
- reglas solo después de `CanonicalSecurityObservationV1` validada;
- reglas globales sin `tenant_id`;
- `subject_type = SOURCE_DEFINITION`;
- external ID fuera de la identidad y payload de la regla; permanece en la
  identidad de definición universal según el authority registry;
- `definition_authority_key` como namespace único, estable e inmutable del
  authority registry global, independiente de IAM, actor, tenant, cliente,
  instancia y namespace, y asociado al catálogo dueño real, no automáticamente
  al exportador;
- tool/contrato validan autorización de transporte y no fragmentan una
  definición con ID estable;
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
- política MVP permite mismo creator/approver/activator mediante comandos y
  correlation IDs distintos, aprobación por versión y sin auto-approve;
- solo reglas `HUMAN_APPROVED` en la primera migración de reglas;
- aplicación en staging/snapshot, sin otra tabla tenant;
- Snapshot V1 intacto; Snapshot V2 finalizado una sola vez después de
  materializar un resultado evaluado o `NOT_EVALUATED`;
- `0032` implementa el fundamento universal; las reglas usan una migración
  posterior;
- clasificación fuera de identidad, deduplicación y enriquecimiento;
- las reglas exactas no resuelven equivalencias cross-scanner;
- CVE es asociación many-to-many ortogonal: converge mediante Knowledge, no
  reemplaza identidad ni fusiona definiciones/findings; no-CVE conserva
  definición fuente;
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

- diseñar y validar contratos separados por formato/perfil para Qualys,
  Tenable, Greenbone y Persistent Pentest; nunca implementar el descriptor
  imposible `QUALYS_SCAN_REPORT_CSV_V1` de 33 columnas;
- aprobar y materializar el contrato universal V1 antes de activar reglas;
- resolver parsers que mezclan definición y evidencia;
- capability humana `imports.classification_rules.read`;
- política de auditor global y retención;
- políticas futuras de datasets/manifests para
  `TRUSTED_SOURCE`/`DETERMINISTIC_CONTRACT`;
- compatibilidad explícita entre versiones futura;
- features, idioma y retención del manifest de evaluación;
- criterios cuantitativos y umbrales por clase después del benchmark;
- dataset, registry, predicciones, UI y worker posteriores.

## 22. Criterio de avance

Veredictos separados:

- **PENDIENTE DE REVISIÓN EXTERNA** para el fundamento universal 0.6;
- **NO AUTORIZADO** reanudar `20260829_0032` desde este documento;
- **NO-GO** para reglas universales hasta que el fundamento supere sus gates;
- **NO-GO** para Machine Learning mientras falten datasets, manifests
  multi-scanner, promoción sanitizada y benchmark.

Condiciones posteriores para reglas:

1. someter este documento 0.9 y el contrato universal 0.6 a revisión externa;
2. habilitar solo manifests aprobados, con authority del catálogo dueño real;
3. demostrar que cada regla recibe una proyección universal validada y nunca
   evidencia o payload específico del scanner;
4. revisar threat model de mutaciones y resolver read-only;
5. confirmar constraints, ACL, downgrade y append-only contra esquema real;
6. implementar pruebas de replay, supersedencia, rollback, concurrencia, IDOR,
   canonicalización, drift y fuga;
7. probar que IDs iguales de authorities distintas no colisionan, que transports
   autorizados de una misma authority no fragmentan definición y que ninguna
   regla decide equivalencia cross-scanner.

Este documento no crea `0032`, no activa reglas y no entrena modelos.

## 23. Completitud y límites de la clasificación multiescáner

Esta sección adopta D2 §22 y D3 §33 sin convertir reglas futuras en parte de
`0032`. La completitud describe el alcance del batch; no clasifica una
Definition ni altera sus identidades.

El descriptor histórico `QUALYS_SCAN_REPORT_CSV_V1` de 33 columnas no es un
pendiente de implementación. Los perfiles Qualys reales se contratan por
separado y solo llegan a clasificación si su contrato concreto es
`PUBLISHABLE`.

### 23.1 Regla de inferencia

| Situación | Permitido | Prohibido |
| --- | --- | --- |
| observación positiva en `COMPLETE`, `PARTIAL` o `UNKNOWN` | clasificar/publicar si el contrato es `PUBLISHABLE` y la row es `PROCESSABLE` | elevar calidad por completitud |
| ausencia entre dos scopes `COMPLETE` y comparables | evaluación futura bajo regla versionada y auditada | cierre automático antes de aprobar esa regla |
| ausencia con `PARTIAL`, `UNKNOWN` o scopes no comparables | registrar `NOT_EVALUABLE`/abstención calificada | inferir remediación, cierre o desaparición |
| `source_status=FIXED` explícito | tratar como evidencia positiva bajo contrato aprobado | equipararlo silenciosamente a ausencia |

El resolver exacto y ML no reciben la falta de una fila como feature positiva
si la comparación no supera este gate. El estado `UNKNOWN` será normal al
inicio: tres de los cuatro artifacts medidos no declaran completitud.

### 23.2 Identidad y campos condicionales

Las reglas consumen solo la proyección universal validada. No pueden exigir que
todos los scanners aporten el mismo tipo de asset, `source_type`, categoría,
severidad, puerto o protocolo. Un campo condicional ausente conserva su estado y
no se fabrica para satisfacer una regla.

`source_extensions` no participa en semantic fingerprint V1, reglas,
deduplicación ni ML salvo una futura versión que nombre campos concretos,
justifique su estabilidad y supere revisión. CVE y evidencia variante continúan
fuera de identidad y no convierten las 1 019 rows Tenable en Findings distintos.

### 23.3 Tenable y scanners no analizados

El CSV Tenable inspeccionado no llega a clasificación/publicación: su
`occurrence_strategy=NONE` lo deja `NOT_PROCESSABLE`. Un archivo Tenable futuro
con otro perfil o formato no se fuerza dentro de ese contrato. Se reconoce como
otro `SourceContractKey`, se inspecciona y solo se habilita después de descriptor,
mapping, normalizadores, occurrence, golden vectors y conformidad.

Un scanner no analizado comienza en `DISCOVERY_REQUIRED`: puede custodiarse
solo si el formato y los límites permiten hacerlo con seguridad; no se
autoaprende, no se mapea por semejanza y no se publica mediante reglas o ML.

### 23.4 Estado normativo

Las reglas, resolver, drift y ML continúan sin aprobarse ni implementarse. Esta
versión documenta sus precondiciones multiescáner; no crea migration, binding,
dataset, endpoint, job ni modelo. `0032` conserva exclusivamente
`NOT_EVALUATED`.
