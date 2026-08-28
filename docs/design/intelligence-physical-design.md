# Diseño físico revisable — Fundación de Inteligencia

| Campo | Valor |
| --- | --- |
| Versión | `0.1` |
| Fecha | `2026-08-27` |
| Estado | `BORRADOR PARA REVISIÓN` |
| Proyecto | `TIVM Core v2` |
| Contrato base | Inteligencia v0.3 |
| Alembic actual | `20260824_0029` |

Este documento traduce el contrato aprobado a un diseño físico revisable. No
es DDL, no aprueba nombres definitivos y no autoriza modelos, migraciones,
endpoints, jobs ni cambios de infraestructura.

## 1. Clasificación y fuentes de verdad

- **CONFIRMADO:** existe en código, migraciones, contrato v0.3 o benchmark.
- **PROPUESTO:** alternativa física recomendada, todavía no implementada.
- **PENDIENTE:** requiere aprobación o verificación adicional.
- **DESCARTADO:** incompatible con el contrato o sobredimensionado para fase 1.

Precedencia documental:

1. `docs/design/intelligence-foundation-contract.md`, v0.3, SHA-256
   `b31b1b53c09332629bf482841b0701c7315568f623d5b705c049f11ad9e74f16`.
2. `docs/benchmarks/intelligence-foundation-benchmark-20260827.md`, SHA-256
   `f2b33e895c6d84373068bcd60cf06535b545bec20b6789bfaa2f44a611e440c0`.
3. Código y migraciones en HEAD `36ab242`.
4. El DOCX histórico es propuesta no aprobada y no prevalece.

### 1.1 Decisiones incorporadas durante la revisión física

Las siguientes decisiones forman parte de este borrador revisado y deben
mantenerse coordinadas en tablas, servicios, interfaces y pruebas:

1. Un Finding se publica una sola vez y puede conservar cero, uno o varios CVE
   exactos. Ningún CVE se convierte en identidad primaria de persistencia del
   Finding ni reemplaza a los demás.
2. Cada CVE asociado al Finding tiene perfil e inteligencia independientes:
   CVSS oficial, EPSS, KEV, CWE, CPE, estado, frescura, errores y versiones.
3. El CVSS declarado por el scanner pertenece a la observación/Finding y nunca
   se copia ni sobrescribe el CVSS oficial de un CVE.
4. Administración puede ejecutar NVD/CVE, EPSS o KEV por separado, o ejecutar
   todos mediante un job padre y jobs hijos por fuente.
5. Una importación crea su propio job padre de enriquecimiento y solicita las
   tres fuentes. Los datasets vigentes se reutilizan; solicitar todas no
   significa descargar todas en cada importación.
6. Cada publicación conserva versión de fuente, evidencia por hash y versión
   de procesamiento. Sin esas tres dimensiones el dato no es reproducible.
7. Los hechos CVE se anclan a `cve_profile_id`. La identidad global
   `vulnerability_id` puede relacionar más de un identificador CVE y no impone
   cardinalidad uno a uno.
8. Los facts no dependen de un recibo de publicación futuro. La publicación se
   crea al final como recibo append-only de una transacción ya consistente.
9. La cola la consume un proceso dedicado `tivm-intelligence-worker`; Uvicorn y
   `BackgroundTasks` no ejecutan el trabajo durable.
10. El modo de despliegue se declara mediante
    `TIVM_DEPLOYMENT_MODE=SINGLE_TENANT|MULTI_TENANT`; nunca se infiere contando
    tenants.
11. Un SHA-256 identifica un único blob físico. Una diferencia de tamaño para
    el mismo hash es un incidente de integridad, no otra versión del blob.
12. Los tamaños administrativos separan NVD/CVE, EPSS, KEV, infraestructura
    compartida, artifacts y total físico único, sin doble contabilización.

## 2. Arquitectura real inspeccionada

### 2.1 CONFIRMADO

| Área | Evidencia real | Consecuencia para Inteligencia |
| --- | --- | --- |
| Schemas | `20260731_0001`: `iam`, `source`, `ingestion`, `asset`, `knowledge`, `detection`, `finding`, `risk`, `governance`, `ops`, `migration` | No crear un schema nuevo. |
| Identidad | `knowledge.vulnerabilities` y `knowledge.vulnerability_identifiers` en `20260810_0014` | Extender, no reemplazar. CVE sigue siendo identificador. |
| Exposición | `finding.findings`, `finding.finding_references` y `detection.observations` | Un Finding puede enlazar varios CVE mediante varias referencias; la unión tenant-aware ya tiene ancla en `finding_references.vulnerability_id`. |
| Scanner | `detection.observations.reported_cvss_*` | Conservar como evidencia; no copiar a CVSS oficial. |
| Informativos | checks impiden severidad técnica en Findings y Observations informativos | La proyección no puede eludir esos checks. |
| Fuentes | `source_systems`, `source_contracts`, `mapping_versions`; `source_instances` es tenant-aware | Reutilizar catálogo/contrato global; no reutilizar una instancia tenant como conector global. |
| Artifacts | `ingestion.ingestion_artifacts` y `LocalArtifactStorage` | El artifact actual es tenant-aware, de carga humana, con límite 10 MiB; no satisface feeds globales. |
| Reproducibilidad | `parser_runs`, `technical_snapshots`, hashes de 32 bytes y versiones | Reutilizar el patrón de manifest, parser, reglas y revisión. |
| Idempotencia | command receipts, fingerprints y uniques por identidad | Aplicar recibos/clave semántica a jobs y publicación. |
| Auditoría | ledgers/eventos append-preserving y `iam.platform_audit_events` global parcial | Ampliar el ledger global; no crear auditoría paralela sin necesidad. |
| UUID | `uuidv7()` como default; UUID opaco e inmutable | Mantener UUIDv7 y claves naturales solo como `UNIQUE`. |
| Tiempo | `timestamptz`, UTC y checks de cronología | Mantener fechas distintas y no sustituirlas. |
| Concurrencia | `version_no`, `FOR UPDATE`, correlation ID y transacciones explícitas | Reutilizar optimistic locking y claims breves. |
| RLS | RLS forzada, FKs tenant compuestas y contexto por transacción | Conocimiento global sin RLS tenant; bridges/proyecciones tenant con RLS. |
| Roles DB | `tivm_core_migrator` propietario y `tivm_core_app` DML mínimo | El proceso worker tendrá identidad técnica separada y privilegios mínimos. |
| Capabilities | catálogo cerrado y scope único `TENANT`; plataforma usa `platform_role` | No existe capability global hoy; P-INT-001 bloquea la administración HTTP. |
| API | FastAPI, Pydantic estricto, cursores opacos, límites y `no-store` | Reutilizar contratos estrictos, keyset pagination y errores genéricos. |
| Cola | no hay Celery, Redis, broker, scheduler persistente ni outbox | Proponer cola mínima PostgreSQL-backed. |
| Secretos | `Settings` usa `SecretStr`; no existe secret manager general | Referenciar configuración externa sin guardar valores. |
| Modos | no existe configuración `single_tenant`/`multi_tenant` en Core v2 | Añadir `TIVM_DEPLOYMENT_MODE` como configuración no secreta obligatoria; el schema no cambia por modo. |

### 2.2 Conflictos que el diseño resuelve

1. `source.SourceKind` solo admite `FILE`; NVD, FIRST y CISA requieren
   conectores oficiales globales. Se propone ampliar el catálogo, no crear otro
   dominio.
2. `source_instances` y `ingestion_artifacts` exigen `tenant_id`; la
   Inteligencia canónica no puede usar un tenant ficticio. Se proponen tablas
   globales especializadas en los schemas existentes.
3. El storage actual usa rutas `{tenant_id}/{uuid}`, lee artifacts completos en
   algunos métodos y limita uploads a 10 MiB. Los feeds requieren namespace
   global, verificación streaming y guardrail inicial de 100 MiB comprimidos.
4. IAM autoriza capacidades tenant y las acciones globales mediante
   `PLATFORM_ADMIN`. El contrato exige capability global explícita y no una
   comparación rígida de rol.
5. La aplicación solo tiene `SELECT` sobre `knowledge`; registrar de inmediato
   un CVE requiere una interfaz controlada, no conceder escritura global
   arbitraria.
6. No hay proceso worker ni cola persistente. `BackgroundTasks` de FastAPI no
   sobreviviría al reinicio y queda descartado como mecanismo principal.
7. La identidad global existente no demuestra una relación uno a uno entre
   vulnerabilidad e identificador CVE. Forzarla podría asignar EPSS o KEV al CVE
   equivocado cuando un Finding conserve varios CVE.
8. Un job atado obligatoriamente a una fuente no puede representar la solicitud
   agregada de una importación ni el comando administrativo “Actualizar todos”.
9. Un hash de alcance sin miembros normalizados no permite explicar qué CVE
   completó, falló o quedó pendiente en una ejecución concreta.

### 2.3 Evidencia de capacidad

- **CONFIRMADO:** el benchmark cargó 1.000 y 10.000 CVE reales en PostgreSQL
  18.4; a 10.000 y 100 % enriquecido, JSONB ocupó 76.455.936 bytes frente a
  87.818.240 relacional. Replay insertó cero duplicados y crecimiento cero.
- **CONFIRMADO:** el máximo artifact observado fue 25.455.922 bytes comprimido;
  EPSS, KEV, CVSS multiversión, CWE y configuraciones complejas estuvieron en
  las muestras.
- **INFERIDO:** 25.000 CVE 100 % enriquecidos ocupan 177,15 MiB PostgreSQL;
  EPSS 90 días al 25 % activo, 77,23 MiB; 90 NVD modified, 382,64 MiB; total
  aproximado, 645 MiB.
- **DESCONOCIDO/PENDIENTE:** distribución productiva, porcentaje activo,
  cantidad de hashes NVD distintos, costo de los ledgers/cola nuevos,
  concurrencia, RLS de proyección y retención real.

El diseño adopta el híbrido JSONB aprobado, pero no transforma inferencias de
25.000 en mediciones confirmadas.

## 3. Propiedad física por dominio

| Dominio | Propiedad | Solo consume |
| --- | --- | --- |
| `knowledge` | identidad existente; perfiles CVE, afirmaciones por fuente, CVSS, CWE, referencias, CPE, EPSS, KEV y selección oficial | manifests y fuente por FK/interfaz |
| `source` | sistemas/contratos existentes; configuración global, planificación, salud y referencia no sensible de credencial | resultados de ejecución agregados |
| `ingestion` | manifests/artifacts globales, ejecuciones, lotes, publicación, errores y eventos técnicos | configuración de fuente e identidad CVE |
| `ops` | claim y planificación de trabajo durable | identificadores opacos de fuente/ejecución |
| `detection` | CVSS y evidencia declarados por scanner | selección oficial solo para proyección |
| `finding` | Findings/referencias tenant-aware y enlace a vulnerabilidad global | conocimiento mediante servicio |
| `asset` | activo/contexto tenant-aware | exposición por Finding; no Asset↔CPE en fase 1 |
| `iam` | capabilities, asignación global y auditoría de acciones sensibles | no almacena inteligencia |

```mermaid
flowchart TB
    O[Fuentes oficiales]
    S[source\nconfiguración y salud]
    Q[ops\ncola PostgreSQL]
    I[ingestion\nartifacts, ejecuciones, lotes]
    K[knowledge\nCVE y hechos globales]
    D[detection\nscanner tenant]
    F[finding\nexposición tenant]
    A[asset\ncontexto tenant]
    U[API/UI]
    O --> I
    S --> Q --> I --> K --> U
    D --> F
    A --> F
    K --> F --> U
```

## 4. Convenciones físicas

### 4.1 Tipos y reglas transversales

- PK: `uuid`, default PostgreSQL `uuidv7()`, opaca e inmutable.
- Fechas: `timestamptz` UTC; fecha efectiva diaria puede ser `date`.
- Hash SHA-256: `bytea`, longitud exacta 32.
- Contadores/versiones: `bigint` cuando crecen; versiones pequeñas
  contractuales pueden ser `integer` o `smallint` con `>= 1`.
- Scores: `numeric`, no `float`: CVSS `numeric(4,1)`, EPSS y percentil
  `numeric(8,7)`.
- Estados: `varchar` + `CHECK`, siguiendo el repositorio; no tipos ENUM de
  PostgreSQL que compliquen evolución/downgrade.
- FKs históricas: `ON DELETE RESTRICT`.
- Revisiones publicadas y eventos: append-only; las tablas current pueden
  actualizarse con `version_no`.
- JSONB: solo documento CPE, checkpoints acotados, componentes CVSS extensibles
  y detalles sanitizados; relaciones críticas permanecen normalizadas.
- Todo texto visible tiene trim, longitud y, cuando aplica, formato.
- `tenant_id` queda prohibido en las tablas canónicas globales de `knowledge`,
  `source`, `ingestion` y `ops` descritas abajo.
- Todo hecho específico de CVE referencia `cve_profile_id`. Solo las tablas de
  identidad conservan `vulnerability_id` y `cve_identifier_id` como anclas de
  compatibilidad con el modelo existente.

### 4.2 Estados independientes

| Dimensión | Persistencia propuesta | Razón |
| --- | --- | --- |
| Cobertura | Persistir en `knowledge.cve_profiles` | Es estado de workflow con causa, error y versión. |
| Adquisición | Persistir current por `(CVE, fuente, dato)` y eventos por ejecución | `NOT_FOUND` y errores necesitan fuente, momento y diagnóstico. |
| Frescura | Calcular: `as_of <= valid_until`; no persistir `FRESH/STALE` | `STALE` cambia con el reloj. Se persisten `valid_until`, policy/version y comprobación. |

Invariante: cobertura, adquisición y frescura nunca comparten campo ni enum.
Una revisión conserva el `valid_until` que regía al publicarse; la vista actual
calcula frescura con reloj PostgreSQL. Un cambio de TTL genera nueva política y
recalcula la proyección, sin reescribir la evidencia histórica.

### 4.3 Contrato de versión y reproducibilidad

“Versión” no se reduce a un número mostrado por la fuente. Cada hecho publicado
debe poder reconstruirse mediante estas dimensiones:

| Dimensión | Persistencia mínima | Ejemplos |
| --- | --- | --- |
| Versión de fuente | revisión/fecha efectiva/modelo y autoridad | `lastModified` NVD, `effective_date` y `model_version` EPSS, `catalog_version` y fecha KEV |
| Evidencia recibida | manifest, SHA-256 del artifact y hash lógico de fila/registro | feed, respuesta puntual o fila normalizada |
| Versión de procesamiento | contrato, parser, reglas, normalizador y validador | parser NVD, schema/validator CPE, política CVSS |
| Publicación local | ejecución, lote, correlation ID y recibo de publicación | cuándo y por qué TIVM hizo visible la revisión |

Un hecho sin versión de fuente explícita puede usar una versión derivada estable
formada por fecha efectiva más hash del contenido, marcada como `DERIVED`, sin
inventar una versión oficial. La API y la UI deben exponer “Datos efectivos al”,
fuente/autoridad, versión de fuente, actualización local y estado de frescura.
El hash completo y las versiones técnicas quedan disponibles en procedencia
autorizada, no necesariamente en el listado compacto.

## 5. Tablas existentes reutilizadas

| Tabla | Uso propuesto | Cambio futuro mínimo |
| --- | --- | --- |
| `knowledge.vulnerabilities` | Ancla opaca global | Ningún `tenant_id`; conservar `ACTIVE/WITHDRAWN`, título/resumen como presentación. |
| `knowledge.vulnerability_identifiers` | CVE/advisory global | Reutilizar unique global; no hacer CVE obligatorio ni ampliar semántica de status CVE aquí. |
| `finding.finding_references` | Enlace tenant Finding→vulnerabilidad | Backfill idempotente de `vulnerability_id` cuando la referencia CVE sea inequívoca. |
| `detection.observations` | Evidencia scanner, incluido `reported_cvss_*` | Sin copia a `knowledge.cvss_metrics`; solo proyección. |
| `source.source_systems` | Autoridad/conector NVD, FIRST, CISA | Ampliar `source_kind`; seeds deterministas revisables. |
| `source.source_contracts` | Formato/parser/versión normalizada por fuente | Contratos inmutables para feed/API. |
| `source.mapping_versions` | Reglas declarativas/hash | Reutilizar si hay normalización declarativa; nunca código ejecutable. |
| `iam.platform_audit_events` | Acciones globales de catálogo | Ampliar catálogo de eventos, details sanitizados y acceso controlado. |

`source.source_instances` e `ingestion.ingestion_artifacts` no se reutilizan
para fuentes oficiales porque son tenant-aware. Tampoco se les hará nullable el
tenant: eso debilitaría sus invariantes actuales.

## 6. Modelo físico propuesto: `knowledge`

En las tablas siguientes, toda FK a ejecución/artifact representa procedencia;
ninguna contiene `tenant_id`.

### 6.1 `knowledge.cve_profiles`

Una fila por identificador CVE conocido.

| Columna | Tipo / nulabilidad / default | Regla |
| --- | --- | --- |
| `id` | `uuid` NN, `uuidv7()` | PK inmutable |
| `vulnerability_id` | `uuid` NN | FK `vulnerabilities`; no es unique |
| `cve_identifier_id` | `uuid` NN | FK `vulnerability_identifiers`, `UNIQUE`; debe ser tipo/namespace CVE |
| `coverage_status` | `varchar(24)` NN, `INDEXED` | check `INDEXED/PENDING_ENRICHMENT/ENRICHED/UPDATE_ERROR` |
| `coverage_reason_code` | `varchar(64)` NN | Código estable; explica estado/especial/incompleto |
| `first_known_at`, `last_known_at` | `timestamptz` NN | `last >= first` |
| `last_successful_execution_id` | `uuid` NULL | FK ejecución global |
| `last_error_id` | `uuid` NULL | FK error estructurado |
| `presentation_source_record_id` | `uuid` NULL | FK revisión seleccionada de estado/descripcion |
| `version_no` | `bigint` NN, `1` | optimistic lock, `>=1` |
| `created_at`, `updated_at` | `timestamptz` NN | cronología |

La FK compuesta `(cve_identifier_id, vulnerability_id)` debe garantizar que el
identificador pertenece a esa misma identidad global. Si la tabla existente no
tiene una clave candidata compatible, la migración añade el `UNIQUE` mínimo en
`vulnerability_identifiers(id, vulnerability_id)` antes de crear la FK. No se
impone `UNIQUE(vulnerability_id)`: una identidad global puede relacionar varios
CVE sin fusionar sus hechos.

Índices iniciales: unique por CVE; `(coverage_status, cve_identifier_id)` para
listado; `(last_known_at, id)` solo si el orden de catálogo lo usa. Volumen:
incluido en la base/resumen medida; orden esperado de decenas de MiB junto con
identidad, no estimación aislada confirmada.

Política: mutable solo mediante transiciones validadas y `version_no`. Pasar a
`ENRICHED` exige que las adquisiciones obligatorias terminen en `PRESENT`,
`NOT_FOUND` o `NOT_APPLICABLE` según estado CVE. Agotar retries recuperables
produce `UPDATE_ERROR`, no retry infinito.

Transiciones iniciales: `INDEXED → PENDING_ENRICHMENT → ENRICHED`;
`PENDING_ENRICHMENT → UPDATE_ERROR` al agotar intentos; `UPDATE_ERROR →
PENDING_ENRICHMENT` solo por nueva ejecución/reconciliación. Un refresh de un
CVE ya enriquecido no rebaja cobertura: mantiene `ENRICHED` y registra
`FETCH_ERROR`/`STALE` en las otras dimensiones. Solo una nueva versión de reglas
que declare información antes no requerida puede abrir una transición explícita
a pendiente, con evento y motivo.

### 6.2 `knowledge.vulnerability_source_records`

Revisión inmutable del registro CVE publicado por una fuente/autoridad.

| Columna | Tipo / regla |
| --- | --- |
| `id` | `uuid` PK |
| `cve_profile_id` | FK NN a `cve_profiles`; ancla exacta del CVE |
| `source_config_id`, `source_system_id` | FKs NN a configuración/sistema global |
| `authority_code` | `varchar(64)` NN |
| `source_record_key` | `varchar(256)` NN |
| `source_revision` | `varchar(128)` NN |
| `source_status_raw` | `varchar(128)` NN |
| `normalized_cve_status` | `varchar(16)` NN: `PUBLISHED/RESERVED/REJECTED/WITHDRAWN/UNKNOWN` |
| `status_policy_version` | `smallint` NN, `>=1` |
| `source_published_at`, `source_modified_at` | `timestamptz` NULL |
| `collected_at`, `processed_at` | `timestamptz` NN |
| `record_sha256` | `bytea(32)` conceptual NN |
| `artifact_manifest_id`, `execution_id`, `batch_id` | FKs NN de procedencia previa a publicación |
| `created_at` | `timestamptz` NN |

Unique semántico:
`(source_config_id, source_record_key, source_revision, record_sha256)`.
Índices: `(cve_profile_id, source_config_id, source_modified_at DESC, id)` y
`(normalized_cve_status, cve_profile_id)`. Las revisiones no se actualizan. Los
facts referencian el source record/manifest; ningún fact referencia un
`publication_id` todavía inexistente.

Los estados especiales se conservan por autoridad; una proyección selecciona
estado sin borrar discrepancias. `RESERVED`, `REJECTED` o `WITHDRAWN` pueden
cerrar enriquecimiento con ausencias explícitas.

### 6.3 `knowledge.acquisition_states`

Estado current de cada clase de dato por CVE y fuente.

| Columna | Tipo / regla |
| --- | --- |
| `id` | `uuid` PK |
| `cve_profile_id`, `source_config_id` | FKs NN |
| `data_kind` | `varchar(32)` NN: `CVE_RECORD/DESCRIPTION/CVSS/CWE/REFERENCE/CPE/EPSS/KEV` |
| `status` | `varchar(24)` NN: estados de adquisición contractuales |
| `status_reason_code` | `varchar(100)` NULL |
| `source_effective_at`, `source_modified_at` | `timestamptz` NULL |
| `last_checked_at`, `collected_at`, `processed_at` | `timestamptz` según resultado |
| `valid_until` | `timestamptz` NULL; requerido si `PRESENT` tiene TTL |
| `freshness_policy_version` | `integer` NN |
| `last_execution_id`, `last_artifact_manifest_id`, `last_error_id` | FKs NULL |
| `version_no`, `updated_at` | optimistic lock |

Unique `(cve_profile_id, source_config_id, data_kind)`. Checks de forma:
`PRESENT` requiere publicación validada; `FETCH_ERROR` requiere error;
`SOURCE_NOT_CONNECTED` no requiere artifact; `NOT_FOUND` requiere
`last_checked_at`; `NOT_APPLICABLE` requiere razón. Frescura se calcula y no se
almacena. Índices: `(source_config_id, status, last_checked_at)` y
`(status, data_kind, cve_profile_id)`.

### 6.4 `knowledge.vulnerability_descriptions`

Revisión localizada inmutable: `id`, `cve_profile_id`,
`source_record_id`, `authority_code`, `language_tag varchar(35)`, `text`,
`text_sha256`, fechas fuente, `revision_no`, `artifact_manifest_id`,
`created_at`. Unique por fuente/registro/idioma/revisión/hash. Validar BCP 47 de
forma acotada en aplicación y conservar tag raw sanitizado si no se reconoce.
Índice inicial `(cve_profile_id, language_tag, source_record_id)`; sin
full-text por idioma hasta resolver P-INT-002. Volumen extrapolado desde el
benchmark: aproximadamente 27–29 MiB para la distribución de 25.000, inferido.

### 6.4.1 `knowledge.cve_coverage_events` y `knowledge.acquisition_state_events`

Los current de `cve_profiles` y `acquisition_states` no bastan para reconstruir
qué sabía TIVM en una fecha. Por ello se proponen dos ledgers append-only:

- `cve_coverage_events`: `id`, perfil/CVE, secuencia, estado anterior/nuevo,
  reason code, ejecución, error, policy version, correlation ID y `occurred_at`;
  unique `(cve_profile_id, sequence_no)` y `(correlation_id, cve_profile_id,
  sequence_no)`;
- `acquisition_state_events`: `id`, acquisition state, fuente/dato, secuencia,
  estado anterior/nuevo, fechas fuente, `valid_until`, ejecución, artifact,
  error, correlation ID y `occurred_at`; unique `(acquisition_state_id,
  sequence_no)`.

Ambos tienen FKs `RESTRICT`, checks de transición y cronología, índices por
CVE/fecha y fuente/fecha, y retención permanente. Se insertan en la misma
transacción que actualiza el current; el trigger de guardia rechaza update y
delete. Su volumen no fue medido en el benchmark y debe incluirse en la prueba
de 25.000; se espera bajo frente a facts/CPE, pero se clasifica **DESCONOCIDO**.

### 6.5 `knowledge.cvss_metrics`

| Columna | Tipo / regla |
| --- | --- |
| `id` | `uuid` PK |
| `cve_profile_id`, `source_record_id` | FKs NN |
| `authority_code`, `source_config_id` | autoridad/fuente NN |
| `cvss_version` | `varchar(4)` NN: `4.0/3.1/3.0/2.0` |
| `metric_type` | `varchar(24)` NN, inicialmente `BASE` |
| `vector` | `varchar(512)` NN |
| `base_score` | `numeric(4,1)` NN, 0–10 |
| `severity_declared` | `varchar(32)` NULL, no derivar silenciosamente |
| `components` | `jsonb` NN, objeto validado y acotado |
| `source_effective_at`, `source_modified_at` | `timestamptz` NULL |
| `revision_no` | `integer` NN |
| `metric_sha256`, `artifact_manifest_id`, `created_at` | procedencia NN |

Unique semántico por
`(cve_profile_id, authority_code, cvss_version, metric_type, vector,
source_record_id)`. Índices obligatorios: `(cve_profile_id, authority_code,
cvss_version)` y B-tree `(base_score, cve_profile_id)` para filtros. No
promedios. Volumen inferido: 34–36 MiB a 25.000 según muestra.

### 6.6 `knowledge.cve_cwe_assertions`

Asociación inmutable, no catálogo CWE: `id`, `cve_profile_id`,
`source_record_id`, `authority_code`, `cwe_code varchar(32)` NULL,
`assertion_kind` (`ASSOCIATED/NOT_PROVIDED/NOT_APPLICABLE`), valor raw opcional,
revisión, hash, artifact y fecha. Un check exige código solo para `ASSOCIATED`.
Unique por fuente/revisión/CWE/tipo. Índice `(cwe_code, cve_profile_id)` y
`(cve_profile_id, source_record_id)`. CAPEC/ATT&CK/D3FEND quedan descartados.

### 6.7 `knowledge.vulnerability_references`

Revisión tipada: `id`, `cve_profile_id`, `source_record_id`, autoridad,
`reference_type`, `url`, `canonical_url_hash`, `title` opcional, `tags` como
array acotado o JSONB array validado, fechas, revisión, artifact. Deduplicación
por `(cve_profile_id, source_record_id, canonical_url_hash)`; no fusionar la
misma URL entre autoridades. Solo `https` salvo excepción oficial aprobada;
validar longitud/host, no resolver URL durante lectura. Índices por
vulnerabilidad y, diferido, hash global. Volumen inferido: 22–24 MiB a 25.000.

### 6.8 `knowledge.cpe_configuration_revisions`

| Columna | Tipo / regla |
| --- | --- |
| `id` | `uuid` PK |
| `cve_profile_id`, `source_record_id`, `source_config_id` | FKs NN |
| `document` | `jsonb` NN, objeto validado |
| `schema_version`, `validator_version` | `varchar(64)` NN |
| `logical_sha256` | `bytea` NN, hash de serialización canónica |
| `node_count`, `leaf_count`, `max_depth`, `uncompressed_bytes` | enteros NN no negativos |
| `revision_no` | `integer` NN |
| `artifact_manifest_id`, `execution_id`, `created_at` | procedencia NN |

Unique `(cve_profile_id, source_config_id, logical_sha256)`. Índice obligatorio
`(cve_profile_id, source_config_id, revision_no DESC)`; **sin GIN inicial**.
Checks de aplicación y publicación limitan profundidad, nodos, hojas y bytes
según configuración aprobada; el parser rechaza expansión antes de construir
objetos no acotados. El documento preserva `AND/OR`, negación, orden,
`vulnerable`, criteria y rangos inclusivos/exclusivos.

Un GIN futuro solo se justificaría con consultas aprobadas como “criteria CPE
exacta dentro del árbol” o “rangos que incluyen una versión”, y exigiría nuevo
benchmark de tamaño, WAL y selectividad. El benchmark midió aproximadamente
42–44 MiB para CPE JSONB a 25.000; el índice GIN experimental contribuyó al
costo y no es necesario para lectura por CVE.

### 6.9 `knowledge.epss_current` y `knowledge.epss_history`

`epss_current`: PK/FK `cve_profile_id`; `score numeric(8,7)`, `percentile
numeric(8,7)`, `effective_date date`, `model_version varchar(64)`, fuente,
revisión de fuente, manifest, hash de fila, ejecución, `collected_at`, `processed_at`, `previous_score`,
`previous_percentile`, `previous_effective_date`, `changed_at`, `version_no`.
Unique lógico por CVE current; scores 0–1.

`epss_history`: PK `id`; FK vulnerabilidad; score/percentil; fecha efectiva;
modelo; manifest/publicación; `eligibility_reason` y `recorded_at`. Unique
`(cve_profile_id, effective_date, model_version)`. Índice obligatorio
`(cve_profile_id, effective_date DESC)`; B-tree de `score` solo en current
para rango de catálogo.

`effective_date`, `model_version`, manifest/hash y versión de procesamiento son
obligatorios. Si FIRST no entrega un identificador adicional de release, la
fecha efectiva más SHA-256 constituye la versión derivada declarada, nunca una
versión oficial inventada.

No se propone partición: 562.500 puntos para 25 % de 25.000 CVE × 90 días están
por debajo de un volumen que la justifique y el benchmark proyectó 77,23 MiB
con índices. Al quedar inactivo un CVE se preservan los 90 días existentes;
compactación posterior registra evento/manifest y nunca altera el current.

### 6.10 `knowledge.kev_catalog_revisions` y `knowledge.kev_entries`

Revisión: `id`, `source_config_id`, `catalog_version`, `artifact_manifest_id`,
`content_sha256`, fecha efectiva/modificada, collected/processed, contador y
fecha de publicación. Unique `(source_config_id, content_sha256)`: mismo hash no
crea revisión.

Entrada: `id`, `catalog_revision_id`, `cve_profile_id` NULL si el CVE aún no
es conocido, `cve_value`, `vendor_project`, `product`, `vulnerability_name`,
`date_added date`, `due_date date` NULL, `required_action`,
`known_ransomware_campaign_use`, `notes`, hash de fila. Unique por
`(catalog_revision_id, cve_value)`. Índices: revisión/CVE y current por CVE.

`catalog_version`, fecha efectiva/liberación, `content_sha256`, manifest,
ejecución y versiones de parser/reglas son obligatorios en la revisión. Si la
fuente no publica `catalog_version`, se persiste una versión derivada marcada,
basada en fecha efectiva y hash.

La ausencia de entrada se expresa en `acquisition_states` como `NOT_FOUND` para
esa revisión/fecha, no como “no explotada”. El catálogo completo medido fue
pequeño; dos revisiones normalizadas estuvieron alrededor de 1,8 MiB.

### 6.11 `knowledge.official_cvss_selections`

Proyección current explicable, no origen de verdad: `cve_profile_id` PK,
`selected_metric_id` FK NULL, `policy_code`, `policy_version`, `selection_rank`,
`reason_code`, `evaluated_at`, `input_revision_sha256`, `version_no`.

Cada cambio crea además una fila append-only en
`knowledge.official_cvss_selection_events`: ID, perfil CVE, métrica anterior
y nueva (nullable), policy/version, input hash, reason, ejecución, correlation
ID y fecha. Unique por `(cve_profile_id, policy_version,
input_revision_sha256)` permite replay. Índices por CVE/fecha y ejecución; FK
`RESTRICT`; retención permanente. La tabla current y el evento cambian en la
misma transacción.

La política conserva y ordena candidatos:

```text
NVD 4.0 → NVD 3.1 → NVD 3.0 → NVD 2.0
→ CNA 4.0 → CNA 3.1 → CNA 3.0 → CNA 2.0
```

Recalcular cambia solo la FK/proyección con optimistic lock; nunca modifica
`cvss_metrics`. El scanner no entra en esta tabla global. El servicio
tenant-aware aplica después `oficial → scanner → derivado aprobado → Sin
clasificar` y devuelve origen/versión. Un derivado futuro necesita contrato
propio y queda fuera de fase 1.

La revisión de minimalidad concluye que `official_cvss_selection_events` no
duplica `intelligence_publications` ni `platform_audit_events`: conserva la
métrica anterior/nueva y el input exacto de una decisión automática. Se
mantiene por ese valor auditivo específico; no debe replicar artifacts,
contadores o mensajes técnicos ya conservados por ingestion.

### 6.12 Proyección Finding con varios CVE

No se crea una nueva identidad de Finding ni una columna `primary_cve_id` como
fuente de verdad. La relación existente
`finding.finding_references.vulnerability_id` conserva todos los enlaces y el
servicio resuelve los `cve_profiles` exactos de forma tenant-aware.

Reglas de publicación y presentación:

- el Finding se publica una sola vez, con todas sus referencias exactas;
- cada CVE distinto crea/reutiliza perfil, estados de adquisición y targets de
  enriquecimiento independientes;
- una referencia duplicada al mismo CVE no duplica perfil, job target ni
  métricas, aunque la evidencia original se conserva;
- el fallo o ausencia de inteligencia de un CVE no bloquea la publicación del
  Finding ni el enriquecimiento de los otros CVE;
- el detalle presenta una fila por CVE con estado, CVSS oficial y autoridad,
  CVSS del scanner separado, EPSS con fecha/modelo, KEV con revisión y
  frescura/error;
- un listado compacto puede mostrar `CVE-X + N`, `KEV: M de N` y un EPSS máximo
  únicamente si lo etiqueta como resumen derivado e identifica el CVE que lo
  aporta. No se persiste ese máximo ni se usa como riesgo en fase 1.

El servicio nunca aplica EPSS o KEV a todo el Finding sin indicar el CVE de
origen. Findings sin CVE permanecen válidos y fuera de este enriquecimiento.

El listado del Catálogo CVE se resuelve mediante una consulta SQL por lote, no una vista
materializada: perfil+identificador, descripción seleccionada por política de
idioma, `official_cvss_selections`, `epss_current`, KEV de la última revisión y
adquisiciones. Frescura es una expresión contra `valid_until`. El detalle carga
colecciones con queries agrupadas por los CVE de la página; no ejecuta una
consulta por fila. No se copia score, descripción o estado a una segunda tabla
de resumen. La selección de descripción queda marcada por policy/version en el
resultado hasta resolver P-INT-002.

```mermaid
erDiagram
    VULNERABILITIES ||--o{ VULNERABILITY_IDENTIFIERS : tiene
    VULNERABILITY_IDENTIFIERS ||--o| CVE_PROFILES : indexa
    CVE_PROFILES ||--o{ SOURCE_RECORDS : revisa
    SOURCE_RECORDS ||--o{ DESCRIPTIONS : publica
    SOURCE_RECORDS ||--o{ CVSS_METRICS : publica
    SOURCE_RECORDS ||--o{ CWE_ASSERTIONS : afirma
    SOURCE_RECORDS ||--o{ REFERENCES : enlaza
    SOURCE_RECORDS ||--o{ CPE_REVISIONS : preserva
    CVE_PROFILES ||--o| EPSS_CURRENT : puntua
    CVE_PROFILES ||--o{ EPSS_HISTORY : historiza
    KEV_REVISIONS ||--o{ KEV_ENTRIES : contiene
    CVE_PROFILES ||--o| CVSS_SELECTIONS : presenta
```

## 7. Fuentes y credenciales: `source`

### 7.1 Reutilización y extensión

**PROPUESTO:** ampliar `source_systems.source_kind` con modalidades no secretas
`HTTP_DATASET`, `HTTP_API` y `HYBRID`; crear systems/contratos para NVD, FIRST y
CISA. `source_contracts` conserva parser/formato por versión. No se modifica
`source_instances`, que sigue representando fuentes operativas tenant-aware.

### 7.2 `source.intelligence_source_configs`

| Columna | Tipo / regla |
| --- | --- |
| `id` | `uuid` PK |
| `source_system_id`, `active_contract_id` | FKs NN |
| `connector_code` | `varchar(64)` unique, formato canónico |
| `mode` | `DATASET/API/HYBRID` |
| `enabled` | `boolean` NN |
| `schedule_interval` | `interval` NN, positivo; 24 h inicial |
| `schedule_anchor_at`, `next_due_at` | `timestamptz` NN |
| `last_checked_at`, `last_success_at` | `timestamptz` NULL |
| `health_status` | `UNKNOWN/HEALTHY/DEGRADED/FAILED/DISABLED` |
| `current_error_id` | FK NULL |
| `credential_ref` | `varchar(255)` NULL, identificador no sensible |
| `credential_status` | `NOT_REQUIRED/NOT_CONFIGURED/CONFIGURED_UNVERIFIED/VALID/INVALID`; solo resultado técnico, no editable |
| `credential_validated_at` | `timestamptz` NULL |
| `allowlist_policy_code`, `limits_policy_code` | versiones de configuración |
| `checkpoint_schema_version` | `smallint` NN |
| `version_no`, `created_at`, `updated_at` | control de concurrencia |

No se guarda una URL arbitraria editable. El `connector_code` resuelve un
endpoint oficial compilado/configurado mediante allowlist, evitando SSRF.
`next_due_at` se actualiza solo tras claim/resultado y una ejecución manual no
desplaza el ancla automática.

`credential_status` se obtiene al resolver `credential_ref` y, cuando la fuente
lo permite, validar una operación segura. La UI no puede marcar manualmente una
credencial como configurada. `INVALID` exige error sanitizado y fecha de
validación; cambiar la referencia vuelve el estado a `CONFIGURED_UNVERIFIED`.

Configuración inicial: NVD `HYBRID` (puntual, feed anual para lotes/bootstrap y
modified para operación), FIRST `DATASET` CSV diario y CISA `DATASET` JSON
completo. Las tres se evalúan cada 24 horas; un tick scheduler cada hora solo
encola si `next_due_at` venció. Pocos CVE usan job puntual, lotes grandes usan
feed/procesamiento agrupado y operación periódica usa incrementales. El primer
retry se planifica una hora después y el resto usa backoff/attempt limit de la
política pendiente P-INT-005.

### 7.2.1 Actualización manual e importaciones

Administración ofrece comandos separados `Actualizar NVD/CVE`, `Actualizar
EPSS`, `Actualizar KEV` y `Actualizar todos`. Los tres primeros crean un job
hoja de una sola fuente; el último crea un padre sin fuente y tres hijos. Cada
hijo conserva estado, progreso, error, retry y versión propios.

Una importación siempre crea un padre `ENRICH_CVES` exclusivo de esa
importación y solicita los tres hijos. Antes de usar red cada hijo evalúa la
frescura local:

- si el dataset o los CVE requeridos están vigentes, procesa localmente y
  completa sin descarga;
- si falta o está vencido, adquiere la fuente bajo exclusión mutua;
- si otro job ya actualiza la misma fuente, espera con backoff y luego vuelve a
  comprobar frescura; no inicia una segunda descarga;
- EPSS y KEV se sincronizan como datasets compartidos, no una vez por CVE;
- NVD usa la estrategia híbrida aprobada y consulta únicamente ausentes o
  vencidos cuando no corresponde procesar un feed.

Por tanto, “disparar todos” significa garantizar las tres adquisiciones, no
forzar tres llamadas externas. Una ejecución manual no altera el ancla del
scheduler automático.

### 7.3 P-INT-007: recomendación mínima de secretos

Core v2 actualmente obtiene secretos desde Settings/entorno y los envuelve en
`SecretStr`; no existe un secret manager genérico. La opción mínima compatible
es que `credential_ref` identifique una clave de configuración de despliegue y
que el proceso worker resuelva su valor en memoria. La base, API, UI, artifacts
y logs solo reciben estado configurado/validado y un identificador no sensible.

No se copia `.env` de v1 ni se almacena el valor. Rotación cambia la referencia
o versión y genera auditoría. Elegir un secret manager nuevo queda **PENDIENTE**
y no bloquea fuentes públicas sin credencial; sí bloquea habilitar un conector
que la exija.

## 8. Artifacts, ejecuciones y publicación: `ingestion`

### 8.1 `ingestion.intelligence_artifact_blobs` y
`ingestion.intelligence_artifact_manifests`

`intelligence_artifact_blobs` representa bytes deduplicados: `id` UUID PK,
`sha256 bytea` NN, tamaño comprimido, media type, compresión, storage
provider/reference NULL, estado `PRESENT/PURGED`, created/purged timestamps y
razón. Unique global `sha256`; un check exige referencia
solo cuando los bytes están presentes. Actualizar a `PURGED` elimina la
referencia, no la identidad/hash. Índices por hash y estado/fecha. Retención
física según fuente; metadata permanente. Cardinalidad: una fila por contenido
distinto. Si una segunda adquisición declara el mismo SHA-256 con tamaño
distinto se rechaza, registra error de integridad y no crea otro blob.

`intelligence_artifact_manifests` representa cada adquisición/comprobación:
`id`, fuente, ejecución/lote, `blob_id` NULL si no hubo artifact utilizable,
hash/tamaño observados, `observed_uncompressed_bytes`, URL final sanitizada o
`endpoint_key`, edición/fecha efectiva, collected time, retention class/until,
parser/rules/validator versions, validation status y error. Unique por
`(execution_id, batch_id, manifest_sequence)` y, para replay, por fingerprint de
solicitud/resultado. Es append-only y permanente. Una comprobación sin cambios
crea manifest/auditoría y referencia el blob existente; nunca duplica bytes.

El storage existente se reutiliza como concepto y raíz privada, no como ruta
tenant. Se propone namespace opaco `global/intelligence/{source}/{uuid}` con
permisos privados, escritura atómica, lectura/verificación streaming y sin
filename fuente. El guardrail inicial es 100 MiB **comprimidos**; expansión se
cuenta y limita por fuente durante streaming. Eliminar bytes mantiene manifest,
hash, publicación y auditoría.

### 8.2 Ejecuciones, lotes, errores y eventos

| Tabla | Responsabilidad y columnas principales | Retención/índices |
| --- | --- | --- |
| `ingestion.intelligence_executions` | ID, correlation ID, fuente, job, trigger, estado, fase, inicio/fin, total y todos los contadores, attempt, retry, checkpoint, parser/reglas, error current, version | Resumen permanente; unique correlation; fuente+inicio y estado+inicio |
| `ingestion.intelligence_batches` | ejecución, secuencia, scope/hash de CVE, estado, checkpoint, totales, publicación, attempt, lock-independent version | Permanente; unique ejecución+secuencia y scope hash |
| `ingestion.intelligence_publications` | ejecución/lote, revision hash, artifact/manifest, filas nuevas/actualizadas/sin cambios/rechazadas, committed_at | Append-only; unique lote+revision hash |
| `ingestion.intelligence_errors` | ejecución/lote/fuente/fase, categoría, código seguro, mensaje sanitizado, CVE afectados, retriable, next retry, checkpoint, occurred_at | Resumen permanente; ejecución+fecha y código+fecha |
| `ingestion.intelligence_technical_events` | ejecución/lote, secuencia, nivel, evento, detalle sanitizado y fecha | 90 días iniciales; ejecución+secuencia/fecha |
| `ingestion.import_intelligence_requests` | bridge tenant: tenant, import batch, job padre exclusivo, correlation, CVE totales y estado visible | RLS forzada; unique tenant+import; tenant+import |

Forma física común de esas tablas:

- `intelligence_executions`: `id uuid` PK; `correlation_id uuid` unique;
  `source_config_id` y `job_id` FKs NN; trigger/estado/fase `varchar` NN;
  actor principal NULL para scheduler; timestamps de inicio/fin/retry; parser y
  reglas NN; contadores `bigint` NN default 0; checkpoint `jsonb` NULL y
  `version_no bigint` NN default 1. Fin/error tienen checks según estado.
  Solo los jobs hoja crean ejecuciones de fuente; el padre de orquestación
  conserva contadores derivados y no inventa una `source_config_id`.
- `intelligence_batches`: `id uuid` PK, ejecución FK NN, secuencia `integer` NN,
  status/fase NN, `scope_sha256 bytea` NN, total/contadores NN default 0,
  checkpoint JSONB NULL, attempt NN default 1, publicación/error FKs NULL,
  timestamps y versión. Unique `(execution_id, sequence_no)` y
  `(execution_id, scope_sha256)`.
- `intelligence_publications`: `id uuid` PK; ejecución/lote/manifest FKs NN;
  `revision_sha256 bytea` NN; contadores `bigint` NN; `committed_at timestamptz`
  NN. Unique `(batch_id, revision_sha256)`; append-only.
- `intelligence_errors`: `id uuid` PK; ejecución NN y lote NULL; fuente NN;
  categoría/código/mensaje `varchar` NN y acotados; fase NN; afectados
  `bigint` NN default 0; retriable `boolean` NN; retry/checkpoint NULL;
  `occurred_at` NN. No payload externo libre.
- `intelligence_technical_events`: `id uuid` PK; ejecución NN, lote NULL,
  secuencia `bigint` NN, nivel/event type NN, details JSONB objeto acotado,
  `occurred_at` y `retention_until` NN. Unique `(execution_id, sequence_no)`.
- `import_intelligence_requests`: `id uuid` PK, `tenant_id` y
  `import_batch_id` FKs compuestas NN, `parent_job_id` FK global NN,
  correlation raíz NN,
  contadores NN default 0, estado NN, created/updated y version NN default 1.
  Los checks no permiten contadores sobre total ni mezclar otro tenant. El
  padre no se comparte con otra importación o tenant; la deduplicación ocurre
  en hechos, artifacts y publicaciones canónicas.

Los source records y facts publicados referencian ejecución, lote, manifest y
registro fuente. No contienen FK a `intelligence_publications`. El recibo de
publicación referencia esos elementos y se inserta al final de la misma
transacción, eliminando la dependencia circular.

Estados de ejecución: `PENDING/RUNNING/COMPLETED/PARTIAL/FAILED/CANCELLED`.
Estados de lote: `PENDING/CLAIMED/ACQUIRING/VALIDATING/NORMALIZING/
PUBLISHING/COMPLETED/FAILED/RETRY_WAIT/CANCELLED`. Fases usan las ocho del
contrato. Contadores tienen checks no negativos, procesados no exceden total y
terminales cuadran. ETA es NULL hasta disponer de suficiente telemetría; no se
persiste un porcentaje independiente que pueda divergir, se calcula desde
contadores y fase.

Categorías de error son el catálogo contractual: DNS, conexión, timeout, TLS,
HTTP 401/403, 404, 429, 5xx, media type, tamaño, hash, estructura, parser,
validación, almacenamiento, publicación, configuración, credencial,
cancelación y recuperación. Mensajes se sanitizan antes de persistir; no se
guardan headers de auth, query strings sensibles, stack traces ni secretos.

### 8.3 Catálogo de tablas, cardinalidad y ciclo de vida

Esta matriz completa las definiciones anteriores. “Extiende” indica patrón o
tabla real reutilizada; no implica herencia SQL.

| Tabla propuesta | Cardinalidad esperada | Actualización / retención | Procedencia / volumen estimado | Extiende o reutiliza |
| --- | --- | --- | --- | --- |
| `knowledge.cve_profiles` | ≤25.000, 1/CVE | current versionado; permanente | ejecución/error; parte de 177,15 MiB | vulnerabilities/identifiers |
| `knowledge.vulnerability_source_records` | varias revisiones/CVE/fuente | append-only; permanente | perfil+artifact+ejecución; ~8–9 MiB inferidos para source records a 25.000 | source contracts |
| `knowledge.acquisition_states` | hasta 8×CVE×fuentes aplicables | current versionado; permanente | ejecución/artifact/error; no aislado en benchmark | estados explícitos existentes |
| `knowledge.cve_coverage_events` | ≥1/CVE/transición | append-only; permanente | correlation/ejecución; desconocido | ledgers existentes |
| `knowledge.acquisition_state_events` | ≥1/cambio de adquisición | append-only; permanente | fuente/artifact/error; desconocido | ledgers existentes |
| `knowledge.vulnerability_descriptions` | varias/CVE/fuente/idioma | append-only; permanente | source record/artifact; 27–29 MiB inferidos | summary existente |
| `knowledge.cvss_metrics` | varias/CVE | append-only; permanente | source record/artifact; 34–36 MiB inferidos | scanner separado |
| `knowledge.cve_cwe_assertions` | varias/CVE/fuente | append-only; permanente | source record/artifact; incluido en 177,15 MiB | ninguno |
| `knowledge.vulnerability_references` | mediana ~3,6/CVE en muestra deduplicada | append-only; permanente | source record/artifact; 22–24 MiB inferidos | finding references como patrón |
| `knowledge.cpe_configuration_revisions` | 0..n/CVE/revisión | append-only; permanente | source record/artifact; 42–44 MiB inferidos | JSONB versionado existente |
| `knowledge.epss_current` | ≤25.000 | upsert versionado; permanente | manifest/revisión; ~5 MiB inferidos | ninguno |
| `knowledge.epss_history` | 562.500 a 25 % activo/90 días | append-only; compactación auditada | manifest/modelo; 77,23 MiB inferidos | ninguno |
| `knowledge.kev_catalog_revisions` | 1/hash distinto | append-only; permanente | artifact hash; pequeño | manifests |
| `knowledge.kev_entries` | ~1.682/revisión observada | append-only; permanente | revisión/artifact; 1,8 MiB para dos revisiones medidas | ninguno |
| `knowledge.official_cvss_selections` | 1/CVE current | recalculable/versionada; permanente | input hash/policy; no aislado | optimistic lock |
| `knowledge.official_cvss_selection_events` | 1/cambio de selección | append-only; permanente | ejecución/policy/input hash; desconocido | ledgers existentes |
| `source.intelligence_source_configs` | 3 iniciales | current versionado; permanente | auditoría/config version; despreciable | source systems/contracts |
| `ingestion.intelligence_artifact_blobs` | 1/hash distinto | bytes retenidos/purgables; fila permanente | SHA-256; artifacts ~390,63 MiB steady-state inferidos | LocalArtifactStorage |
| `ingestion.intelligence_artifact_manifests` | 1/comprobación/lote | append-only; permanente | blob/parser/reglas; metadata desconocida | technical snapshots |
| `ingestion.intelligence_executions` | 1/ejecución | resumen versionado; permanente | correlation/source; desconocido | parser/profile runs |
| `ingestion.intelligence_batches` | varios/ejecución | versionado hasta terminal; permanente | execution/checkpoint; desconocido | import batches |
| `ingestion.intelligence_publications` | 1/publicación lógica | append-only; permanente | artifact+revision hash; desconocido | reconciliations |
| `ingestion.intelligence_errors` | 0..n/ejecución | append-only; permanente | ejecución/fase; desconocido | safe_error_code |
| `ingestion.intelligence_technical_events` | n/ejecución | append-only; 90 días iniciales | ejecución/lote; volumen pendiente | ingestion events |
| `ingestion.import_intelligence_requests` | 0..n/import tenant | current + auditoría; según import | import/job/correlation; pequeño | import batches + RLS |
| `ops.intelligence_jobs` | 1/scope ejecutable | versionado; resumen permanente | ejecución/checkpoint; desconocido | command receipts |
| `ops.intelligence_job_targets` | 1/CVE/job hoja | current versionado; detalle al menos 90 días y scope/hash permanente | identificador CVE/estado/error; medir a 2.500/25.000 | vulnerability_identifiers |
| `ops.intelligence_worker_nodes` | 1/proceso activo o recientemente visto | current; depuración con expiración | heartbeat/versiones; despreciable | ninguno |
| `ops.intelligence_catalog_metrics` | 1/catálogo/medición | append-only; retención pendiente | métricas reales; pequeño | ninguno |

La suma de tablas globales de facts, relaciones e índices debe reconciliarse con
los 177,15 MiB inferidos; ledgers/cola nuevos no fueron parte del benchmark y
son una reserva **DESCONOCIDA**, que obliga a repetir 25.000 antes de producción.

## 9. Cola PostgreSQL-backed y recuperación

### 9.1 `ops.intelligence_jobs`

Mecanismo mínimo propuesto, sin broker adicional:

| Columna | Tipo / regla |
| --- | --- |
| `id`, `correlation_id`, `root_correlation_id` | UUID; correlation propia y raíz de orquestación |
| `parent_job_id` | FK NULL al padre; requerido para hijos de `ENRICH_CVES` |
| `source_config_id` | FK NULL en padre; NN en jobs hoja de fuente |
| `job_type` | `ENRICH_CVES/ENRICH_SOURCE_CVES/SYNC_SOURCE/RECONCILE/RETRY_BATCH` |
| `trigger` | `IMPORT/SCHEDULER/MANUAL/RECOVERY/RETRY` |
| `state` | `PENDING/CLAIMED/RUNNING/RETRY_WAIT/COMPLETED/PARTIAL/FAILED/CANCELLED` |
| `priority`, `available_at`, `created_at` | claim ordenado |
| `attempt_no`, `max_immediate_attempts`, `next_retry_at` | retry finito |
| `claimed_by`, `claimed_at`, `lease_expires_at`, `heartbeat_at` | lease recuperable |
| `scope_sha256`, `request_fingerprint` | idempotencia |
| `execution_id`, `last_error_id`, `checkpoint` | relación y reanudación |
| `cancel_requested_at`, `completed_at`, `version_no` | lifecycle |

Checks exigen que `ENRICH_CVES` sea padre sin fuente y que
`ENRICH_SOURCE_CVES/SYNC_SOURCE` tengan una sola fuente. Una importación crea
un padre propio y tres hijos; un comando manual de una fuente puede crear
directamente un job hoja. Unique `(parent_job_id, source_config_id, job_type)`
evita dos hijos equivalentes dentro del mismo padre. Unique parcial
`(source_config_id, job_type, scope_sha256)` para `SYNC_SOURCE` activo evita dos
descargas simultáneas, pero no comparte padres tenant ni sus contadores.

Claim mediante transacción corta,
`FOR UPDATE SKIP LOCKED`, actualización de lease y commit antes de red. Un
índice parcial `(available_at, priority DESC, id)` sobre estados ejecutables y
otro `(lease_expires_at, id)` sobre claims vencidos son obligatorios.

La exclusión mutua por fuente usa una fila activa única por `source_config_id`
y `job_type=SYNC_SOURCE`; no se mantiene advisory lock durante I/O. El lease
vencido permite recuperación. Heartbeat extiende lease con versión esperada.
Workers nunca mantienen transacción abierta durante descarga/parsing completo.

### 9.1.1 `ops.intelligence_job_targets`

Un hash de scope no basta para progreso o diagnóstico. Cada job hoja conserva
una fila por CVE solicitado: `job_id`, `cve_identifier_id`, `state`
(`PENDING/LOCAL_HIT/ACQUIRING/PUBLISHED/NOT_FOUND/NOT_APPLICABLE/FAILED`),
`reason_code`, `last_execution_id`, `last_error_id`, fechas y `version_no`.
`cve_identifier_id` referencia el identificador CVE exacto ya existente en
`knowledge.vulnerability_identifiers`; el target es alcance operativo, no un
hecho enriquecido. Unique `(job_id, cve_identifier_id)`; índices por job/estado
y CVE/fecha.

Desde la migración siguiente, `cve_profiles.cve_identifier_id` resuelve el
perfil uno a uno. Los facts de NVD, CVSS, EPSS, KEV, CWE y CPE continúan
anclados exclusivamente a `cve_profile_id`; esta corrección no cambia esa
decisión.

Los targets se insertan idempotentemente antes de ejecutar y su conjunto debe
producir `scope_sha256`. Los contadores del padre se derivan de sus hijos, no se
actualizan desde el navegador. El detalle por CVE se conserva al menos durante
la ventana técnica de 90 días; después puede compactarse a manifest de scope,
hash, contadores y errores permanentes mediante una política todavía medible.
Nunca se usa `acquisition_states` current como sustituto del resultado histórico
de un job concreto.

```mermaid
flowchart TD
    I[Importación o Actualizar todos] --> P[Padre ENRICH_CVES]
    P --> N[Hijo NVD/CVE]
    P --> E[Hijo EPSS]
    P --> K[Hijo KEV]
```

```mermaid
stateDiagram-v2
    [*] --> PENDING
    PENDING --> CLAIMED: claim
    CLAIMED --> RUNNING: ejecución creada
    RUNNING --> COMPLETED
    RUNNING --> PARTIAL
    RUNNING --> RETRY_WAIT: fallo recuperable
    RETRY_WAIT --> PENDING: vence backoff
    RUNNING --> FAILED: intentos agotados
    PENDING --> CANCELLED
    CLAIMED --> PENDING: lease vencido
    PARTIAL --> PENDING: retry de lote
```

```mermaid
flowchart TD
    T[Tick horario o comando] --> D{Fuente vencida?}
    D -- no --> Z[0 llamadas externas]
    D -- sí --> J[Insert/obtener job idempotente]
    J --> C[Claim breve + lease]
    C --> E[Ejecución y lotes]
    E --> X{Fallo?}
    X -- no --> P[Publicación transaccional]
    X -- recuperable --> R[Checkpoint + RETRY_WAIT]
    X -- final --> F[FAILED/PARTIAL + diagnóstico]
    R --> C
    C --> L{Lease vencido?}
    L -- sí --> REC[RECOVERY desde checkpoint]
    REC --> E
```

### 9.2 Publicación e idempotencia

Cada lote se adquiere y valida fuera de la transacción de publicación. La
publicación abre una transacción breve que:

1. bloquea/valida lote y perfil CVE con versión esperada;
2. inserta revisiones por claves semánticas/hash, referenciando source record,
   manifest, ejecución y lote;
3. actualiza tablas current y selección;
4. crea el recibo append-only `intelligence_publications` y sus contadores;
5. avanza checkpoint y commit.

Repetir artifact/parser/reglas no crea facts ni publicación duplicada. Parser o
reglas distintos crean una ejecución/revisión distinta. Un checkpoint apunta a
unidades ya comprometidas, nunca a bytes parcialmente publicados. Cancelación
se observa entre lotes; no revierte publicaciones confirmadas.

```mermaid
flowchart LR
    IMP[Importación tenant] --> REF[Finding reference]
    REF --> REG[Registro CVE global controlado]
    REG --> JOB[Job durable]
    JOB --> RUN[Ejecución]
    RUN --> BAT[Lotes + checkpoints]
    BAT --> ART[Artifact/manifest]
    ART --> VAL[Validar/normalizar]
    VAL --> PUB[Publicación atómica]
    PUB --> K[knowledge]
    K --> UI[Lectura PostgreSQL]
```

### 9.3 Proceso `tivm-intelligence-worker`

La cola tiene un consumidor explícito: un proceso desplegable independiente de
Uvicorn llamado conceptualmente `tivm-intelligence-worker`. Puede usar el mismo
paquete Python, pero tiene comando, lifecycle, salud y credencial PostgreSQL
propios. Sus responsabilidades son:

1. reclamar jobs y lotes con transacciones cortas;
2. mantener heartbeat/lease y recuperar trabajo vencido;
3. resolver credenciales solo en memoria;
4. descargar por streaming, validar, normalizar y publicar;
5. actualizar targets, contadores, errores y eventos sanitizados;
6. ejecutar el tick del scheduler bajo liderazgo breve;
7. reanudar checkpoints idempotentes después de reinicio.

`ops.intelligence_worker_nodes` conserva `worker_instance_id`, versión de
aplicación, versión de contratos soportada, inicio, último heartbeat, job
actual opcional, estado `STARTING/READY/DEGRADED/STOPPING` y detalle seguro.
Una fila expirada no se interpreta como worker sano. La API de salud solo lee
este estado; no ejecuta trabajo.

El liderazgo del tick usa `pg_try_advisory_xact_lock` únicamente durante la
transacción breve que evalúa `next_due_at` y encola. Nunca mantiene advisory
lock durante red o parsing. La ejecución manual no requiere ser líder.

Cuando se despliega este proceso se crea el rol `tivm_core_worker` separado con
DML mínimo. No comparte la credencial del migrator, no es propietario y no
tiene `BYPASSRLS`. Uvicorn puede encolar comandos autorizados, pero no descargar,
parsear ni publicar en segundo plano.

## 10. Seguridad, roles y tenancy

### 10.1 Roles PostgreSQL

- **CONFIRMADO:** `tivm_core_migrator` es propietario DDL y
  `tivm_core_app` no es propietario ni BYPASSRLS.
- **PROPUESTO:** `tivm_core_worker`, sin login compartido, membresías de roles,
  propiedad ni BYPASSRLS. Solo DML necesario en tablas globales de
  Inteligencia y ejecución de interfaces controladas.
- `tivm_core_app`: `SELECT` de proyecciones globales autorizadas; ninguna
  escritura directa de hechos oficiales. Registro de CVE, enqueue, sync manual
  y retry pasan por comandos transaccionales controlados.
- `tivm_core_migrator`: DDL y mantenimiento; no se usa en runtime.
- `PUBLIC`: sin privilegios. Funciones con privilegios fijan `search_path`,
  validan sesión/capability y revocan ejecución pública.

### 10.2 Registro inmediato de CVE

Se propone una interfaz de aplicación controlada e idempotente que recibe la
colección de CVE exactos normalizados de un Finding, origen, correlation ID y
fingerprint; crea/reutiliza `vulnerabilities`, `vulnerability_identifiers` y un
perfil `INDEXED` por CVE, además del padre de importación, sus tres hijos y el
bridge tenant en una transacción. No acepta título, fechas ni autoridad
inventados.
El servicio de publicación la invoca después de persistir el Finding, sin
esperar red. Concurrencia se resuelve por unique global del identificador.

### 10.3 Multi-tenant y single-tenant

```mermaid
flowchart TB
    K[knowledge global\nsin tenant_id]
    C[Catálogo CVE]
    B[Servicio de proyección]
    F[finding + RLS]
    A[asset + RLS]
    D[detection + RLS]
    T[Contexto tenant autorizado]
    K --> C
    K --> B
    T --> B
    F --> B
    A --> B
    D --> B
```

En `multi_tenant`, solo Administrador de plataforma con capability global
administra catálogos; administradores tenant no reciben esa capability. La
proyección usa contexto tenant por transacción, FKs tenant y RLS existentes;
IDs globales no conceden acceso a Finding/Asset/Observation.

En `single_tenant`, el administrador de instalación recibe la misma capability
global por asignación explícita. No se compara el nombre del rol.

El despliegue declara obligatoriamente la configuración no secreta
`TIVM_DEPLOYMENT_MODE`, con valores cerrados `MULTI_TENANT` o `SINGLE_TENANT`.
No se infiere por cantidad de tenants, usuarios o nombres de rol. El schema y
las tablas globales son idénticos en ambos modos; solo cambia la política de
asignación de capability global. Un valor inválido o ausente en producción
impide iniciar las funciones administrativas de Inteligencia.

Cambiar el modo exige una reconciliación explícita, transaccional y auditada de
las asignaciones globales antes de habilitar Administración. Nunca concede
capabilities automáticamente a administradores tenant existentes.

Protección IDOR: rutas tenant vuelven a resolver sesión/capability y devuelven
404 para recursos fuera de alcance. La exposición se consulta en lote por
`finding_references.vulnerability_id`, nunca aceptando `tenant_id` del body.

### 10.4 Auditoría global

Extender `iam.platform_audit_events` con eventos de habilitar/deshabilitar
fuente, sync manual, retry, reanudación, cambio de configuración, validación de
credencial y purga de bytes. `details` solo guarda IDs, razón y resultado
sanitizado. Se debe añadir protección append-only real; hoy la tabla se describe
como ledger pero no tiene el trigger que sí existe en otros ledgers.

## 11. Administración y métricas de capacidad

### 11.1 `ops.intelligence_catalog_metrics`

Snapshot periódico, no materialized view: categoría contable, fuente/catalogo,
measured_at, PostgreSQL heap/index/TOAST, artifact bytes físicos deduplicados,
conteos de CVE/EPSS/KEV, última/próxima ejecución, pendientes/fallidos y versión
de medición. Categorías cerradas iniciales: `CVE_NVD`, `EPSS`, `KEV`,
`SHARED_INFRASTRUCTURE`, `ARTIFACTS` y `PHYSICAL_TOTAL`. Unique
`(accounting_category, catalog_code, measured_at)`; índice current por categoría
y catálogo.

Un job de métricas de baja frecuencia (inicialmente después de sync y una vez
diaria) usa `pg_total_relation_size` y el índice de manifests. La pantalla lee
el último snapshot; “Actualizar ahora” no ejecuta consultas de tamaño en cada
request. Un refresh administrativo explícito puede encolar medición. El total
de artifacts suma hashes únicos con bytes `PRESENT`, evitando doble conteo.

Forma propuesta: `id uuid` PK, `accounting_category varchar(32)` NN,
`catalog_code varchar(64)` NULL para totales compartidos, `measured_at
timestamptz` NN; bytes heap/index/TOAST/PostgreSQL/artifact/total como `bigint`
NN no negativos; conteos `bigint` NN default 0; últimas/próximas ejecuciones y
jobs fallidos/pendientes; `measurement_version smallint` NN. Unique
`(accounting_category, catalog_code, measured_at)` e índices por categoría y
catálogo descendente.
Append-only; retención definitiva pendiente, pero siempre se conserva al menos
la serie necesaria para observar crecimiento y explicar alertas.

Las relaciones e índices compartidos se contabilizan solo en
`SHARED_INFRASTRUCTURE`; no se reparten otra vez entre NVD, EPSS y KEV. Los
artifacts cuentan cada blob `PRESENT` una sola vez por SHA-256 en `ARTIFACTS`.
`PHYSICAL_TOTAL` se calcula desde objetos físicos únicos y no sumando tarjetas
que puedan superponerse. La pantalla puede mostrar “NVD/CVE 150 MiB”, “EPSS 80
MiB”, “KEV 3 MiB”, “Infraestructura compartida 25 MiB”, “Artifacts 390 MiB” y
“Total físico 648 MiB”, siempre con fecha de medición.

Guardrails observables: 25.000 CVE, 100 % enriquecidos, 177,15 MiB PostgreSQL
inferidos por benchmark; 700 MiB alerta y 1 GiB revisión, nunca límite.
Artifacts NVD 90 días dominan la proyección aproximada de 645 MiB. No se elimina
información por alerta.

## 12. Índices y rendimiento

| Índice | Consulta | Selectividad/costo | Inicio |
| --- | --- | --- | --- |
| Unique CVE existente | CVE exacto/registro concurrente | Muy alta; ya existe | Obligatorio/reutilizado |
| `cve_profiles(coverage_status,cve_identifier_id)` | filtro/listado | Estado bajo + CVE estable | Obligatorio |
| descripción por CVE/idioma | detalle | Alta por CVE | Obligatorio |
| `cvss_metrics(base_score,cve_profile_id)` | rango/severidad | Media; benchmark aceptable | Obligatorio |
| CVSS por CVE/autoridad/versión | detalle/selección | Alta | Obligatorio |
| CWE `(cwe_code,cve_profile_id)` | filtro CWE | Media | Obligatorio |
| EPSS current `(score,cve_profile_id)` | rango EPSS | Media | Obligatorio |
| EPSS history `(cve_profile_id,effective_date DESC)` | serie 90 días | Alta | Obligatorio |
| KEV current/CVE | filtro y badge | Alta | Obligatorio |
| adquisición `(source,status,last_checked)` | refresh/diagnóstico | Media | Obligatorio |
| `valid_until` parcial current | detectar vencidos | Temporal | Obligatorio si planner lo usa; validar |
| CPE por CVE/revisión | detalle JSONB | Alta | Obligatorio |
| GIN CPE | búsqueda interna | Alto espacio/WAL; sin consulta aprobada | Diferido |
| texto de descripciones | búsqueda lingüística | Benchmark usó scan a 10k | Pendiente tras idioma/25k |
| job ejecutable parcial | claim | Alta por estado/tiempo | Obligatorio |
| lease vencido parcial | recovery | Alta | Obligatorio |
| job targets `(job_id,state,cve_identifier_id)` | progreso y diagnóstico | Alta por job | Obligatorio |
| worker nodes `(last_heartbeat_at,id)` | salud del consumidor | Alta | Obligatorio |
| execution correlation unique | seguimiento | Muy alta | Obligatorio |
| ejecución fuente/fecha | historial | Alta | Obligatorio |
| Finding `(tenant_id,vulnerability_id,finding_id)` | exposición de uno o varios CVE | Ya existe | Reutilizado |

No se proponen particiones, materialized views, Elasticsearch ni índices
duplicados. Medir `EXPLAIN (ANALYZE, BUFFERS)`, uso real, WAL y
`pg_total_relation_size` antes de añadir índices diferidos.

## 13. Interfaces físicas conceptuales

Los nombres de ruta son ilustrativos, no contratos HTTP aprobados.

| Operación | Capability conceptual | Respuesta/seguridad |
| --- | --- | --- |
| Listar Catálogo | lectura global | Cursor keyset CVE, límite 1–100, filtros, cobertura/adquisición/frescura calculada |
| Detalle CVE | lectura global | Todas las revisiones autorizadas; 404 estable; sin llamadas externas |
| Exposición tenant | lectura exposición/evidencia | Contexto tenant + RLS; conteos/lotes, accionables e informativos separados |
| Progreso importación | imports.read | Importación e Inteligencia separadas; bridge tenant, contadores persistidos |
| Ejecuciones/detalle | administración global | Cursor fecha+ID; error seguro/correlation; artifacts según capability |
| Sync manual | sincronización global | CSRF + correlation ID + receipt; `202 Accepted`, no espera fuente |
| Sync NVD/CVE | sincronización global | Job hoja NVD; alcance puntual/feed según estrategia y frescura |
| Sync EPSS | sincronización global | Job hoja del dataset FIRST; independiente de NVD/KEV |
| Sync KEV | sincronización global | Job hoja del catálogo CISA; independiente de NVD/EPSS |
| Sync todos | sincronización global | Job padre y tres hijos; resultados/progreso separados |
| Retry/reanudar | sincronización global | expected version/checkpoint; conflicto 409 si ejecución activa |
| Métricas | administración global | último snapshot medido y fecha, nunca constantes |

Pydantic debe ser estricto (`extra=forbid`). Errores: 400/422 entrada, 401 sesión,
403 capability, 404 no visible, 409 versión/exclusión, 413 límite, 429 acción
administrativa limitada, 503 persistencia. El error incluye código sanitizado y
correlation ID, nunca stack/secretos. Inicialmente `Cache-Control: no-store`
para todas las respuestas autenticadas, consistente con Core v2; una política
de caché privada futura necesita revisión de autorización/frescura.

## 14. Compatibilidad, backfill y despliegue

1. Crear estructuras sin cambiar lectura/escritura actual.
2. Sembrar fuentes/contratos oficiales con IDs deterministas y validar drift.
3. Detectar referencias CVE existentes con el normalizador actual; nunca inferir
   CVE desde título o texto libre.
4. Por cada CVE exacto, crear/reutilizar identidad e identificador mediante
   unique; completar `finding_references.vulnerability_id` solo si inequívoco.
   Un Finding con varios CVE conserva todos los enlaces y no elige uno primario.
5. Crear un perfil `INDEXED` por CVE y jobs/targets pendientes idempotentes; no
   ejecutar red dentro del backfill/migración.
6. Publicar endpoints de lectura local cuando backfill estructural concilie.
7. Activar worker/scheduler después, con fuentes deshabilitadas hasta validar
   configuración y permisos.

Findings sin CVE y advisories quedan intactos. Informativos conservan severidad
NULL. Observations y CVSS scanner no se reescriben. Imports ya publicados no se
reabren. Durante despliegue, el catálogo puede mostrar `INDEXED`/
`PENDING_ENRICHMENT`; la publicación operativa sigue funcionando.

El backfill registra total, encontrados, creados, enlazados, ambiguos y errores.
Una segunda ejecución produce cero identidades/enlaces/jobs nuevos. Ambiguos
quedan sin enlace y con diagnóstico; no se fusionan vulnerabilidades.

Downgrade: cada revisión estructural elimina solo objetos vacíos. Si existen
datos de Inteligencia, debe rechazar explícitamente el downgrade porque las
versiones anteriores no pueden representar procedencia, estados ni jobs. Nunca
usar `CASCADE` ni borrar knowledge/Findings para retroceder.

## 15. Secuencia futura de migraciones

No se crea `0030` en este encargo. División mínima recomendada:

| Orden futuro | Alcance | Dependencia/rollback |
| --- | --- | --- |
| 1 | Fuente global, manifests, ejecución, errores, lotes, cola padre/hijo, targets y worker nodes; ampliar source kind; ACL/worker | Desde `0029`; downgrade solo vacío; no habilitar scheduler |
| 2 | Perfil por CVE, consistencia identificador-identidad, source records, adquisición, descripciones, CVSS, CWE, referencias, CPE y selección | Requiere ejecución/procedencia; downgrade vacío |
| 3 | EPSS current/history y KEV revisions/entries; constraints temporales | Requiere fuentes/artifacts y knowledge; downgrade vacío |
| 4 | Capabilities globales, asignación de plataforma, auditoría ampliada, bridge tenant y RLS | Requiere P-INT-001 y `TIVM_DEPLOYMENT_MODE`; rollback rechaza asignaciones/eventos |
| 5 | Backfill idempotente y validaciones `NOT VALID`→`VALID`; creación de padres/hijos/targets sin red | Data migration separada; downgrade rechaza datos incompatibles |

Separar reduce locks, permite revisar seguridad antes de exponer operaciones y
evita mezclar backfill con creación de 20+ tablas. Cada migración debe verificar
head/rol, fijar owner, revocar `PUBLIC`, otorgar mínimo, nombrar constraints,
usar `RESTRICT`, validar drift y probar upgrade/downgrade en PostgreSQL
disposable.

## 16. Diagramas de detalle

### 16.1 Estados coordinados de job, ejecución y lote

```mermaid
flowchart TB
    J1[Job PENDING] --> J2[Job RUNNING]
    J2 --> E1[Ejecución RUNNING]
    E1 --> B1[Lote ACQUIRING]
    B1 --> B2[VALIDATING]
    B2 --> B3[NORMALIZING]
    B3 --> B4[PUBLISHING]
    B4 --> B5[COMPLETED]
    B1 --> BR[RETRY_WAIT]
    B2 --> BR
    B3 --> BF[FAILED]
    BR --> B1
    B5 --> E2{¿Todos los lotes?}
    E2 -- sí --> EC[COMPLETED]
    E2 -- fallos finales --> EP[PARTIAL/FAILED]
    EC --> JC[Job COMPLETED]
    EP --> JF[Job PARTIAL/FAILED]
```

### 16.2 Recuperación

```mermaid
sequenceDiagram
    participant W1 as Worker original
    participant DB as PostgreSQL
    participant W2 as Worker recovery
    W1->>DB: claim + lease + checkpoint N
    W1-xDB: reinicio antes del siguiente heartbeat
    W2->>DB: detecta lease vencido
    W2->>DB: claim RECOVERY con version_no
    W2->>DB: verifica publicación hasta N
    W2->>DB: reanuda N+1 idempotente
    W2->>DB: commit y finaliza
```

## 17. Observabilidad y retención

El correlation ID raíz une
`importación → request tenant → job padre → jobs por fuente → targets CVE →
ejecución → lote → artifact → publicación → error`; cada nodo conserva además
su correlation ID propio. El resumen de ejecución, errores estructurados, manifests,
publicaciones y checkpoints se conservan permanentemente. Eventos/logs técnicos
detallados tienen `retention_until` inicial de 90 días y purga por job auditado;
la purga registra rango, conteo, ejecutor y correlation ID.

La pantalla del analista obtiene CVE únicos totales, locales, pendientes,
consultados, enriquecidos, sin cambios, fallidos, retry, fase y tiempo. Además
muestra progreso independiente de NVD/CVE, EPSS y KEV y el total de CVE que ya
tienen completas las adquisiciones obligatorias. Un hijo puede indicar
`COMPLETED (LOCAL_HIT)` mientras otro continúa descargando o falla; el padre no
oculta esa diferencia. El Administrador de plataforma obtiene lotes, artifacts,
checkpoints y diagnóstico técnico sanitizado. Cerrar el navegador no modifica
ninguna fila de job.

La expectativa de 10–20 minutos para unos 2.500 CVE se muestra como estimación
operacional pendiente de prueba end-to-end; no se guarda como SLA ni se usa para
forzar ETA.

## 18. Pruebas futuras

Sin ejecutarlas ahora, la implementación deberá cubrir:

1. Alembic desde base y desde `20260824_0029`, `upgrade head`, check y downgrades
   vacíos/no representables.
2. Constraints, UUID, cronología, immutabilidad, optimistic locking y ACL.
3. Registro concurrente del mismo CVE, backfill y replay idempotentes.
4. Cobertura/adquisición/frescura independientes, incluido reloj que vuelve
   `STALE` sin update.
5. CVE publicado/reservado/rechazado/retirado/desconocido y ausencias legítimas
   sin retry infinito.
6. CVSS todas las versiones/autoridades, selección explicable y scanner no
   sobrescrito.
7. Finding con cero, uno y varios CVE: una sola publicación, todos los enlaces,
   inteligencia/errores por CVE y ausencia de consolidación indebida.
8. CPE JSONB: esquema, hash canónico, profundidad/tamaño, replay y ausencia de
   GIN inicial.
9. EPSS current/historial 90 días, elegibilidad activa→inactiva y compactación
   auditable.
10. KEV same-hash sin revisión, changed-hash atómico y ausencia no equivalente a
   no explotación.
11. Versionado de NVD, CVSS, EPSS, KEV, CWE y CPE: fuente+hash+procesamiento,
    replay exacto y exposición de fecha/versión en API.
12. Manual NVD, EPSS y KEV separados; “todos” padre/hijos; importación solicita
    todos pero reutiliza datos vigentes y no duplica descargas.
13. Cola: doble worker, `SKIP LOCKED`, exclusión por fuente, lease, heartbeat,
    backoff, intentos agotados, cancelación y recovery.
14. Fallo entre artifact/normalización/publicación y reanudación exacta desde
    checkpoint sin duplicados.
15. Worker independiente de Uvicorn, salud expirada, scheduler con liderazgo
    breve y rol PostgreSQL mínimo.
16. RLS/IDOR entre dos tenants, administrador tenant sin acceso global,
    plataforma en multi/single por capability.
17. Configuración explícita de deployment mode, valor inválido y reconciliación
    auditada al cambiar de modo.
18. Sanitización de todas las categorías de error y búsqueda automatizada de
    secretos/headers/query strings en API, DB y logs.
19. Keyset pagination estable, filtros y detalle multi-CVE sin N+1;
    EXPLAIN/BUFFERS y
    budget de consultas.
20. Blob unique por SHA-256, conflicto de tamaño como incidente y métricas por
    categoría sin doble contabilización.
21. Reejecución benchmark 1.000/10.000, end-to-end ~2.500 y prueba 25.000 antes
    de producción, incluyendo WAL, memoria, red degradada y distribución real.

## 19. Evaluación P-INT-001 a P-INT-009

| Pendiente | Evidencia Core v2 | Recomendación mínima | Ventaja | Riesgo / ¿bloquea? |
| --- | --- | --- | --- | --- |
| P-INT-001 capabilities | Scope único `TENANT`; plataforma por `platform_role`; deployment mode ya definido explícitamente | Añadir scope `GLOBAL` y asignación explícita a principal de plataforma; códigos separados read/provenance/sync/source/exposure; reconciliar al cambiar modo | Cumple contrato sin nombre rígido ni inferencia por tenants | Cambia IAM y funciones de drift; bloquea APIs admin, no schema knowledge |
| P-INT-002 idioma | `vulnerabilities` no conserva idioma; búsqueda usa título | Guardar todos los tags, no traducir; selección determinista por locale solicitada y fallback pendiente | No pierde fuente | Política de fallback afecta UI/search; no bloquea ingestión |
| P-INT-003 CVE especiales | Solo `ACTIVE/WITHDRAWN` en identidad/identificador | Raw por fuente + normalización versionada de cinco estados; ausencias explícitas completan | Evita retry infinito | Equivalencias requieren fixtures oficiales; bloquea parser/publicación final |
| P-INT-004 archivo/purga | Artifact tenant tiene `retention_until`; borrado físico existe | Manifest permanente, bytes por clase contractual y purga auditada | Procedencia sobrevive | Backend de archivo definitivo desconocido; no bloquea schema |
| P-INT-005 límites | Upload actual 10 MiB; benchmark máximo 24,28 MiB comprimido | Políticas por fuente; 100 MiB comprimidos global, expansión/profundidad/timeout acotados | Operable y SSRF-safe | Valores exactos requieren pruebas de red; bloquea habilitar conectores |
| P-INT-006 EPSS | No existe temporalidad productiva; benchmark 77,23 MiB al 25 % | Preservar 90 días al pasar inactivo; compactar solo con evento y regla aprobada | Simple y auditable | Crecimiento real desconocido; no bloquea primera versión |
| P-INT-007 secretos | Settings/SecretStr y `.env`; no secret manager | `credential_ref` externo, valor solo en memoria y `credential_status` derivado por validación, nunca booleano editable | Compatible sin dependencia y evita drift visual | Rotación/multiinstancia pendientes; bloquea conectores autenticados |
| P-INT-008 JSONB | Benchmark favorece JSONB; GIN costoso; sin consulta interna aprobada | Solo B-tree por CVE/revisión | Menor storage/WAL | Consulta CPE interna requerirá migración/benchmark; no bloquea |
| P-INT-009 logs | `safe_error_code` y eventos, sin política general | Resumen permanente + técnicos 90 días + purga auditada | Cumple contrato mínimo | Volumen/acceso/archivo definitivos pendientes; no bloquea con guardrail |

Ningún pendiente queda declarado aprobado aquí. P-INT-001, P-INT-003 y
P-INT-005 bloquean respectivamente administración, publicación semántica final
y conectores productivos. Los demás permiten avanzar a revisión de modelos con
supuestos explícitos.

## 20. Alternativas descartadas

- Catálogo CVE/NVD mundial completo y catálogo CPE mundial.
- CPE relacional en fase 1: más almacenamiento/WAL y recuperación más lenta en
  el benchmark.
- GIN general de CPE sin consulta demostrada.
- Particionar EPSS al volumen previsto.
- Materialized views o motor de búsqueda externo para 25.000 CVE.
- Celery, Redis, Kafka, RabbitMQ o Kubernetes sin necesidad aprobada.
- `BackgroundTasks`/memoria como cola durable.
- Tenant ficticio o `tenant_id` nullable para inteligencia global.
- Scanner copiado o presentado como CVSS oficial.
- Guardar secretos, URLs libres o contenido externo ejecutable.
- Una única migración monolítica con backfill y activación de workers.

## 21. Criterios de revisión antes de implementar

El diseño puede pasar a modelos/migraciones solo cuando se aprueben:

1. nombres y división de tablas;
2. perfil por CVE y consistencia con identidad/identificador sin cardinalidad
   uno a uno artificial;
3. proyección de Findings con varios CVE y presentación de EPSS/KEV por CVE;
4. jobs padre/hijo, targets normalizados y comandos manuales separados;
5. contrato de versión fuente+hash+procesamiento para NVD, EPSS y KEV;
6. extensión IAM de capability global y asignación multi/single tenant;
7. equivalencias de estados CVE especiales;
8. límites iniciales por NVD/EPSS/KEV y semántica de `valid_until`;
9. rol/operación de `tivm_core_worker`, salud y frontera tenant-aware;
10. `TIVM_DEPLOYMENT_MODE` y reconciliación segura de asignaciones;
11. storage global privado, SHA-256 único y referencia de secretos;
12. contabilidad física por categorías sin doble conteo;
13. catálogo de errores, transiciones y máximo de retries inmediatos;
14. secuencia de migraciones y reglas de downgrade;
15. plan de pruebas disposable y repetición del benchmark.

Hasta esa aprobación no se crea `0030`, no se ejecuta backfill y no se habilita
ningún conector.
