# Diseño físico — Fundamento universal de Importaciones

| Campo | Valor |
| --- | --- |
| Versión | `0.3` |
| Fecha | `2026-08-30` |
| Estado | `APROBADO PARA IMPLEMENTACIÓN` |
| Proyecto | `TIVM Core v2` |
| Migración conceptual | `20260829_0032` |
| `down_revision` | `20260828_0031` |

## 1. Propósito, autoridad y veredicto

Este documento traduce a un diseño físico revisable el contrato normativo
[`universal-ingestion-contract.md`](universal-ingestion-contract.md), mantiene
la frontera de reglas definida en
[`import-classification-learning.md`](import-classification-learning.md) y usa
la infraestructura de autorización global descrita en
[`platform-global-authorization.md`](platform-global-authorization.md).

La revisión `20260829_0032` materializará el fundamento universal, identidades
versionadas y Snapshot V2. No implementará reglas universales, resolver, drift,
Machine Learning ni adaptadores. Snapshot V1 y todos los imports anteriores
permanecen bajo su contrato actual, sin backfill ni reinterpretación.

**Veredicto: GO para implementar físicamente `0032` conforme a este diseño.**
La representación canónica, identity V2, multi-CVE, timestamps, Snapshot V2,
RLS/ACL, upgrade y downgrade quedan cerrados. Las mediciones de rendimiento y
locks en PostgreSQL disposable son criterios de aceptación, no decisiones
arquitectónicas pendientes.

## 2. Estado inspeccionado

### 2.1 Baseline confirmado

La inspección se realizó sobre `main`, commit
`ea5a23e7973b29c99b4f5b09b395c6ec71c87e5b`, sin cambios fuera de este
documento untracked y con un único head Alembic `20260828_0031`.

Hashes normativos de entrada:

| Documento | SHA-256 |
| --- | --- |
| `universal-ingestion-contract.md` | `98470777ce79eb048784b46a669f6cd192866e4874ec9f014827bc51ba6c2c32` |
| `import-classification-learning.md` | `429eb9aaa9d122d736a0319ba88d62916e53585277e1387f71d85c7619557dd1` |
| `platform-global-authorization.md` | `2c08291ddff84b7dcc93f94fd34a362f1f3b04f2c77222365bc4fd27c2f1f2fa` |
| Este diseño físico 0.1 de entrada | `0eb0a9f63eb9deb71c50fd4a6e60226c341a407dcd5a3328174791045f042f6e` |

No se encontró una contradicción normativa. La incompatibilidad conocida del
manifest Persistent Pentest está expresamente diferida y no se intenta resolver
en `0032`.

### 2.2 Inventario físico vigente

- `ingestion.staging_records` guarda locator y hash raw inmutables, payload
  `NormalizedRecordV1/V2`, fingerprints, resolución y disposición; tiene RLS
  forzada, FK tenant-aware e identidad `(tenant, batch, record_sequence)`.
- `ingestion.staging_issues` es append-only, tenant-aware y admite fases hasta
  `RECONCILE`; su fase `CLASSIFY` ya sirve para issues de proyección.
- `ingestion.technical_snapshots` es Snapshot V1: fija artifact, parser,
  mapping, normalización, staging e issues. No almacena el contrato universal.
- `ingestion.historical_comparisons` y sus records dependen de Snapshot V1 y
  usan identidades históricas que en algunos caminos incorporan
  `finding_type`.
- `detection.observations` es append-only, tenant-aware y usa UUIDv7. Su
  unicidad de replay vigente usa occurrence ID o `source_record_fingerprint`.
- `finding.findings` usa `deduplication_version` 2, 3 y 4 según el camino, y un
  índice que incluye `finding_type`; `finding.finding_references` agrega
  Finding–Knowledge. Ese namespace legacy no está disponible para identity V2.
- `asset.asset_identifiers` usa `varchar` con check, no enum PostgreSQL, y
  admite `SOURCE_ASSET_ID`, `HOSTNAME`, `FQDN` e `IP_ADDRESS`.
- `source.source_systems`, `source.source_contracts` y source instances ya
  aportan procedencia, contrato y namespace tenant.
- `20260828_0031` ya materializa `imports.classification_rules.manage`, pero
  `0032` no consume esa capability.

### 2.3 Matriz requisito–brecha–cambio

| Requisito normativo | Objeto actual | Brecha | Cambio físico propuesto | Compatibilidad |
| --- | --- | --- | --- | --- |
| Envelope universal inmutable | `staging_records.normalized_payload` | Es contrato histórico y mutable en workflow | Nueva `ingestion.staging_canonical_observations` 1:1 | No toca payloads V1/V2 |
| Cinco estados | Enum Python histórico distinto | No representa `INVALID`/`NOT_APPLICABLE` | Checks textuales V1 en envelope y proyecciones | Adapters actuales siguen V1 |
| Authority registry | Catálogo source, no authority semántica | Falta allowlist global | Descriptores globales con lifecycle terminal controlado | Sin authorities tenant |
| Retiro de catálogo | Sin objetos universales | Descriptor histórico y uso efectivo deben separarse | Lifecycle terminal + receipts/events | Snapshot histórico intacto |
| Source contract opt-in | No existe binding V2 | Payload no puede elegir manifest | Binding global + batch contract tenant | Contratos actuales siguen V1 |
| Identidad de definición | Plugin/source IDs dispersos | Falta identidad global versionada | Hash tipado en canonical row | Sin backfill |
| Exposición universal | Port/protocol/service parciales | Faltan estados, URL y TLS | Estados y valores tipados en canonical row | Observations V1 intactas |
| Fecha sin zona | `timestamptz` y validador timezone-aware | Inventaría UTC | Tabla hija `source_timestamps` | Solo V2 |
| Finding identity sin clasificación | Índice legacy incluye `finding_type`; versiones 2–4 ya usadas | Clasificación fragmenta identidad y hay colisión de versiones | Scheme `UNIVERSAL_FINDING` + versión 2 + índice parcial | Coexiste sin reutilizar `deduplication_version` |
| Replay separado | Validation fingerprint reutilizado | Hash con varias finalidades | Columnas y dominios distintos | V1 no cambia |
| Source asset identity | Identificadores observados sin hash contractual | Fórmula Qualys incompleta | Identity V1 version/hash y selectors de manifest | No es Asset UUID |
| Multi-CVE por Observation | `finding_references` agregado | No atribuye fuente | `detection.observation_references` | Finding–Knowledge se conserva |
| Asset IDs universales | Cuatro tipos, scope débil | Faltan DNS/NetBIOS/namespace/version | Extensión de check y columnas nullable | Sin reescritura/backfill |
| Snapshot V2 | Snapshot V1 | No puede fijar envelope universal | Nueva tabla Snapshot V2 | V1 byte-for-byte |
| Membresía Snapshot V2 | Lista propuesta en bytea | Límite 1 MiB no escala | Tablas hijas + cadena hash versionada | Sin máximo histórico supuesto |
| Canonicalización concurrente | Sin barrier V2 | Snapshot podría omitir commit tardío | Advisory SHARED/EXCLUSIVE + OPEN/SEALED | V1 no cambia |
| Comparación V2 | FK obligatoria a Snapshot V1 | No selecciona V2 | Columnas V2 nullable y check XOR | Filas existentes siguen V1 |
| Publicación V2 | Provenance V1 | No referencia Snapshot V2 | Columnas V2 nullable y check por versión | UUID históricos intactos |

## 3. Decisiones estructurales

### 3.1 Representación elegida

Se adopta una combinación de envelope canónico completo y proyecciones
tipadas. El envelope se persiste como bytes JSON UTF-8 canónicos en
`bytea`, no como JSONB:

- `canonical_envelope_bytes` es la única representación autoritativa;
- `canonical_envelope_sha256` es una columna generated stored con
  `pg_catalog.sha256(canonical_envelope_bytes)`;
- las columnas tipadas son proyecciones para constraints, FKs, índices y
  reconciliación;
- el helper Python puro y versionado produce bytes y proyecciones desde el
  mismo objeto inmutable;
- la aplicación no puede insertar payload, hash y columnas por caminos
  independientes;
- PostgreSQL no reimplementa canonicalización ni serializa JSON de otra forma.

No se reutiliza `normalized_payload`, no se modifica su manifest y no se
convierte una fila histórica. `bytea` permite TOAST, conserva los bytes exactos
y evita que una representación JSONB distinta contradiga el hash. El límite
del envelope es 1 MiB; evidencia superior al límite inline se externaliza y el
envelope conserva referencia, hash y flags, sin truncamiento.

### 3.2 Ubicación y atomicidad

El envelope vive en una tabla 1:1 separada de `staging_records`. Así se evita
ensanchar la tabla de workflow, se preserva la evidencia histórica y solo los
imports que optan expresamente por V2 crean filas nuevas.

La canonicalización inserta en una sola transacción:

1. canonical observation;
2. asset identifiers observados;
3. source timestamps;
4. issues canónicos;
5. resultado de clasificación `NOT_EVALUATED` de `0032`.

Las tablas canónicas y de clasificación son append-only. Snapshot V2 se
finaliza después de fijarlas. La resolución de asset y Finding identity ocurre
después del snapshot, en una tabla 1:1 separada que admite exactamente una
transición `PENDING → MATERIALIZED`; tras ella no se actualiza y entonces puede
comenzar la comparación histórica.

Canonicalización y finalización comparten la barrera advisory
`TIVM/CANONICAL_BATCH_BARRIER/V1`. Canonicalización toma la variante
transaction-level `SHARED`; finalización toma `EXCLUSIVE`. La key `bigint` es
`hashtextextended(domain || ':' || tenant_uuid || ':' || batch_uuid, 0)`. Una
colisión solo sobre-serializa batches y no debilita integridad. El orden común
es barrera, batch contract, import batch, staging rows por `record_sequence` y
objetos hijos.

```mermaid
erDiagram
    IMPORT_BATCH ||--o{ STAGING_RECORD : contains
    STAGING_RECORD ||--o| STAGING_CANONICAL_OBSERVATION : opts_into_v2
    STAGING_CANONICAL_OBSERVATION ||--|{ CANONICAL_ASSET_IDENTIFIER : preserves
    STAGING_CANONICAL_OBSERVATION ||--o{ SOURCE_TIMESTAMP : preserves
    STAGING_CANONICAL_OBSERVATION ||--|| CLASSIFICATION_MATERIALIZATION : fixes_result
    IMPORT_BATCH ||--o| TECHNICAL_SNAPSHOT_V2 : finalizes_once
    IMPORT_BATCH ||--o| IMPORT_BATCH_UNIVERSAL_CONTRACT : binds_v2
    SOURCE_CONTRACT ||--o| SOURCE_CONTRACT_UNIVERSAL_BINDING : enables_v2
    UNIVERSAL_SOURCE_MANIFEST ||--o{ SOURCE_CONTRACT_UNIVERSAL_BINDING : authorizes
    TECHNICAL_SNAPSHOT_V2 ||--|{ SNAPSHOT_V2_RECORD_MEMBER : records
    TECHNICAL_SNAPSHOT_V2 ||--o{ SNAPSHOT_V2_ISSUE_MEMBER : issues
    TECHNICAL_SNAPSHOT_V2 ||--o{ UNIVERSAL_RESOLUTION : permits_resolution
    TECHNICAL_SNAPSHOT_V2 ||--o{ OBSERVATION : publishes_under
    OBSERVATION ||--o{ OBSERVATION_REFERENCE : attributes
    FINDING ||--o{ FINDING_REFERENCE : aggregates
    VULNERABILITY ||--o{ OBSERVATION_REFERENCE : may_match
    VULNERABILITY ||--o{ FINDING_REFERENCE : may_match
```

### 3.3 Protocolo concurrente del conjunto canónico

`insert_canonical_observation_v1` se permite solo cuando:

- existe `import_batch_universal_contracts` en `OPEN`;
- el batch está `VALIDATING`;
- binding, manifest y authority siguen efectivos;
- staging pertenece al batch, está `VALID` o `INVALID` terminal y todavía no
  tiene canonical row;
- `expected_record_count` no se excede.

Su orden de locks es: advisory barrier SHARED, batch contract `FOR KEY SHARE`,
import batch `FOR KEY SHARE`, staging row `FOR UPDATE`, canonical/classification
children. Dos filas distintas pueden canonicalizar concurrentemente porque
comparten la barrera; la misma fila se serializa por row lock y PK. Replay con
bytes idénticos retorna la fila; bytes distintos producen conflict.

`finalize_technical_snapshot_v2` toma la misma barrier EXCLUSIVE, espera todas
las canonicalizaciones activas, bloquea batch contract e import batch
`FOR UPDATE` y cambia `OPEN → SEALED` con expected version. Antes de construir
membresía exige:

1. batch en `VALIDATED`;
2. staging count = parser total = `expected_record_count`;
3. cero staging rows con `validation_state=PENDING`;
4. exactamente una canonical row por staging row, incluso para
   `NOT_PROCESSABLE`;
5. exactamente una classification materialization por canonical row;
6. mismo manifest/binding en todo el batch;
7. `NOT_EVALUATED` en cada materialización de `0032`.

Un batch V2 no puede mezclar filas V1: si una fila no permite ni siquiera
construir un envelope con estados inválidos explícitos, el batch no puede
finalizar Snapshot V2 y sigue/falla bajo su workflow de error; no se omite. Una
row canónica `NOT_PROCESSABLE` sí pertenece al snapshot y a sus conteos, pero no
se publica.

Una vez `SEALED`, canonicalización se rechaza antes de insertar. El sellado,
members, raíces y transición Snapshot `BUILDING → FINALIZED` comparten una
transacción; cualquier fallo o rollback restaura `OPEN` y elimina members/
snapshot no confirmados. Retry exacto tras commit devuelve el Snapshot
FINALIZED; payload distinto conflictúa. Por la barrera EXCLUSIVE y el estado
SEALED es imposible finalizar un snapshot y confirmar después una canonical
row omitida.

## 4. Catálogos globales: lifecycle, registry, manifests y bindings

### 4.1 `ingestion.definition_authority_registry`

Tabla global, sin `tenant_id`, owner `tivm_core_migrator`, descriptor inmutable
con lifecycle terminal controlado y sin RLS. No revela actividad tenant.

| Columna | Tipo | Null/default | Regla |
| --- | --- | --- | --- |
| `authority_key` | `varchar(64)` | no null | PK parte 1; `^[A-Z][A-Z0-9_]{0,63}$` |
| `registry_version` | `smallint` | no null | PK parte 2; `>=1` |
| `definition_kind` | `varchar(64)` | no null | clave cerrada uppercase |
| `id_normalizer_key` | `varchar(128)` | no null | helper allowlisted |
| `id_normalizer_version` | `smallint` | no null | `>=1` |
| `uniqueness_guarantee` | `varchar(64)` | no null | `GLOBAL_STABLE_CATALOG` en V1 |
| `compatibility_key` | `varchar(128)` | no null | clave versionada |
| `descriptor_sha256` | `bytea` | no null | exactamente 32 bytes |
| `status` | `varchar(16)` | no null | `ACTIVE` o `RETIRED` |
| `version_no` | `bigint` | `1` | optimistic locking; `>=1` |
| `created_at` | `timestamptz` | `clock_timestamp()` | auditoría de migración |
| `created_by_revision` | `varchar(32)` | no null | revisión que insertó la fila |
| `retired_at` | `timestamptz` | nullable | obligatorio en `RETIRED` |
| `retire_reason` | `varchar(1000)` | nullable | obligatorio en `RETIRED` |
| `retire_correlation_id` | `uuid` | nullable | obligatorio en `RETIRED` |

PK: `(authority_key, registry_version)`. No existe un puntero “current”; cada
manifest fija una versión exacta. Los campos descriptivos son inmutables. La
única mutación permitida es `ACTIVE → RETIRED`, terminal, con
`version_no=version_no+1` y los tres campos de retiro materializados.

### 4.2 `ingestion.universal_source_manifests`

| Columna | Tipo | Null/default | Regla |
| --- | --- | --- | --- |
| `manifest_key` | `varchar(128)` | no null | PK parte 1, uppercase |
| `manifest_version` | `smallint` | no null | PK parte 2; `>=1` |
| `source_tool_key` | `varchar(64)` | no null | herramienta técnica |
| `source_contract_family` | `varchar(128)` | no null | familia exacta |
| `source_contract_version` | `integer` | no null | `>=1` |
| `authority_key` | `varchar(64)` | no null | FK registry |
| `authority_registry_version` | `smallint` | no null | FK registry |
| `definition_kind` | `varchar(64)` | no null | debe coincidir con registry |
| `parser_key` | `varchar(128)` | no null | allowlist |
| `parser_version` | `varchar(64)` | no null | exacta |
| `mapping_key` | `varchar(128)` | no null | allowlist |
| `mapping_version` | `integer` | no null | `>=1` |
| `mapping_descriptor_sha256` | `bytea` | no null | 32 bytes |
| `canonical_schema_version` | `smallint` | no null | `1` en `0032` |
| `raw_record_hash_version` | `smallint` | no null | `1`; algoritmo SHA-256 de unidad lógica |
| `validation_fingerprint_version` | `smallint` | no null | `>=1` |
| `source_record_fingerprint_version` | `smallint` | nullable | par con descriptor aplicable |
| `source_asset_identity_version` | `smallint` | no null | `1` |
| `source_asset_selector_sha256` | `bytea` | no null | descriptor exacto de selectores |
| `occurrence_strategy` | `varchar(24)` | no null | `STRONG_ID` o `FINGERPRINT` |
| `occurrence_identity_version` | `smallint` | nullable | par con occurrence ID fuerte |
| `occurrence_fingerprint_version` | `smallint` | nullable | fallback contractual |
| `definition_identity_version` | `smallint` | no null | `1` |
| `exposure_identity_version` | `smallint` | no null | `1` |
| `finding_identity_version` | `smallint` | no null | `2` |
| `descriptor_sha256` | `bytea` | no null | 32 bytes del manifest completo |
| `compatibility_sha256` | `bytea` | no null | 32 bytes de versiones compatibles |
| `status` | `varchar(16)` | no null | `APPROVED` o `RETIRED` |
| `version_no` | `bigint` | `1` | optimistic locking; `>=1` |
| `created_at` | `timestamptz` | `clock_timestamp()` | auditoría |
| `created_by_revision` | `varchar(32)` | no null | revisión seed |
| `retired_at` | `timestamptz` | nullable | obligatorio en `RETIRED` |
| `retire_reason` | `varchar(1000)` | nullable | obligatorio en `RETIRED` |
| `retire_correlation_id` | `uuid` | nullable | obligatorio en `RETIRED` |

PK: `(manifest_key, manifest_version)`. FK compuesta a registry con
`ON DELETE RESTRICT`. Unique sobre `(source_tool_key, source_contract_family,
source_contract_version, manifest_version)`. Un trigger de lifecycle rechaza
DELETE y cualquier UPDATE distinto de `APPROVED → RETIRED` con incremento
unitario de versión. Descriptor, authority, tool, contrato, hashes y versiones
son inmutables.

El check de occurrence exige exactamente una política: `STRONG_ID` lleva solo
`occurrence_identity_version`; `FINGERPRINT` lleva solo
`occurrence_fingerprint_version`. Nunca admite ambos o ninguno.

`0032` inserta únicamente `QUALYS_QID_CATALOG` registry V1 y el descriptor
`QUALYS_SCAN_REPORT_CSV_V1` aprobado documentalmente. El seed declara el
manifest, pero no habilita un adapter ni crea un source instance. No se crean
entries Tenable, Greenbone o Persistent Pentest. Para estos, optar a V2 devuelve
`UNSUPPORTED_SOURCE_CONTRACT` hasta una revisión posterior con manifest exacto.

El descriptor completo vive en código versionado futuro; la base conserva su
clave y SHA-256. La activación V2 exige coincidencia exacta entre descriptor de
código, seed y source contract. Un payload tenant no elige authority.

### 4.3 Estado efectivo y auditoría de retiro

Se elige lifecycle controlado, no una nueva versión que deje utilizable a la
anterior. El estado efectivo de un manifest es:

```text
EFFECTIVE_APPROVED :=
  manifest.status = APPROVED
  AND authority.status = ACTIVE
  AND binding.status = ENABLED
```

Una authority `RETIRED` vuelve inmediatamente no utilizable todo manifest que
la referencia, aunque la fila manifest conserve `APPROVED`. Un manifest
`RETIRED` solo se retira a sí mismo. Ninguna transición inversa existe.

Dos funciones `SECURITY DEFINER`, ejecutables exclusivamente por
`tivm_core_migrator`, implementan `retire_definition_authority` y
`retire_universal_source_manifest`. No se concede EXECUTE a la aplicación ni
se añade capability en `0032`. El actor es `SYSTEM`, con
`system_authority=DEPLOYMENT_MIGRATOR`; correlation ID, reason y request
fingerprint son obligatorios. Cada comando:

1. toma advisory lock global del objeto y `FOR UPDATE` de su fila;
2. valida expected `version_no` y estado de origen;
3. acepta replay solo con correlation y fingerprint idénticos;
4. actualiza exclusivamente estado/version/campos de retiro;
5. inserta receipt y evento en la misma transacción.

Se crean las tablas globales append-only
`ingestion.universal_catalog_command_receipts` y
`ingestion.universal_catalog_events`. Receipts usa PK `correlation_id`, command
type, request fingerprint/version, object kind/key/version, result y timestamp.
Events usa UUIDv7, sequence por correlation, estado anterior/nuevo, actor
SYSTEM, reason y timestamp. UPDATE/DELETE se rechazan.

Las funciones de inicialización, canonicalización y finalización V2 vuelven a
evaluar `EFFECTIVE_APPROVED`; un retiro impide iniciar un batch y detiene todo
batch V2 todavía no finalizado. Snapshot V2 `FINALIZED`, canonical rows y
Observations históricas conservan el descriptor y siguen legibles: el retiro
no las actualiza, no cambia hashes y no invalida replay histórico.

El uso toma advisory locks SHARED de catálogo en orden authority, manifest,
binding; retire/disable toma EXCLUSIVE del objeto correspondiente. Estado y
expected version se leen después del lock. Así el commit de retiro es el punto
de linearización: una operación que ya tenía shared lock termina antes del
retiro; ninguna operación nueva puede pasar después. Un batch abierto puede
conservar evidencia ya escrita, pero su siguiente canonicalización o
finalización falla si el catálogo ya fue retirado.

Retiros concurrentes se serializan por objeto. Expected version stale falla;
correlation exacta hace replay; correlation reutilizada con otro payload
produce conflicto. El downgrade exige cero receipts/eventos de catálogo y
seeds exactamente en estado/version inicial, además de las demás
precondiciones.

### 4.4 `source.source_contract_universal_bindings`

Esta tabla global materializa la única forma de optar a V2. No se agregan
bindings desde payload tenant.

| Columna | Tipo | Null/default | Regla |
| --- | --- | --- | --- |
| `id` | `uuid` | `uuidv7()` | PK |
| `source_contract_id` | `uuid` | no null | FK a `source_contracts` |
| `binding_version` | `smallint` | no null | `>=1`, versión dentro del contrato |
| `manifest_key` | `varchar(128)` | no null | FK manifest |
| `manifest_version` | `smallint` | no null | FK manifest |
| `source_contract_family` | `varchar(128)` | no null | debe igualar manifest/contract |
| `source_contract_version` | `integer` | no null | debe igualar manifest/contract |
| `source_contract_descriptor_sha256` | `bytea` | no null | igual al descriptor físico source |
| `binding_descriptor_sha256` | `bytea` | no null | 32 bytes del binding exacto |
| `status` | `varchar(16)` | `ENABLED` | `ENABLED` o `DISABLED` |
| `version_no` | `bigint` | `1` | optimistic locking |
| `created_at`, `created_by_revision` | timestamp/texto | no null | auditoría |
| `disabled_at`, `disable_reason`, `disable_correlation_id` | timestamp/texto/uuid | nullable | shape terminal |

FK source contract y FK manifest usan `ON DELETE RESTRICT`; unique
`(source_contract_id,binding_version)` conserva historia y el índice parcial
`uq_source_contract_univ_enabled` en `source_contract_id WHERE status='ENABLED'`
impide dos manifests efectivos para el mismo contrato.
Unique `(id,source_contract_id,manifest_key,manifest_version,
binding_descriptor_sha256)` permite que el batch contract use una FK compuesta
y no combine proyecciones de bindings distintos.
Los campos descriptivos son inmutables y la única transición es
`ENABLED → DISABLED`, por el mismo protocolo migrator-only, receipt/evento y
optimistic lock del catálogo. Binding efectivo exige además manifest y
authority efectivos.

Crear una versión de binding solo se permite al migrator dentro de una revisión
Alembic revisada, después de crear/validar el source contract y descriptor. La
aplicación no posee INSERT/UPDATE ni función de creación de bindings.

`0032` crea la tabla vacía. El manifest Qualys puede existir como descriptor
aprobado, pero no existe binding ni adapter Qualys. Tenable, Greenbone,
Persistent Pentest y contratos genéricos no reciben binding y continúan V1.

### 4.5 `ingestion.import_batch_universal_contracts`

Tabla tenant 1:1 que fija la elección física de un batch nuevo:

| Columna | Tipo | Regla |
| --- | --- | --- |
| `tenant_id`, `batch_id` | `uuid` | PK/FK batch `RESTRICT` |
| `binding_id` | `uuid` | FK binding exacto |
| `source_contract_id` | `uuid` | igual al batch y al binding |
| `manifest_key`, `manifest_version` | texto/smallint | FK redundante verificable al binding |
| `binding_descriptor_sha256` | `bytea` | debe coincidir con binding |
| `expected_record_count` | `integer` | 1..10,000,000 |
| `canonical_set_state` | `varchar(16)` | `OPEN` o `SEALED` |
| `version_no` | `bigint` | 1; sube al sellar |
| `created_at`, `sealed_at` | `timestamptz` | shape por estado |

La fila solo se crea por función controlada después de un parser run completo,
cuando `source_contract_id` del batch tiene un binding `EFFECTIVE_APPROVED`, el
descriptor coincide y `expected_record_count` coincide con parser/staging. El
caller no suministra manifest ni authority: la función los resuelve desde
`batch.source_contract_id`. Manifest desconocido, retirado, disabled o
incompatible devuelve `UNSUPPORTED_SOURCE_CONTRACT` y no crea la fila.

La FK compuesta `(binding_id,source_contract_id,manifest_key,
manifest_version,binding_descriptor_sha256)` referencia la unique del binding;
otra FK `(tenant_id,batch_id)` fija el batch. Todas usan `RESTRICT`.

Canonical rows referencian `(tenant_id,batch_id)` y deben repetir manifest
key/version del batch contract; constraints triggers validan igualdad. El
downgrade detecta dependencias mediante `EXISTS` sobre bindings, batch
contracts, canonical rows, snapshots y FKs; nunca consulta “adapters o código”.

## 5. Canonical observation en staging

### 5.1 `ingestion.staging_canonical_observations`

| Columna | Tipo | Null/default | Constraint/uso |
| --- | --- | --- | --- |
| `tenant_id` | `uuid` | no null | PK/FK tenant |
| `staging_record_id` | `uuid` | no null | PK compartida con staging |
| `batch_id` | `uuid` | no null | scope y FK compuesta |
| `schema_version` | `smallint` | no null | `=1` |
| `manifest_key` | `varchar(128)` | no null | FK manifest |
| `manifest_version` | `smallint` | no null | FK manifest |
| `canonicalization_key` | `varchar(128)` | no null | `CANONICAL_SECURITY_OBSERVATION` |
| `canonicalization_version` | `smallint` | no null | `=1` |
| `canonical_envelope_bytes` | `bytea` | no null | 1..1,048,576 bytes |
| `canonical_envelope_sha256` | `bytea` | generated stored | `sha256(canonical_envelope_bytes)` |
| `assessment_type` | `varchar(32)` | no null | cuatro valores normativos |
| `source_instance_id` | `uuid` | no null | FK tenant/source y scope de replay |
| `source_namespace` | `varchar(128)` | no null | igual a source instance |
| `definition_authority_key` | `varchar(64)` | no null | proyección/FK registry |
| `authority_registry_version` | `smallint` | no null | proyección/FK registry |
| `definition_kind` | `varchar(64)` | no null | proyección |
| `normalized_source_definition_id` | `varchar(512)` | nullable | solo basis `STABLE_ID` |
| `definition_identity_basis` | `varchar(16)` | no null | `STABLE_ID` o `UNAVAILABLE` en `0032` |
| `definition_identity_version` | `smallint` | nullable | `1` con hash |
| `definition_identity_sha256` | `bytea` | nullable | 32 bytes con identidad |
| `exposure_identity_version` | `smallint` | no null | `1` |
| `exposure_identity_sha256` | `bytea` | no null | 32 bytes |
| `source_asset_identity_version` | `smallint` | nullable | `1` en row procesable |
| `source_asset_identity_sha256` | `bytea` | nullable | 32 bytes en row procesable |
| `occurrence_strategy` | `varchar(24)` | no null | `STRONG_ID` o `FINGERPRINT` |
| `source_occurrence_identity_version` | `smallint` | nullable | par con hash fuerte |
| `source_occurrence_identity_sha256` | `bytea` | nullable | occurrence ID fuerte |
| `source_occurrence_fingerprint_version` | `smallint` | nullable | par con fallback |
| `source_occurrence_fingerprint_sha256` | `bytea` | nullable | replay fallback |
| `source_record_fingerprint_version` | `smallint` | nullable | finalidad source-record, no replay V2 |
| `source_record_fingerprint_sha256` | `bytea` | nullable | hash distinto |
| `validation_fingerprint_version` | `smallint` | no null | `>=1` |
| `validation_fingerprint_sha256` | `bytea` | no null | decisión de validación |
| `semantic_fingerprint_version` | `smallint` | nullable | reservado; null en `0032` |
| `semantic_fingerprint_sha256` | `bytea` | nullable | reservado; null en `0032` |
| `processability_state` | `varchar(24)` | no null | `PROCESSABLE`/`NOT_PROCESSABLE` |
| `classification_projection_state` | `varchar(24)` | no null | `EVALUABLE`/`NOT_EVALUABLE` |
| `created_at` | `timestamptz` | `clock_timestamp()` | inmutable |

PK `(tenant_id, staging_record_id)`. FK
`(tenant_id, staging_record_id, batch_id)` a la unique vigente de
`staging_records`, FK tenant-aware a source instance y FKs exactas a manifest y registry, todas
`ON DELETE RESTRICT`.

Checks adicionales:

- todos los hashes presentes tienen 32 bytes y cada hash opcional forma par
  exacto con su versión;
- `STABLE_ID` exige source definition ID, version 1 y definition hash;
- `UNAVAILABLE` exige los tres anteriores nulos y fuerza
  `NOT_PROCESSABLE` cuando la identidad sea obligatoria;
- `semantic_fingerprint_* IS NULL` en `0032`; el caso sin ID estable queda
  conservado pero no recibe una identidad inventada;
- source occurrence ID fuerte y fingerprint fallback son mutuamente
  excluyentes para replay; toda row `PROCESSABLE` materializa exactamente el
  par requerido por `occurrence_strategy` y el otro queda null;
- una row `PROCESSABLE` exige source asset identity V1; si no puede construirse
  o falta la estrategia de replay requerida, queda `NOT_PROCESSABLE`;
- `INVALID` nunca entra en un hash de identidad;
- `canonical_envelope_sha256` no se acepta como input;
- `batch_id` y tenant coinciden con staging.
- source instance/namespace coinciden exactamente con el batch y la source
  instance autorizada por el manifest.

Índices:

- `ix_stg_canon_batch_sequence` en `(tenant_id, batch_id,
  staging_record_id)`;
- `ix_stg_canon_definition_identity` en `(tenant_id,
  definition_identity_version, definition_identity_sha256)` donde no sea null;
- `ix_stg_canon_occurrence_identity` en `(tenant_id,
  source_occurrence_identity_version, source_occurrence_identity_sha256)`;
- `ix_stg_canon_occurrence_fingerprint` equivalente para fallback;
- `ix_stg_canon_processability` en `(tenant_id, batch_id,
  processability_state)`.

La tabla usa trigger append-only para UPDATE/DELETE. Su tamaño variable se
absorbe mediante TOAST; no se crean índices sobre los bytes.

### 5.2 Estados de presencia

Cada `FieldValue` del envelope serializa siempre `state` y solo serializa
`value` cuando corresponde. El orden y bytes están definidos por el helper.

| Estado | Valor | Identidad/proyección |
| --- | --- | --- |
| `ABSENT` | prohibido | token de estado distinto |
| `EMPTY` | prohibido; raw opcional queda en custodia | token distinto |
| `PRESENT` | obligatorio y tipado | token + valor normalizado |
| `INVALID` | raw solo en evidencia | nunca entra en identidad; issue |
| `NOT_APPLICABLE` | prohibido | token distinto; solo manifest allowlisted |

Un `INVALID` obligatorio produce `NOT_PROCESSABLE`. Si solo afecta la
clasificación opcional, conserva la canonical observation,
`classification_projection_state=NOT_EVALUABLE`, crea issue tenant y se
abstiene. Nunca se colapsan estados.

### 5.3 Proyección de exposición

La misma tabla incluye estas columnas tipadas, todas proyecciones inmutables
del envelope:

| Campo | Estado | Valor PRESENT | Límite/check |
| --- | --- | --- | --- |
| port | `port_state varchar(16)` | `port_value integer` | 0..65535 |
| protocolo | `transport_protocol_state` | `transport_protocol_value varchar(32)` | lowercase allowlisted |
| servicio | `application_service_state` | `application_service_value varchar(128)` | NFKC/trim |
| URL | `url_state` | `url_value varchar(4096)` | URL estructurada, normalizador versionado |
| seguridad transporte | `transport_security_state` | campos siguientes | objeto cerrado |
| indicador fuente | `transport_indicator_state` | `transport_indicator_value varchar(128)` | sin coerción |
| TLS habilitado | `tls_enabled_state` | `tls_enabled_value boolean` | explícito |
| protocolo TLS | `tls_protocol_state` | `tls_protocol_value varchar(32)` | explícito |
| versión TLS | `tls_version_state` | `tls_version_value varchar(32)` | explícito |

Cada par state/value cumple: value no null solo para `PRESENT`; `INVALID` no se
admite en la proyección de identidad. Un host-level con port/protocol
`ABSENT` o `EMPTY` sigue siendo procesable.

### 5.4 Identificadores observados

`ingestion.canonical_observation_asset_identifiers`:

| Columna | Tipo | Regla |
| --- | --- | --- |
| `tenant_id`, `staging_record_id` | `uuid` | FK canonical, `RESTRICT` |
| `identifier_sequence` | `smallint` | 1..64, PK parte |
| `identifier_type` | `varchar(32)` | tipos universales cerrados |
| `identifier_namespace` | `varchar(128)` nullable | obligatorio para `OTHER`/source ID |
| `presence_state` | `varchar(16)` | los cinco estados |
| `raw_value` | `varchar(2048)` nullable | custodia segura acotada |
| `normalized_value` | `varchar(2048)` nullable | solo `PRESENT` |
| `normalizer_key` | `varchar(128)` nullable | con valor normalizado |
| `normalizer_version` | `smallint` nullable | `>=1` |
| `identity_strength` | `varchar(16)` | `STRONG`, `CONTEXTUAL`, `WEAK` |

PK `(tenant_id, staging_record_id, identifier_sequence)`. Unique por
`(tenant_id, staging_record_id, identifier_type,
identifier_namespace, normalized_value) NULLS NOT DISTINCT` para valores
PRESENT; no usa sentinel para namespace.
Un constraint trigger diferible, ejecutado al commit, exige al menos un
identificador `PRESENT` válido para una canonical observation `PROCESSABLE`.
La tabla es append-only, RLS forzada y sin DML directo de aplicación.

## 6. Identidades y domain separation

Todos los enteros se codifican unsigned big-endian con longitud fija; textos
son UTF-8 NFKC precedidos por longitud de 4 bytes; estados usan tokens ASCII
cerrados; colecciones se ordenan por su clave normalizada. Cada fórmula usa
bytes `0x00` entre domain separator e identity version. No se concatena texto
ambiguo.

### 6.1 Definition identity V1

Con ID estable:

```text
SHA-256(
  "TIVM/DEFINITION_IDENTITY" || 0x00 || uint16(1)
  || lp_utf8(definition_authority_key)
  || lp_utf8(normalized_source_definition_id)
)
```

Sin ID estable, la fórmula normativa futura es:

```text
SHA-256(
  "TIVM/DEFINITION_IDENTITY" || 0x00 || uint16(1)
  || lp_utf8(definition_authority_key)
  || lp_utf8(definition_kind)
  || uint16(semantic_fingerprint_version)
  || semantic_fingerprint
)
```

`0032` no calcula semantic fingerprint; por tanto materializa basis
`UNAVAILABLE`, hash null e issue. No publica un Finding V2 sin definition
identity. Una migración posterior podrá admitir basis `SEMANTIC` relajando el
check, sin actualizar filas existentes.

### 6.2 Exposure identity V1

```text
SHA-256(
  "TIVM/EXPOSURE_IDENTITY" || 0x00 || uint16(1)
  || field(port) || field(transport_protocol)
  || field(application_service) || field(url)
  || field(tls_enabled) || field(tls_protocol) || field(tls_version)
)
```

`field` incluye siempre el estado; incluye valor solo para `PRESENT`.
`source_indicator` se conserva, pero no participa porque no es una semántica
universal normalizada. `INVALID` impide construir la identidad; no se convierte
en `ABSENT`.

### 6.3 Source asset identity V1

`source_asset_identity_v1` identifica el conjunto de identificadores de activo
que el manifest declara participante en replay. No es el UUID de Asset ni
autoriza merge automático.

```text
SHA-256(
  "TIVM/SOURCE_ASSET_IDENTITY" || 0x00 || uint16(1)
  || uint16(selector_count)
  || for selector in manifest_order:
       lp_utf8(identifier_type)
       || presence_token
       || uint16(present_value_count)
       || for value in sorted_present_values:
            namespace_presence_token
            || optional_lp_utf8(namespace)
            || lp_utf8(normalizer_key)
            || uint16(normalizer_version)
            || lp_utf8(normalized_value)
)
```

El manifest fija selectores, orden de tipos, namespace permitido, normalizador,
cardinalidad mínima/máxima y si `ABSENT`, `EMPTY` o `NOT_APPLICABLE` son
admisibles. Dentro de cada selector, valores `PRESENT` se deduplican y ordenan
por bytes de namespace, normalizer key/version y valor normalizado. El estado
forma parte de los bytes; `INVALID` nunca entra. Si un selector participante es
inválido, excede cardinalidad o no satisface su mínimo, no se construye hash y
la observación es `NOT_PROCESSABLE`.
`namespace_presence_token` distingue ausencia de namespace de un namespace
presente; un namespace presente vacío es inválido. No se usa string sentinel.

`identity_strength` no entra en los bytes porque es política de resolución, no
identidad. El helper verifica que la strength materializada coincida con el
manifest. Identificadores `WEAK` o `CONTEXTUAL` pueden preservarse y participar
si el manifest lo declara, pero nunca crean por sí solos un merge de Asset.

Qualys V1 fija exactamente un selector requerido `IP_ADDRESS`, namespace
ausente, normalizador `IP_CANONICAL_V1`, cardinalidad 1..16 y orden binario de
dirección IP normalizada. Si existieran varias IP en una observación lógica,
todas se deduplican y ordenan. `FQDN`, `DNS_NAME` y `NETBIOS` se conservan en el
envelope para resolución/auditoría, pero no participan en
`source_asset_identity_v1` Qualys. IP ausente, vacía o inválida impide el
occurrence fingerprint y produce `NOT_PROCESSABLE`.

`IP_ADDRESS` tiene fortaleza predeterminada `CONTEXTUAL`. Su participación en
`source_asset_identity_v1` y, para Qualys V1, en el occurrence fingerprint
permite reconocer replay y `REOBSERVED` dentro del scope contractual. No la
convierte en identidad fuerte y permanente de Asset: una IP coincidente entre
observaciones no provoca merge cross-asset. La resolución puede usarla como
evidencia contextual junto con otros identificadores y el historial.

El par autoritativo `source_asset_identity_version/sha256` vive en
`staging_canonical_observations`, forma parte del envelope y del record member
de Snapshot V2. Excluye artifact, nombre de archivo, batch, import, fila,
locator, clasificación y severidad; dividir o renombrar el archivo no lo
cambia.

### 6.4 Finding identity V2

```text
SHA-256(
  "TIVM/FINDING_IDENTITY" || 0x00 || uint16(2)
  || definition_identity_v1
  || exposure_identity_v1
)
```

El scope relacional es `(tenant_id, resolved_asset_id)`, por lo que tenant y
asset UUID no se repiten dentro de los bytes. No contiene `finding_type`,
clasificación, severidad, CVE, fechas, evidencia, Observation UUID, artifact,
batch, fila o locator.

### 6.5 Occurrence, replay y record

Con occurrence ID fuerte:

```text
SHA-256(
  "TIVM/SOURCE_OCCURRENCE_IDENTITY" || 0x00 || uint16(version)
  || lp_utf8(normalized_source_occurrence_id)
)
```

Su scope de unicidad es `(tenant_id, source_instance_id,
source_namespace, version, hash)`. Sin ID fuerte, la fórmula incorpora el
manifest exacto dentro de los bytes:

```text
SHA-256(
  "TIVM/SOURCE_OCCURRENCE_FINGERPRINT" || 0x00 || uint16(fingerprint_version)
  || lp_utf8(manifest_key)
  || uint16(manifest_version)
  || manifest_defined_occurrence_bytes
)
```

Para Qualys V1 sus inputs exactos son source instance/namespace, definition
identity, `source_asset_identity_v1`, estados/valores de exposición,
`last_seen_at.local_datetime` y `UNSPECIFIED`. No incluye UTC, First Detected,
Times Detected, clasificación, severidad, Results, artifact, fila o locator.

```text
qualys_occurrence_bytes_v1 =
    uuid_bytes(source_instance_id)
  || lp_utf8(source_namespace)
  || definition_identity_sha256
  || source_asset_identity_sha256
  || exposure_identity_sha256
  || presence_token(PRESENT)
  || ascii(last_seen_at.local_datetime, "YYYY-MM-DDTHH:MM:SS")
  || ascii("UNSPECIFIED")

qualys_source_occurrence_fingerprint_v1 =
SHA-256(
  "TIVM/SOURCE_OCCURRENCE_FINGERPRINT" || 0x00 || uint16(1)
  || lp_utf8("QUALYS_SCAN_REPORT_CSV_V1")
  || uint16(1)
  || qualys_occurrence_bytes_v1
)
```

Qualys V1 fija `occurrence_strategy=FINGERPRINT`. `Last Detected` es obligatorio
y tiene precisión de segundos; ausencia o parse inválido impide el hash.

Cada manifest declara exactamente `STRONG_ID` o `FINGERPRINT`, nunca ambos ni
ninguno. Toda canonical observation `PROCESSABLE` materializa exactamente el
par version/hash de esa estrategia. Fallo de normalización del occurrence ID,
versión desconocida, source asset identity ausente o ancla contractual ausente
produce `NOT_PROCESSABLE` y bloquea publicación.

Para fallback, el índice Observation es exactamente `(tenant_id,
source_instance_id, source_namespace,
source_occurrence_fingerprint_version,
source_occurrence_fingerprint_sha256)`; manifest key/version no se repiten
porque están dentro del hash. Para strong ID se usa el mismo scope con
occurrence identity version/hash. Ambos índices son partial unique y sus
predicados son mutuamente excluyentes por `occurrence_strategy`.

`source_record_fingerprint` queda reservado a una correlación contractual de
registro distinta de occurrence; no decide replay V2. `validation_fingerprint`
cubre el resultado completo de validación. `raw_record_sha256` sigue en
`staging_records`. `semantic_fingerprint` permanece null. Ningún hash se copia
para rellenar otro propósito.

Versión desconocida produce issue `IDENTITY_VERSION_UNSUPPORTED` y
`NOT_PROCESSABLE`; nunca cae a una versión anterior.

### 6.6 Materialización de clasificación previa a Snapshot

`ingestion.staging_classification_materializations` separa el estado del motor
de la observación canónica y permite que una migración posterior agregue
resultados evaluados solo para nuevos imports:

| Columna | Tipo | Regla |
| --- | --- | --- |
| `tenant_id`, `staging_record_id`, `batch_id` | `uuid` | PK/FKs tenant-aware |
| `projection_state` | `varchar(24)` | `EVALUABLE` o `NOT_EVALUABLE` |
| `evaluation_result` | `varchar(24)` | solo `NOT_EVALUATED` en `0032` |
| `result_contract_version` | `smallint` | `1` |
| `result_manifest_bytes` | `bytea` | bytes exactos, 1..65536 |
| `result_manifest_sha256` | `bytea` generated | SHA-256 de bytes |
| `created_at` | `timestamptz` | `clock_timestamp()`, inmutable |

PK `(tenant_id, staging_record_id)`, FK a canonical observation y FK
`(tenant_id, staging_record_id, batch_id)` a staging, con `RESTRICT`. La fila se
inserta en la transacción de canonicalización y es append-only. Para
`NOT_EVALUABLE`, el manifest conserva esa proyección y el issue; el
`evaluation_result` continúa siendo `NOT_EVALUATED` porque en `0032` el motor
no fue ejecutado. Snapshot V2 incluye ambas dimensiones sin confundirlas.

### 6.7 Materialización post-Snapshot de asset y Finding identity

`ingestion.staging_universal_resolutions`:

| Columna | Tipo | Regla |
| --- | --- | --- |
| `tenant_id`, `staging_record_id`, `batch_id` | `uuid` | PK/FKs tenant-aware |
| `technical_snapshot_v2_id` | `uuid` | FK al Snapshot V2 FINALIZED |
| `resolved_asset_id` | `uuid` nullable | par con estado |
| `resolution_state` | `varchar(24)` | `PENDING`, `MATCHED`, `NOT_PROCESSABLE` |
| `finding_identity_scheme` | `varchar(32)` nullable | `UNIVERSAL_FINDING` con match |
| `finding_identity_version` | `smallint` nullable | `2` con match |
| `finding_identity_sha256` | `bytea` nullable | 32 bytes con match |
| `materialization_fingerprint_version` | `smallint` nullable | `1` al finalizar |
| `materialization_fingerprint_sha256` | `bytea` nullable | contenido de resolución |
| `state` | `varchar(16)` | `PENDING` o `MATERIALIZED` |
| `version_no` | `bigint` | 1; sube a 2 al materializar |
| `created_at`, `materialized_at` | `timestamptz` | shape por estado |

Un trigger permite solo `PENDING → MATERIALIZED`, con optimistic lock
`version_no=1`; luego rechaza UPDATE/DELETE. La transición valida que el asset
sea el mismo de `staging_records`, exige Snapshot V2 FINALIZED y calcula/recibe
Finding identity desde el objeto tipado. La función toma lock `FOR UPDATE` de
batch, Snapshot, staging y asset en ese orden. Esta tabla no pertenece a los
manifests congelados: es el resultado posterior que consume la comparación
histórica.

### 6.8 Inventario de hashes y unicidad

| Finalidad | Columna autoritativa | Versión | Scope/unique definitivo | Momento | Fallback |
| --- | --- | ---: | --- | --- | --- |
| Artifact integrity | `ingestion_artifacts.sha256` | algoritmo fijo SHA-256 | tenant + artifact/execution vigente | custodia | ninguno |
| Raw logical record | `staging_records.raw_record_sha256` | manifest `raw_record_hash_version=1` | tenant/batch/sequence; no identidad | parse | ninguno |
| Envelope | `staging_canonical_observations.canonical_envelope_sha256` | canonicalization 1 | PK 1:1; no unique por contenido | canonicalización | ninguno |
| Validation | `validation_fingerprint_sha256` | columna par | no unique; auditoría | validación | ninguno |
| Definition | `definition_identity_sha256` | 1 | global semántica; lookup tenant indexado | canonicalización | semantic solo en migración futura |
| Exposure | `exposure_identity_sha256` | 1 | componente de Finding | canonicalización | ninguno; INVALID abstiene |
| Source asset | `source_asset_identity_sha256` | 1 | componente de occurrence; no merge de Asset | canonicalización | ninguno |
| Finding | `finding_identity_sha256` | scheme `UNIVERSAL_FINDING`, v2 | unique tenant+asset+scheme+version+hash | post-Snapshot | ninguno |
| Strong occurrence | `source_occurrence_identity_sha256` | manifest | unique al publicar por tenant+instance+namespace+version+hash | canonicalización | estrategia alternativa, no fallback por fila |
| Occurrence fingerprint | `source_occurrence_fingerprint_sha256` | manifest | unique al publicar por tenant+instance+namespace+version+hash; manifest dentro de bytes | canonicalización | estrategia alternativa, no fallback por fila |
| Source record | `source_record_fingerprint_sha256` | manifest | no decide replay V2 | canonicalización | null permitido |
| Semantic definition | `semantic_fingerprint_sha256` | futura | null y no indexada en `0032` | no ejecutado | identity unavailable |
| Classification materialization | `result_manifest_sha256` | 1 | PK 1:1 canonical | pre-Snapshot | ninguno |
| Snapshot V2 | `technical_snapshots_v2.snapshot_sha256` | 1 | unique tenant+batch | finalización | replay exacto |
| Evidence | envelope `evidence.evidence_sha256` | manifest | integridad, no identidad | canonicalización | artifact/ref privado |

En `detection.observations` se crean los índices parciales
`uq_obs_occ_identity_v2` y `uq_obs_occ_fingerprint_v2` con los scopes indicados.
Staging no usa uniques de occurrence porque debe poder conservar y diagnosticar
dos filas fuente duplicadas; la comparación decide replay y la publicación
impide el segundo insert.

## 7. Finding V2 y coexistencia histórica

Se agregan columnas nullable a `finding.findings`:

| Columna | Tipo | Uso |
| --- | --- | --- |
| `definition_identity_version` | `smallint` | 1 para Finding V2 |
| `definition_identity_sha256` | `bytea` | definición exacta |
| `exposure_identity_version` | `smallint` | 1 |
| `exposure_identity_sha256` | `bytea` | exposición exacta |
| `finding_identity_scheme` | `varchar(32)` | `UNIVERSAL_FINDING` para V2 |
| `finding_identity_version` | `smallint` | 2 dentro del scheme universal |
| `finding_identity_sha256` | `bytea` | hash universal de 32 bytes |

Para una identidad universal nueva el shape exacto es
`scheme='UNIVERSAL_FINDING'`, versión `2`, hash de 32 bytes y las cuatro
columnas de definición/exposición presentes; `deduplication_version` y
`deduplication_key` quedan null. Para filas legacy todos los campos nuevos son
null y el par `deduplication_*` vigente conserva versiones 2, 3 o 4. Se modifica
el check de identidad confirmada para exigir exactamente uno de ambos shapes.
No se cambia ningún UUID ni se recalcula una fila.

Se conserva `uq_findings_dedup` para identidades históricas. Se agrega:

```sql
CREATE UNIQUE INDEX uq_findings_identity_v2
ON finding.findings(
  tenant_id, asset_id, finding_identity_version, finding_identity_sha256
)
WHERE finding_identity_scheme = 'UNIVERSAL_FINDING';
```

Este índice excluye `finding_type` y no ocupa el namespace
`deduplication_version`. Ante la misma identidad V2 con otra
clasificación se reutiliza el Finding existente y se genera conflicto/revisión
de clasificación; nunca se crea otro Finding. El guard de identidad se amplía
para hacer inmutables scheme, versión, hash y las cuatro proyecciones. La clasificación sigue
fuera de identidad y `0032` no cambia su lifecycle.

## 8. Asset identifiers universales

`asset.asset_identifiers.identifier_type` es texto con check. `0032` reemplaza
el check, bajo lock corto, para admitir exactamente:

`SOURCE_ASSET_ID`, `HOSTNAME`, `FQDN`, `DNS_NAME`, `NETBIOS`, `IP_ADDRESS` y
`OTHER`.

Agrega columnas nullable, sin default y sin backfill:

- `source_instance_id uuid` con FK tenant-aware `ON DELETE RESTRICT`;
- `identifier_namespace varchar(128)`;
- `normalizer_key varchar(128)`;
- `normalizer_version smallint`;
- `identity_strength varchar(16)`.

Filas V2 exigen normalizador/version y strength. `SOURCE_ASSET_ID` y `OTHER`
exigen source instance y namespace allowlisted. Todo identifier V2 exige
`source_instance_id` no null; IP, FQDN, HOSTNAME, DNS_NAME y NETBIOS exigen
`identifier_namespace IS NULL`. Así ninguna unique V2 depende de semántica NULL
distinct. Normalizadores mínimos:

| Tipo | Normalizador | Fortaleza por defecto |
| --- | --- | --- |
| `IP_ADDRESS` | `IP_CANONICAL_V1` | `CONTEXTUAL` |
| `FQDN` | `DNS_FQDN_V1` | `CONTEXTUAL` |
| `DNS_NAME` | `DNS_NAME_V1` | `WEAK` |
| `HOSTNAME` | `HOSTNAME_V1` | `WEAK` |
| `NETBIOS` | `NETBIOS_CASEFOLD_V1` | `WEAK` |
| `SOURCE_ASSET_ID` | manifest | `STRONG` solo dentro de source instance/namespace |
| `OTHER` | manifest allowlisted | nunca `STRONG` por defecto |

Se elimina la unique constraint exacta y se reemplaza por dos índices
parciales: `uq_asset_ids_exact_legacy` reproduce sus columnas para
`normalizer_version IS NULL`; `uq_asset_ids_exact_v2` agrega source instance,
namespace y normalizer version para V2 con `NULLS NOT DISTINCT`. Del mismo
modo, el índice fuerte vigente se reemplaza por
`uq_asset_ids_strong_legacy`, con su predicado anterior más version null, y
`uq_asset_ids_strong_v2` en `(tenant_id, source_instance_id,
identifier_namespace, identifier_type, normalizer_version, normalized_value)
NULLS NOT DISTINCT`. La validación previa demuestra que los cuatro índices
pueden crearse sin colisiones. El downgrade vacío restaura la constraint y el
índice originales con sus nombres exactos.

`uq_asset_ids_exact_v2` incluye además `asset_id` y evita duplicar el mismo
identifier observado en un Asset. `uq_asset_ids_strong_v2` aplica solo a
`SOURCE_ASSET_ID` y a `OTHER` expresamente autorizado como `STRONG` por el
manifest. IP, FQDN, HOSTNAME, DNS_NAME y NETBIOS permanecen fuera del índice
strong cross-asset, no tienen unique cross-asset y nunca producen merge
automático. Los índices legacy conservan exactamente columnas y predicados
anteriores para filas `normalizer_version IS NULL`.

IP, FQDN, DNS, hostname y NetBIOS no producen merge automático. La resolución
reúne estos identificadores contextuales o débiles con el historial y exige
concordancia o revisión. Responsable, ubicación y contexto administrativo
nunca forman identidad.

## 9. Timestamps sin zona

`ingestion.canonical_observation_source_timestamps`:

| Columna | Tipo | Regla |
| --- | --- | --- |
| `tenant_id`, `staging_record_id` | `uuid` | PK/FK canonical |
| `timestamp_kind` | `varchar(24)` | `OBSERVED_AT`, `FIRST_SEEN_AT`, `LAST_SEEN_AT`, `LAST_FIXED_AT` |
| `presence_state` | `varchar(16)` | cinco estados |
| `raw_value` | `varchar(256)` nullable | preservación exacta acotada |
| `local_datetime` | `timestamp(6) without time zone` nullable | hora local |
| `zone_basis` | `varchar(24)` nullable | cuatro valores normativos |
| `zone_name` | `varchar(64)` nullable | solo explicit/contract |
| `utc_offset_seconds` | `integer` nullable | -64800..64800 |
| `instant_utc` | `timestamptz(6)` nullable | solo zona confiable |
| `precision` | `varchar(16)` nullable | `DATE`, `MINUTE`, `SECOND`, `MICROSECOND` |
| `parser_key` | `varchar(128)` nullable | con parsing |
| `parser_version` | `varchar(64)` nullable | con parsing |

PK `(tenant_id, staging_record_id, timestamp_kind)`. Para `PRESENT`, raw,
local datetime, zone basis, precision y parser son obligatorios. Para
`UNSPECIFIED`, `zone_name`, offset e `instant_utc` son null. Para zona/offset
confiable, `instant_utc` es obligatorio y debe corresponder a local+zona según
el helper versionado. `INVALID` conserva raw pero no valores parseados.

No se ordenan entre sí timestamps `UNSPECIFIED` de source instances distintos.
Comparaciones que exigen instante global devuelven `NOT_EVALUABLE`. Dentro de
un mismo manifest/source instance se permite orden local solo si el manifest
lo autoriza y fija precisión. Qualys Last Detected usa sus bytes locales y
`UNSPECIFIED` en el occurrence fingerprint; nunca se convierte a UTC.

## 10. Multi-CVE y referencias de Observation

`0032` crea `detection.observation_references`; no se difiere porque sin ella
Snapshot V2 podría afirmar múltiples CVE pero la publicación perdería la
atribución por Observation.

| Columna | Tipo | Null/default | Regla |
| --- | --- | --- | --- |
| `id` | `uuid` | `uuidv7()` | PK |
| `tenant_id` | `uuid` | no null | RLS/FK |
| `observation_id` | `uuid` | no null | FK tenant-aware |
| `reference_sequence` | `smallint` | no null | 1..64 |
| `reference_type` | `varchar(16)` | no null | `CVE` en `0032` |
| `reference_authority` | `varchar(64)` | no null | `CVE` en `0032` |
| `namespace` | `varchar(128)` | no null | `CVE` en `0032` |
| `raw_value` | `varchar(512)` | no null | fuente preservada |
| `normalized_value` | `varchar(512)` | no null | regex CVE |
| `normalizer_version` | `smallint` | no null | `1` |
| `match_status` | `varchar(16)` | no null | `MATCHED`, `UNMATCHED`, `AMBIGUOUS` |
| `vulnerability_id` | `uuid` | nullable | FK global Knowledge |
| `manifest_key` | `varchar(128)` | no null | procedencia |
| `manifest_version` | `smallint` | no null | procedencia |
| `created_at` | `timestamptz` | `clock_timestamp()` | inmutable |

FK `(tenant_id, observation_id)` a Observations, FK global a Knowledge y FK
manifest, todas `ON DELETE RESTRICT`. Uniques:

- `(tenant_id, observation_id, reference_sequence)`;
- `(tenant_id, observation_id, reference_type, reference_authority,
  namespace, normalized_value)`.

Índices por `(tenant_id, observation_id)`, por referencia normalizada y por
`vulnerability_id` cuando no sea null. La tabla es append-only, RLS/FORCE RLS
y se inserta en la misma transacción de publicación. El límite V1 es 64 CVE;
superarlo produce `NOT_PROCESSABLE`, nunca truncamiento.

Una fila fuente produce una Observation y N referencias. La evidencia no se
duplica. `finding.finding_references` continúa como agregado Finding–Knowledge;
la publicación hace upsert idempotente de ese agregado y append de atribución
Observation–CVE. Compartir CVE no fusiona Findings.

## 11. Snapshot V2

### 11.1 Tabla

`ingestion.technical_snapshots_v2` es nueva y no altera
`ingestion.technical_snapshots`.

| Columna | Tipo | Null/default | Regla |
| --- | --- | --- | --- |
| `id` | `uuid` | `uuidv7()` | PK |
| `tenant_id` | `uuid` | no null | unique `(tenant,id)` |
| `batch_id` | `uuid` | no null | un V2 por batch |
| `profile_run_id` | `uuid` | no null | FK batch |
| `parser_run_id` | `uuid` | no null | FK batch |
| `manifest_key` | `varchar(128)` | no null | FK global |
| `manifest_version` | `smallint` | no null | FK global |
| `artifact_sha256` | `bytea` | no null | 32 bytes; artifact del batch |
| `source_contract_descriptor_sha256` | `bytea` | no null | 32 bytes |
| `authority_registry_version` | `smallint` | no null | versión exacta del manifest |
| `canonical_schema_version` | `smallint` | no null | `1` |
| `canonicalization_version` | `smallint` | no null | `1` |
| `parser_descriptor_sha256` | `bytea` | no null | 32 bytes |
| `mapping_descriptor_sha256` | `bytea` | no null | 32 bytes |
| `normalizer_manifest_sha256` | `bytea` | no null | 32 bytes de normalizadores efectivos |
| `snapshot_schema_version` | `smallint` | no null | `2` |
| `membership_chain_version` | `smallint` | no null | `1` para las tres colecciones |
| `canonical_manifest_version` | `smallint` | no null | `1` |
| `canonical_manifest_bytes` | `bytea` | no null | header exacto, <=65,536 bytes |
| `canonical_manifest_sha256` | `bytea` | generated | SHA-256 de bytes |
| `canonical_membership_root_sha256` | `bytea` | no null | raíz streaming de record members |
| `classification_manifest_version` | `smallint` | no null | `1` |
| `classification_manifest_bytes` | `bytea` | no null | header exacto, <=65,536 bytes |
| `classification_manifest_sha256` | `bytea` | generated | SHA-256 de bytes |
| `classification_membership_root_sha256` | `bytea` | no null | raíz streaming de resultados |
| `issue_manifest_version` | `smallint` | no null | `1` |
| `issue_manifest_bytes` | `bytea` | no null | header exacto, <=65,536 bytes |
| `issue_manifest_sha256` | `bytea` | generated | SHA-256 de bytes |
| `issue_membership_root_sha256` | `bytea` | no null | raíz streaming de issues |
| `snapshot_manifest_version` | `smallint` | no null | `1` |
| `snapshot_manifest_bytes` | `bytea` | no null | header de hashes, <=65,536 bytes |
| `snapshot_sha256` | `bytea` | generated | SHA-256 de bytes |
| `total_records` | `integer` | no null | 1..10,000,000 |
| `canonical_records` | `integer` | no null | `<=total` |
| `processable_records` | `integer` | no null | `<=canonical` |
| `not_processable_records` | `integer` | no null | suma canonical |
| `not_evaluable_records` | `integer` | no null | `<=canonical` |
| `classification_not_evaluated_records` | `integer` | no null | `=canonical_records` en `0032` |
| `warning_count`, `error_count` | `integer` | no null | `>=0` |
| `state` | `varchar(16)` | no null | `BUILDING`, `FINALIZED` |
| `created_by_principal_id` | `uuid` | no null | FK IAM |
| `created_at` | `timestamptz` | `clock_timestamp()` | creación |
| `finalized_at` | `timestamptz` | nullable | shape por estado |
| `version_no` | `bigint` | `1` | 1 building, 2 finalized |

FKs tenant-aware a batch/profile/parser y globales a manifest/principal, todas
`RESTRICT`. Unique `(tenant_id,batch_id)` y `(tenant_id,id)`; índices tenant por
batch, parser y estado. Los tres manifest bytes son headers de tamaño acotado:
domain, chain version, algoritmo, versiones, root, conteos y compatibilidad. No
contienen una lista de records. Finding identity y asset resolution no forman
parte del snapshot porque se calculan después.
`created_at`, `finalized_at`, principal, snapshot UUID y correlation ID son
auditoría y quedan fuera de los bytes deterministas; reintentar con la misma
entrada produce el mismo `snapshot_sha256`.

### 11.2 Membresía escalable

`ingestion.technical_snapshot_v2_record_members` conserva exactamente un
miembro por staging record:

| Columna | Tipo | Regla |
| --- | --- | --- |
| `tenant_id`, `snapshot_id` | `uuid` | FK Snapshot V2 |
| `member_sequence` | `integer` | igual a `record_sequence`, 1..10,000,000 |
| `staging_record_id` | `uuid` | FK única al canonical row del batch |
| `canonical_member_bytes` | `bytea` | 1..2,048 bytes |
| `canonical_member_sha256` | `bytea` generated | SHA-256 exacto |
| `classification_member_bytes` | `bytea` | 1..2,048 bytes |
| `classification_member_sha256` | `bytea` generated | SHA-256 exacto |

PK `(tenant_id,snapshot_id,member_sequence)` y unique
`(tenant_id,snapshot_id,staging_record_id)`. Canonical member bytes incluyen
record sequence, staging UUID, envelope hash, processability, definition,
exposure, source asset y occurrence strategy/version/hash. Classification
member bytes incluyen sequence, staging UUID, projection state,
`NOT_EVALUATED`, contract version y result manifest hash.

`ingestion.technical_snapshot_v2_issue_members` conserva la membresía exacta
de issues:

| Columna | Tipo | Regla |
| --- | --- | --- |
| `tenant_id`, `snapshot_id` | `uuid` | FK Snapshot V2 |
| `issue_sequence` | `bigint` | 1..50,000,000 |
| `staging_issue_id` | `uuid` | FK/unique al issue tenant |
| `issue_member_bytes` | `bytea` | 1..4,096 bytes |
| `issue_member_sha256` | `bytea` generated | SHA-256 exacto |

Orden de issues: `record_sequence NULLS FIRST`, `occurred_at`, `issue_id` en
bytes UUID. `issue_member_bytes` incluye ID, orden, phase, severity, code,
field path, disposition effect y SHA-256 generated de safe message/details;
el contenido completo permanece en el issue append-only y se verifica contra
esos hashes. Ambas tablas son append-only, RLS/FORCE RLS y no tienen DML directo.

Cada raíz se calcula como una cadena hash versionada. No se construyen arrays,
`string_agg` ni concatenaciones proporcionales al batch:

```text
membership_chain_state_0 =
SHA-256(
  lp_utf8(domain)
  || uint16(chain_version)
  || uint64(member_count)
)

membership_chain_state_i =
SHA-256(
  membership_chain_state_(i-1)
  || uint64(member_sequence_i)
  || uint32(octet_length(member_bytes_i))
  || SHA-256(member_bytes_i)
)

membership_root_sha256 = membership_chain_state_N
```

Para V1, `chain_version=1`. Los domains son distintos:
`TIVM/SNAPSHOT_V2/CANONICAL_MEMBERS`,
`TIVM/SNAPSHOT_V2/CLASSIFICATION_MEMBERS` y
`TIVM/SNAPSHOT_V2/ISSUE_MEMBERS`. Antes de encadenar, canonical y
classification members se ordenan por `member_sequence`; issues por el orden
ya fijado `record_sequence NULLS FIRST`, `occurred_at`, `issue_id`, cuya
posición continua se materializa en `issue_sequence`. En la fórmula toda
secuencia se codifica como `uint64`, aunque `member_sequence` sea `integer`.
Cuando una colección admite cero members, `N=0` y la raíz es exactamente
`membership_chain_state_0`; canonical y classification conservan las
cardinalidades 1:1 ya aprobadas.

Cada colección exige secuencias continuas `1..member_count` y cardinalidad
exacta. PostgreSQL recalcula `SHA-256(member_bytes_i)` desde los bytes
persistidos; la columna generated debe coincidir. La cadena detecta omisión,
adición, sustitución, reordenamiento, duplicación, saltos de secuencia,
alteración de bytes, conteo incorrecto y root/header falso. La membresía y la
misma raíz pueden reconstruirse posteriormente desde las tablas hijas.

Límites V1: 10,000,000 records, 50,000,000 issues, 2,048 bytes por miembro
canonical/classification, 4,096 por issue y 65,536 por header. Superarlos falla
cerrado con `SNAPSHOT_V2_LIMIT_EXCEEDED`; nunca trunca. El helper transporta e
inserta chunks de máximo 1,000 filas y mantiene memoria de trabajo máxima de
8 MiB. Los chunks no definen la raíz, no reinician la cadena y no permiten
finalización parcial: la cadena lógica atraviesa todos los chunks dentro de la
misma transacción. PostgreSQL conserva memoria constante por iteración: estado
anterior de 32 bytes, secuencia, longitud y hash del member actual. No instala
extensiones y usa la función SHA-256 verificada por el preflight de `0032`.
Los límites son muy superiores al histórico conocido sin convertir ese
histórico en máximo. Retry reproduce members, orden y roots exactos. Downgrade
exige ambas tablas vacías.

### 11.3 Finalización

Flujo físico obligatorio:

```mermaid
flowchart LR
    A[Artifact V1 inmutable] --> B[Parse contractual]
    B --> C[Validación canónica]
    C --> D[Staging V1 más envelope V2]
    D --> E[Clasificación materializada: NOT_EVALUATED]
    E --> F[Barrera exclusiva y sellar conjunto]
    F --> G[Snapshot BUILDING y members streaming]
    G --> H[Raíces, headers, conteos y optimistic lock]
    H --> I[FINALIZED una vez]
    I --> J[Resolver asset y Finding identity V2]
    J --> K[Comparación histórica V2]
    K --> L[Publicación V2]
```

El servicio de finalización mantiene una sola transacción y usa funciones
controladas:

1. `begin_technical_snapshot_v2` toma la barrier EXCLUSIVE, locks del protocolo
   3.3, revalida estado efectivo, sella el batch contract e inserta BUILDING;
2. el helper recorre canonical/classification/issues con cursor ordenado y
   llama funciones de append de chunks de máximo 1,000 members;
3. cada append valida FK, sequence, hash contra la fila fuente y ausencia de
   miembros ajenos; las funciones controladas construyen o validan cada
   `member_bytes` contra su fila fuente y la aplicación no posee INSERT directo
   sobre members, hashes o roots;
4. el helper Python puede calcular las tres raíces esperadas con la misma
   especificación, sin que esos valores sean autoritativos por sí solos;
5. `complete_technical_snapshot_v2` abre cursores PostgreSQL en el orden
   contractual y recalcula de principio a fin las tres cadenas: inicializa
   `state_0` con chain version y conteo, exige secuencias continuas, vuelve a
   hashear cada `member_bytes` persistido y mantiene solo el estado anterior;
6. PostgreSQL compara root recalculado, root esperado, root incluido en cada
   header, conteos, secuencias, cobertura 1:1 y cada hash generated;
7. solo si todo coincide cambia a FINALIZED/version 2 y retorna la fila;
8. cualquier diferencia o fallo revierte sellado, Snapshot y members.

El trigger permite solo BUILDING→FINALIZED cambiando exclusivamente state,
finalized_at y version; bloquea DELETE y toda mutación posterior. No hay
supersedencia V2. Un retry con mismos bytes devuelve el snapshot; mismos
identificadores con payload distinto producen correlation conflict.
La operación usa `ingestion.command_receipts` vigente con command type
`FINALIZE_TECHNICAL_SNAPSHOT_V2`; su request fingerprint incluye batch,
expected versions, tres roots, hashes de los cuatro headers y conteos. No
requiere otra tabla de receipts.

La raíz almacenada y `snapshot_sha256` nunca dependen de confiar ciegamente en
un valor de la aplicación. Los chunks son únicamente transporte e inserción:
no cambian la fórmula, no reinician el estado y no permiten commit parcial. La
barrera EXCLUSIVE y `SEALED` permanecen hasta commit o rollback de la única
transacción de Snapshot. Una verificación posterior recorre las tablas hijas y
reproduce exactamente las mismas raíces.

### 11.4 Integración con comparación y publicación

Se agregan a `historical_comparisons`:

- `comparison_contract_version smallint` nullable;
- `technical_snapshot_v2_id uuid` nullable.

Se vuelve nullable la FK V1 `technical_snapshot_id` y se añade un check XOR:
filas históricas con version null/1 usan solo Snapshot V1; V2 usa version 2 y
solo Snapshot V2. No se actualizan filas existentes. Approval y reconciliation
reciben el mismo par nullable/check para mantener la cadena exacta.

`historical_comparison_records` agrega
`historical_identity_scheme varchar(32)` nullable. Las filas existentes
mantienen null, que significa el esquema legacy indicado por su versión. Las
filas universales fijan `UNIVERSAL_FINDING`; su key/version son la Finding
identity V2 y no se comparan nunca contra una key legacy con el mismo número.
El lookup exige igualdad de scheme, version y hash.

`detection.observations` agrega:

- `provenance_v2_snapshot_id uuid` nullable;
- `definition_identity_version/sha256` nullable;
- `exposure_identity_version/sha256` nullable;
- `source_asset_identity_version/sha256` nullable;
- `finding_identity_scheme/version/sha256` nullable;
- `occurrence_strategy varchar(24)` nullable;
- `source_occurrence_identity_version/sha256` nullable;
- `source_occurrence_fingerprint_version/sha256` nullable;
- `source_timestamp_manifest_sha256 bytea` nullable.

El check de provenance acepta exactamente V1 o V2. V2 exige Snapshot V2
FINALIZED, staging/canonical row y hashes congruentes. Las columnas legacy de
tiempo quedan null para timestamps `UNSPECIFIED`; sus representaciones se
reproducen desde canonical row/Snapshot V2. Observation UUID continúa opaco,
inmutable y asignado al publicar. Replay devuelve la Observation existente;
reobservación crea otro UUID.

## 12. Issues y procesabilidad

`staging_issues` ya satisface persistencia, RLS y append-only. `0032` amplía el
check de phase solo si se requiere `CANONICALIZE`; se elige agregar
`CANONICALIZE` y mantener `CLASSIFY` para proyección.

| Código | Severidad/fase | Efecto |
| --- | --- | --- |
| `UNSUPPORTED_SOURCE_CONTRACT` | ERROR/CANONICALIZE | abstención; no envelope V2 |
| `SOURCE_CONTRACT_VERSION_INCOMPATIBLE` | ERROR/CANONICALIZE | no V2 |
| `AUTHORITY_NOT_AUTHORIZED` | ERROR/CANONICALIZE | no V2 |
| `REQUIRED_FIELD_INVALID` | ERROR/CANONICALIZE | `NOT_PROCESSABLE` |
| `IDENTITY_VERSION_UNSUPPORTED` | ERROR/CANONICALIZE | `NOT_PROCESSABLE` |
| `DEFINITION_IDENTITY_UNAVAILABLE` | ERROR/CANONICALIZE | `NOT_PROCESSABLE` |
| `OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE` | ERROR/CANONICALIZE | `NOT_PROCESSABLE`; publicación prohibida |
| `CLASSIFICATION_PROJECTION_NOT_EVALUABLE` | WARNING/CLASSIFY | abstención, no resolver |
| `SOURCE_TIMEZONE_UNSPECIFIED` | INFO/CANONICALIZE | procesable; instante global no evaluable |
| `EVIDENCE_EXTERNALIZED` | INFO/VALIDATE | procesable por referencia |
| `MULTIPLE_CVE_ASSOCIATIONS` | INFO/CANONICALIZE | N referencias, una Observation |

`NOT_PROCESSABLE` es estado de observación. `NOT_EVALUABLE` es estado de
proyección. `NOT_EVALUATED` es resultado porque el motor no existe en `0032`.
Review es workflow posterior; warning/info son severidades de issue. No se
crea ledger global ni se incluye tenant en registry/manifests globales.

## 13. Evidencia y artifacts

La infraestructura vigente de `ingestion.ingestion_artifacts` conserva
artifact SHA-256, storage provider/reference, status y aislamiento tenant. En
`0032` se reutiliza; no se crea otro almacén.

Para V2:

- `raw_record_sha256` vigente cubre la unidad lógica;
- `evidence_sha256` del envelope cubre evidencia completa según manifest;
- evidencia inline sanitizada tiene límite independiente de 64 KiB;
- texto semántico tiene límites por campo definidos por manifest y máximo
  global de 64 KiB por campo, sin truncamiento;
- evidencia mayor se conserva por artifact privado + locator + hash +
  referencia opaca no enumerable;
- un resumen se etiqueta `summary_sanitized` y nunca sustituye el original;
- superar el límite inline no vuelve la observación `NOT_PROCESSABLE`;
- solo se rechaza si no existe custodia segura y verificable.

Los permisos aparentes de mounts externos no son modelo de seguridad. La
ingesta autorizada transfiere a storage administrado privado, comprueba hash
antes/después, aplica mínimo privilegio, aislamiento tenant, retención y
eliminación auditables. Nunca sirve artifacts desde una carpeta de descarga.

## 14. RLS, ACL y funciones controladas

### 14.1 Política general

Todas las tablas tenant nuevas:

- owner `tivm_core_migrator`;
- `ENABLE ROW LEVEL SECURITY` y `FORCE ROW LEVEL SECURITY`;
- policy app `tenant_id=iam.current_tenant_id()` en USING/WITH CHECK;
- policy migrator maintenance `USING(true) WITH CHECK(true)`;
- ninguna policy PUBLIC;
- FKs tenant-aware y `ON DELETE RESTRICT`;
- application role sin ownership ni `BYPASSRLS`.

Las cinco tablas globales de registry, manifests, bindings, receipts y eventos
no usan RLS porque no contienen tenant ni actividad de importación. Descriptores
y ledger son inmutables; los tres catálogos solo admiten su transición terminal
controlada. El app solo puede resolver estado efectivo mediante lookup exacto.

### 14.2 Funciones conceptuales

| Función | Seguridad | Uso en `0032` |
| --- | --- | --- |
| `ingestion.lookup_universal_manifest` | `STABLE SECURITY DEFINER` | lookup global exacto |
| `ingestion.retire_definition_authority` | `VOLATILE SECURITY DEFINER`, migrator-only | retiro terminal auditado |
| `ingestion.retire_universal_source_manifest` | `VOLATILE SECURITY DEFINER`, migrator-only | retiro terminal auditado |
| `source.disable_source_contract_universal_binding` | `VOLATILE SECURITY DEFINER`, migrator-only | deshabilitar binding |
| `ingestion.initialize_import_batch_universal_v2` | `VOLATILE SECURITY DEFINER` | resolver binding y abrir batch V2 |
| `ingestion.lock_canonical_batch_shared_v1` | `VOLATILE SECURITY DEFINER` | barrier shared de canonicalización |
| `ingestion.insert_canonical_observation_v1` | `VOLATILE SECURITY DEFINER` | inserción atómica de envelope/hijos |
| `ingestion.begin_technical_snapshot_v2` | `VOLATILE SECURITY DEFINER` | barrier exclusiva, sellado y BUILDING |
| `ingestion.append_snapshot_v2_record_members` | `VOLATILE SECURITY DEFINER` | chunks de record members |
| `ingestion.append_snapshot_v2_issue_members` | `VOLATILE SECURITY DEFINER` | chunks de issue members |
| `ingestion.complete_technical_snapshot_v2` | `VOLATILE SECURITY DEFINER` | recalcular cadenas, comparar roots y finalizar |
| `ingestion.materialize_universal_resolution_v1` | `VOLATILE SECURITY DEFINER` | resolución post-snapshot e identity V2 |
| `detection.insert_observation_references_v1` | no grant directo; llamada interna de publicación | referencias multi-CVE |

Todas fijan `SET search_path=pg_catalog`, califican schemas, revocan PUBLIC,
validan `iam.current_tenant_id()`, no aceptan tenant distinto del contexto y
no confían en actor UUID aportado. La capa de aplicación valida el objeto
tipado; SQL valida scope, lifecycle, pares version/hash y optimistic locks.

### 14.3 Matriz ACL

| Actor/rol | SELECT | INSERT | UPDATE | DELETE | EXECUTE |
| --- | ---: | ---: | ---: | ---: | ---: |
| PUBLIC | No | No | No | No | No |
| `tivm_core_app`, registry/manifest | No directo | No | No | No | lookup exacto |
| `tivm_core_app`, binding/batch contract | No global directo; batch propio por RLS | No directo | No directo | No | inicialización controlada |
| `tivm_core_app`, tablas canonical/snapshot | Sí bajo RLS | No directo | No directo | No | funciones controladas |
| `tivm_core_app`, observation references | Sí bajo RLS | No directo | No | No | publicación controlada |
| `tivm_core_app`, columnas V2 de Finding/Observation | Según grants vigentes bajo RLS | publicación vigente endurecida | lifecycle vigente | No | comandos existentes |
| `tivm_core_migrator` | Sí | Sí | Solo lifecycle terminal/migración | Solo downgrade vacío | retire/disable/bootstrap/migración |

Triggers internos no son ejecutables por app. Las funciones SECURITY DEFINER
revocan EXECUTE antes de conceder la firma exacta.

## 15. Concurrencia e idempotencia

| Riesgo | Lock/constraint | Resultado |
| --- | --- | --- |
| Dos canonicalizaciones del mismo staging | barrier SHARED + row lock + PK | replay exacto o conflicto |
| Canonicalizaciones de filas distintas | misma barrier SHARED + rows distintos | concurren sin omisión |
| Canonicalización contra finalización | SHARED contra EXCLUSIVE + OPEN/SEALED | finalización espera o inserción se rechaza |
| Staging no terminal | conteos y estados bajo barrier EXCLUSIVE | snapshot no finaliza |
| Inserción post-Snapshot | batch contract SEALED | rechazo antes de DML |
| Dos imports iguales | unique batch execution vigente; occurrence uniques V2 | batches explícitos, no merge silencioso |
| Replay simultáneo | unique strong/fallback en Observation V2 + asset/finding lock | una Observation |
| Dos finalizaciones | advisory tenant/batch + unique batch snapshot | un Snapshot V2 |
| Publicación concurrente | lock identity V2 + `uq_findings_identity_v2` | un Finding V2 |
| Múltiples CVE | unique observation/reference | N filas exactas, sin duplicados |
| Misma occurrence, evidencia distinta | occurrence unique + comparación evidence hash | conflicto, sin overwrite |
| Retry tras rollback | transacción completa + receipt/correlation vigente | sin residuo parcial |
| Misma correlation, payload distinto | request fingerprint/version | correlation conflict |
| Dos retiros de catálogo | advisory object lock + expected version | uno aplica; stale falla/replay exacto |
| Retiro durante batch abierto | estado efectivo revalidado bajo locks | batch no finalizado se detiene |
| Root esperado falso o member alterado | recálculo PostgreSQL completo bajo barrier EXCLUSIVE | rollback de Snapshot, members y sellado |

Los advisory keys se construyen con domain estable y UUIDs completos; no son la
única defensa. PKs/unique constraints deciden el resultado final.

### 15.1 Scope exacto de unicidad

| Nombre | Columnas/predicado | Semántica |
| --- | --- | --- |
| `pk_def_authority_registry` | authority key + registry version | descriptor authority exacto |
| `pk_universal_source_manifests` | manifest key + manifest version | descriptor manifest exacto |
| `uq_univ_manifest_source_contract` | tool + contract family + contract version + manifest version | una representación V2 exacta por versión |
| `uq_source_contract_univ_binding` | source contract ID + binding version | historia de bindings |
| `uq_source_contract_univ_binding_shape` | binding ID + source contract + manifest key/version + descriptor hash | FK exacta desde batch |
| `uq_source_contract_univ_enabled` | source contract ID donde status ENABLED | un binding efectivo por contrato |
| `pk_import_batch_univ_contracts` | tenant + batch | opt-in V2 único |
| `pk_stg_canonical_observations` | tenant + staging record | una canonical row |
| `pk_stg_class_materializations` | tenant + staging record | un resultado materializado |
| `uq_asset_ids_exact_legacy` | tenant + asset + source system + type + normalized value; version null | unicidad legacy exacta |
| `uq_asset_ids_exact_v2` | tenant + asset + source instance + type + namespace + normalizer version + normalized value; V2, `NULLS NOT DISTINCT` | mismo identifier observado una vez por asset/scope |
| `uq_asset_ids_strong_legacy` | scope legacy vigente para SOURCE_ASSET_ID, version null | merge fuerte legacy intacto |
| `uq_asset_ids_strong_v2` | tenant + source instance + type + namespace + normalizer version + normalized value; V2 strong, `NULLS NOT DISTINCT` | un strong ID no apunta a dos Assets |
| `uq_findings_identity_v2` | tenant + asset + Finding identity version/hash; scheme universal | un Finding universal, sin classification |
| `uq_obs_occ_identity_v2` | tenant + source instance + namespace + occurrence identity version/hash; strategy strong | un occurrence fuerte publicado |
| `uq_obs_occ_fingerprint_v2` | tenant + source instance + namespace + occurrence fingerprint version/hash; strategy fingerprint | un fallback publicado; manifest dentro del hash |
| `uq_technical_snapshots_v2_batch` | tenant + batch | un Snapshot V2 |
| `uq_tech_snapshot_v2_record_staging` | tenant + snapshot + staging record | membresía record exacta |
| `uq_tech_snapshot_v2_issue_id` | tenant + snapshot + staging issue | membresía issue exacta |
| `uq_observation_references_exact` | tenant + Observation + type + authority + namespace + normalized value | CVE atribuido una vez |

Todo identifier V2 tiene source instance no null. Namespace null se compara
con `NULLS NOT DISTINCT`, no con sentinel. Los uniques strong no incluyen IP,
FQDN, HOSTNAME, DNS_NAME o NETBIOS y, por tanto, no los convierten en merge
automático.

## 16. DDL conceptual consolidado

El DDL de implementación debe materializar, con nombres explícitos de
constraints menores a 63 bytes:

```sql
-- Global: descriptores con lifecycle terminal y ledger append-only
CREATE TABLE ingestion.definition_authority_registry (...);
CREATE TABLE ingestion.universal_source_manifests (...);
CREATE TABLE source.source_contract_universal_bindings (...);
CREATE TABLE ingestion.universal_catalog_command_receipts (...);
CREATE TABLE ingestion.universal_catalog_events (...);

-- Tenant, canonical staging
CREATE TABLE ingestion.import_batch_universal_contracts (...);
CREATE TABLE ingestion.staging_canonical_observations (...);
CREATE TABLE ingestion.canonical_observation_asset_identifiers (...);
CREATE TABLE ingestion.canonical_observation_source_timestamps (...);
CREATE TABLE ingestion.staging_classification_materializations (...);
CREATE TABLE ingestion.staging_universal_resolutions (...);

-- Snapshot y atribución
CREATE TABLE ingestion.technical_snapshots_v2 (... membership_chain_version = 1 ...);
CREATE TABLE ingestion.technical_snapshot_v2_record_members (...);
CREATE TABLE ingestion.technical_snapshot_v2_issue_members (...);
CREATE TABLE detection.observation_references (...);

-- Extensiones compatibles
ALTER TABLE asset.asset_identifiers ...;
ALTER TABLE finding.findings ...;
ALTER TABLE ingestion.historical_comparisons ...;
ALTER TABLE ingestion.import_approvals ...;
ALTER TABLE ingestion.import_reconciliations ...;
ALTER TABLE detection.observations ...;
ALTER TABLE ingestion.staging_issues ...;
```

No se crean tipos enum PostgreSQL: se usan `varchar` + checks, consistente con
el repositorio y reversible sin dependencias ocultas. No se instala extensión.
`pg_catalog.sha256(bytea)` es función built-in; su disponibilidad se valida en
precondiciones del disposable antes de emitir DDL.

### 16.1 Catálogo exacto de nombres físicos

Los checks detallados en las tablas anteriores usan estos nombres; no se dejan
al autogenerador. Todos son menores o iguales a 63 bytes ASCII.

| Objeto | Nombres físicos cerrados |
| --- | --- |
| Authority registry | `pk_def_authority_registry`, `ck_def_authority_key`, `ck_def_authority_version`, `ck_def_authority_kind`, `ck_def_authority_normalizer`, `ck_def_authority_descriptor`, `ck_def_authority_status`, `ck_def_authority_retire_shape` |
| Source manifests | `pk_universal_source_manifests`, `fk_univ_manifest_authority`, `uq_univ_manifest_source_contract`, `ck_univ_manifest_keys`, `ck_univ_manifest_versions`, `ck_univ_manifest_hashes`, `ck_univ_manifest_status`, `ck_univ_manifest_retire_shape`, `ck_univ_manifest_occurrence_strategy` |
| Source contract bindings | `pk_source_contract_univ_bindings`, `uq_source_contract_univ_binding`, `uq_source_contract_univ_binding_shape`, `uq_source_contract_univ_enabled`, `fk_source_contract_univ_contract`, `fk_source_contract_univ_manifest`, `ck_source_contract_univ_hashes`, `ck_source_contract_univ_state` |
| Catalog ledger | `pk_universal_catalog_receipts`, `pk_universal_catalog_events`, `uq_univ_catalog_event_sequence`, `ck_univ_catalog_receipt_shape`, `ck_univ_catalog_event_shape` |
| Batch universal contract | `pk_import_batch_univ_contracts`, `fk_import_batch_univ_batch`, `fk_import_batch_univ_binding`, `ck_import_batch_univ_count`, `ck_import_batch_univ_state` |
| Canonical observation | `pk_stg_canonical_observations`, `fk_stg_canon_record_batch`, `fk_stg_canon_source_instance`, `fk_stg_canon_manifest`, `fk_stg_canon_authority`, `ck_stg_canon_schema`, `ck_stg_canon_envelope_size`, `ck_stg_canon_identity_pairs`, `ck_stg_canon_definition_shape`, `ck_stg_canon_source_asset_identity`, `ck_stg_canon_occurrence_strategy`, `ck_stg_canon_semantic_reserved`, `ck_stg_canon_processability`, `ck_stg_canon_exposure_states` |
| Canonical asset IDs | `pk_canonical_asset_identifiers`, `fk_canonical_asset_ids_observation`, `uq_canonical_asset_ids_exact`, `ck_canonical_asset_ids_sequence`, `ck_canonical_asset_ids_type`, `ck_canonical_asset_ids_presence`, `ck_canonical_asset_ids_value_shape`, `ck_canonical_asset_ids_strength` |
| Source timestamps | `pk_canonical_source_timestamps`, `fk_canonical_timestamps_observation`, `ck_canonical_timestamp_kind`, `ck_canonical_timestamp_presence`, `ck_canonical_timestamp_shape`, `ck_canonical_timestamp_zone`, `ck_canonical_timestamp_offset` |
| Classification materialization | `pk_stg_class_materializations`, `fk_stg_class_materialization_record`, `ck_stg_class_projection`, `ck_stg_class_result_0032`, `ck_stg_class_manifest_size` |
| Universal resolution | `pk_stg_universal_resolutions`, `fk_stg_univ_resolution_record`, `fk_stg_univ_resolution_snapshot`, `fk_stg_univ_resolution_asset`, `ck_stg_univ_resolution_state`, `ck_stg_univ_resolution_identity`, `ck_stg_univ_resolution_lifecycle` |
| Snapshot V2 | `pk_technical_snapshots_v2`, `uq_technical_snapshots_v2_tenant_id`, `uq_technical_snapshots_v2_batch`, `fk_tech_snapshot_v2_batch`, `fk_tech_snapshot_v2_profile`, `fk_tech_snapshot_v2_parser`, `fk_tech_snapshot_v2_manifest`, `fk_tech_snapshot_v2_actor`, `ck_tech_snapshot_v2_versions`, `ck_tech_snapshot_v2_manifest_sizes`, `ck_tech_snapshot_v2_roots`, `ck_tech_snapshot_v2_counters`, `ck_tech_snapshot_v2_state` |
| Snapshot record members | `pk_tech_snapshot_v2_record_members`, `uq_tech_snapshot_v2_record_staging`, `fk_tech_snapshot_v2_record_snapshot`, `fk_tech_snapshot_v2_record_canonical`, `ck_tech_snapshot_v2_record_sequence`, `ck_tech_snapshot_v2_record_sizes` |
| Snapshot issue members | `pk_tech_snapshot_v2_issue_members`, `uq_tech_snapshot_v2_issue_id`, `fk_tech_snapshot_v2_issue_snapshot`, `fk_tech_snapshot_v2_issue_source`, `ck_tech_snapshot_v2_issue_sequence`, `ck_tech_snapshot_v2_issue_size` |
| Observation references | `pk_observation_references`, `uq_observation_references_tenant_id`, `uq_observation_references_sequence`, `uq_observation_references_exact`, `fk_observation_refs_observation`, `fk_observation_refs_vulnerability`, `fk_observation_refs_manifest`, `ck_observation_refs_sequence`, `ck_observation_refs_cve`, `ck_observation_refs_match` |
| Finding V2 | `ck_findings_identity_shape`, `ck_findings_universal_identity`, `uq_findings_identity_v2` |
| Asset extension | `ck_asset_identifiers_type`, `ck_asset_identifiers_v2_shape`, `fk_asset_ids_source_instance`, `uq_asset_ids_exact_legacy`, `uq_asset_ids_exact_v2`, `uq_asset_ids_strong_legacy`, `uq_asset_ids_strong_v2`; downgrade restaura `uq_asset_identifiers_exact_per_asset` y `uq_asset_identifiers_strong_source` |
| Comparison/provenance | `ck_historical_comparison_snapshot_shape`, `ck_historical_record_identity_scheme`, `ck_import_approval_snapshot_shape`, `ck_import_reconciliation_snapshot_shape`, `ck_observations_provenance_shape_v2`, `uq_obs_occ_identity_v2`, `uq_obs_occ_fingerprint_v2` |

Índices de consulta nuevos: `ix_stg_canon_batch_sequence`,
`ix_stg_canon_definition_identity`, `ix_stg_canon_occurrence_identity`,
`ix_stg_canon_occurrence_fingerprint`, `ix_stg_canon_processability`,
`ix_observation_refs_observation`, `ix_observation_refs_identifier`,
`ix_observation_refs_vulnerability`, `ix_tech_snapshot_v2_parser` y
`ix_tech_snapshot_v2_state`.

Triggers: `trg_def_authority_lifecycle`,
`trg_univ_source_manifest_lifecycle`, `trg_source_contract_univ_lifecycle`,
`trg_univ_catalog_receipts_append_only`,
`trg_univ_catalog_events_append_only`, `trg_import_batch_univ_lifecycle`,
`trg_stg_canon_append_only`,
`trg_canonical_asset_ids_append_only`, `trg_canonical_timestamps_append_only`,
`trg_stg_class_materialization_append_only`,
`trg_stg_universal_resolution_lifecycle`,
`trg_technical_snapshot_v2_lifecycle`,
`trg_tech_snapshot_record_members_append_only`,
`trg_tech_snapshot_issue_members_append_only` y
`trg_observation_references_append_only`.

Policies app/migrator usan respectivamente los nombres abreviados:

- `p_stg_canon_app` / `p_stg_canon_migrator`;
- `p_batch_univ_contract_app` / `p_batch_univ_contract_migrator`;
- `p_canon_asset_ids_app` / `p_canon_asset_ids_migrator`;
- `p_canon_timestamps_app` / `p_canon_timestamps_migrator`;
- `p_stg_class_mat_app` / `p_stg_class_mat_migrator`;
- `p_stg_univ_resolution_app` / `p_stg_univ_resolution_migrator`;
- `p_tech_snapshot_v2_app` / `p_tech_snapshot_v2_migrator`;
- `p_tech_snapshot_record_app` / `p_tech_snapshot_record_migrator`;
- `p_tech_snapshot_issue_app` / `p_tech_snapshot_issue_migrator`;
- `p_observation_refs_app` / `p_observation_refs_migrator`.

## 17. Upgrade exacto

Una única transacción Alembic, con `ON_ERROR_STOP` del entorno de migración:

1. verificar current user migrator, revisión exacta `0031`, función `uuidv7`,
   `pg_catalog.sha256(bytea)`, roles, schemas y constraints esperados;
2. verificar que no existen objetos `0032` ni nombres en conflicto;
3. tomar advisory migration lock y locks de catálogo; usar locks de tablas
   existentes solo inmediatamente antes de sus ALTER;
4. crear las cinco tablas globales, lifecycle functions/triggers, seeds Qualys
   exactos y dejar bindings vacíos;
5. crear las diez tablas tenant-aware, incluidas membresías Snapshot,
   inicialmente sin grants app;
6. agregar columnas nullable, sin default, a tablas pobladas;
7. reemplazar checks/índices de asset con validación previa de colisiones;
8. agregar checks nuevos como `NOT VALID` cuando examinan tablas pobladas,
   validarlos y luego continuar;
9. crear FKs `NOT VALID` en extensiones pobladas, validar y dejar activas;
10. crear índices parciales V2; no usar un default que reescriba tablas;
11. crear barrier, funciones canonical/Snapshot, cadena hash V1 y triggers con
   search path fijo y revoke previo;
12. habilitar/forzar RLS y crear policies en cada tabla tenant nueva;
13. fijar owners, revocar PUBLIC/app y conceder solo ACL de la matriz;
14. validar seeds, FKs, checks, chain version, roots reproducibles, RLS/FORCE,
   owners, grants y nombres <=63 bytes;
15. registrar `20260829_0032` como head solo al commit de la transacción.

No se actualiza una fila existente. Imports existentes continúan produciendo
V1. Un import nuevo solo opta V2 cuando su source contract referencia manifest
APPROVED y el servicio solicita explícitamente canonical schema 1/Snapshot 2.

Índices sobre tablas potencialmente grandes se crean de manera transaccional
normal porque Alembic mantiene atomicidad. Antes de implementar se mide el
tamaño disposable; si excede el presupuesto aprobado, el despliegue usa una
ventana de mantenimiento, no cambia la definición del índice ni rompe la
transacción mediante `CONCURRENTLY` improvisado.

## 18. Downgrade exacto

El downgrade adquiere primero advisory migration lock y locks SHARE ROW
EXCLUSIVE en todas las tablas dependientes. Antes del primer ALTER verifica en
una sola consulta y falla si existe cualquiera de estos hechos:

- una fila en `staging_canonical_observations`, sus asset identifiers,
  timestamps, classification materializations o resolutions;
- una fila en `technical_snapshots_v2`;
- una fila en `technical_snapshot_v2_record_members` o
  `technical_snapshot_v2_issue_members`;
- una fila en `observation_references`;
- un Finding con `finding_identity_scheme='UNIVERSAL_FINDING'` o cualquier
  columna universal parcialmente poblada;
- una Observation con provenance/identity V2;
- una comparison, approval o reconciliation que referencia Snapshot V2;
- una fila en `source_contract_universal_bindings` o
  `import_batch_universal_contracts`;
- una fila en `universal_catalog_command_receipts` o
  `universal_catalog_events`;
- un manifest/authority distinto de los seeds exactos propios de `0032`, o un
  seed cuyo status/version/hash no sea el inicial;
- una FK, view, trigger u objeto ajeno dependiente de objetos `0032`.

Solo con todas las precondiciones en cero:

1. revoca EXECUTE/grants y elimina funciones controladas;
2. elimina triggers y policies propias;
3. elimina índices V2;
4. elimina constraints/FKs V2 de tablas existentes;
5. elimina columnas nullable V2;
6. restaura exactamente checks e índices asset previos;
7. elimina tablas tenant vacías en orden observation references, snapshot issue
   members, snapshot record members, resolutions, Snapshot V2, classification,
   timestamps, canonical asset IDs, canonical observations y batch contracts,
   siempre con `RESTRICT`;
8. elimina bindings globales vacíos, comprueba ledger vacío y elimina receipts/
   events;
9. elimina los seeds exactos Qualys después de comprobar status, version y
   hashes iniciales, y luego manifests/registry con `RESTRICT`;
10. restaura owners, ACL y metadata de `0031` y valida head.

No usa `CASCADE`, no convierte V2 a V1 y no borra historia. Snapshot V1,
normalized payload, artifacts y filas históricas nunca son parte del rollback.

## 19. Compatibilidad de adapters

| Adapter/contrato | Tras `0032` | Requisito para V2 |
| --- | --- | --- |
| Persistent Pentest | Sigue V1 | Cerrar authority, identity policy y definición/evidencia; nuevo manifest |
| Tenable Nessus | Sigue V1 | Artifact representativo, manifest/golden vectors y authority aprobada |
| Greenbone | Sigue V1 | Igual; no inferir OID authority sin contrato |
| Genérico/mapping tenant | Sigue V1 | No puede optar V2 sin manifest global exacto |
| Qualys | Infraestructura declarada, sin adapter | Adapter posterior contra manifest Qualys aprobado |

Manifest ausente, desconocido o incompatible produce
`UNSUPPORTED_SOURCE_CONTRACT`. No existe fallback heurístico, mapping aprendido
ni reinterpretación histórica.

## 20. Threat model

| Amenaza | Camino | Impacto | Control físico | Prueba |
| --- | --- | --- | --- | --- |
| Colisión de identidad | Hash/bytes ambiguos | Merge incorrecto | SHA-256, length-prefix, domains, scope unique | vectores y colisión simulada |
| Hash reutilizado | Copiar validation a replay | Replay falso | columnas/domains/checks separados | rechazo de hashes cruzados |
| Payload contradictorio | Bytes y columnas diferentes | Snapshot falso | objeto único, DML revocado, función controlada | negative SQL/service |
| Cross-tenant | FK/query sin tenant | Fuga/merge | composite FK, FORCE RLS, tenant context | dos tenants |
| IDOR | staging/observation UUID ajeno | lectura/escritura | RLS + tenant FK + función | UUID ajeno |
| Bypass RLS | owner/BYPASSRLS app | fuga | migrator owner, FORCE RLS | introspección roles |
| DML directo | INSERT/UPDATE manual | evidencia falsa | revoke + trigger append-only | permisos negativos |
| Snapshot mutable | UPDATE post-finalize | historia cambiante | trigger y ACL | UPDATE/DELETE rechazado |
| Snapshot omite canonical concurrente | insert contra finalize | membresía incompleta | advisory SHARED/EXCLUSIVE + OPEN/SEALED | carrera real |
| Manifest retirado aún utilizable | lookup solo descriptor | continuar fuente comprometida | effective status + revalidación | retiro concurrente |
| Replay incorrecto | fecha posterior omitida | perder Observation | occurrence fp con ancla manifest | Qualys reobservación |
| Scope fallback divergente | manifest fuera de hash/índice | replay cross-version | key/version dentro de bytes | versiones de manifest |
| NULL en unique V2 | source scope null | duplicados | source instance obligatorio + NULLS NOT DISTINCT | null negativo |
| IP tratada como strong | resolver fusiona Assets por IP | merge incorrecto | strength CONTEXTUAL + fuera de unique strong | dos Assets, misma IP |
| Snapshot manifest gigante | lista en bytea | límite/DoS | member tables + cadena hash streaming | 10M boundary |
| Root suministrado falso | aplicación controla integridad | snapshot incompleto | recálculo PostgreSQL y comparación triple | root/header falso |
| Member alterado/reordenado | manipulación antes de finalizar | membresía falsa | hash por member + sequence uint64 + cadena V1 | alteración/gap/duplicado |
| Binding inyectado | manifest desde payload tenant | authority falsa | FK SourceContract→binding y lookup server-side | payload manipulado |
| Evidencia perdida | inline demasiado grande | auditoría incompleta | artifact/ref/hash, sin truncate | >4096 y >64 KiB |
| Timestamp inventado | asumir UTC | orden falso | timestamp without TZ + UNSPECIFIED checks | no instant UTC |
| Authority falsa | payload tenant | colisión global | registry+manifest exacto | authority no autorizada |
| Downgrade destructivo | objetos con filas | pérdida | preflight total + RESTRICT | downgrade bloqueado |
| DoS JSON/celda/artifact | tamaño no acotado | memoria/locks | límites separados, streaming adapter futuro, TOAST | límites boundary |
| Migración parcial | DDL/grants incompletos | schema inseguro | transacción Alembic + postchecks | fallo inyectado |
| Cache suspendida | identidad/regla stale | decisión incorrecta | `0032` no contiene reglas; snapshots materializados | regresión futura |

## 21. Matriz de pruebas futura

### 21.1 Unitarias

- golden bytes de envelope y manifests;
- los cinco presence states y rechazo state/value inválido;
- NFKC, casefold y whitespace por normalizador;
- domain separation y longitudes de cada hash;
- definition identity estable por transport autorizado;
- definition identity distinta entre authorities;
- exposure identity distingue ABSENT/EMPTY/PRESENT/NOT_APPLICABLE;
- source asset identity ordena/deduplica selectors y Qualys usa solo IP;
- múltiples IP producen bytes estables; DNS/FQDN/NetBIOS no alteran el hash
  Qualys;
- Python y PostgreSQL producen la misma cadena/root para cero members cuando la
  colección lo permite, uno y múltiples members;
- primer, último o member intermedio alterado cambia el root;
- reordenar, omitir, repetir o agregar un member cambia el root;
- dividir la misma secuencia lógica en varios chunks no cambia el root ni
  reinicia la cadena;
- `member_count`, chain version, domain y codificación uint64/uint32 tienen
  golden vectors y domain separation;
- finding identity V2 excluye clasificación/severidad/CVE;
- timestamps UNSPECIFIED sin instant UTC;
- Last Detected local cambia occurrence fingerprint Qualys;
- manifest key/version cambian occurrence fingerprint fallback;
- strategy strong/fingerprint exige exactamente un par version/hash;
- múltiples CVE ordenados/deduplicados, límite 64 y rechazo 65;
- evidencia semántica e inline con límites independientes.

### 21.2 Migración

- base nueva hasta `0032` y `0031→0032`;
- único head, metadata ORM y `alembic check`;
- upgrade con staging/findings/observations poblados sin cambios de filas;
- hashes Snapshot V1 antes/después idénticos;
- checks/FKs NOT VALID validados;
- seed Qualys exacto y ningún otro manifest inventado;
- bindings inicialmente vacíos y FK source contract–manifest;
- lifecycle terminal conserva descriptor y bloquea uso efectivo;
- downgrade bloqueado por binding, catalog receipt/event o seed retirado;
- downgrade vacío restaura metadata/ACL/checks de `0031`;
- downgrade bloqueado por cada clase de evidencia V2.

### 21.3 PostgreSQL disposable

- constraints, FKs `RESTRICT`, generated SHA-256 e índices;
- RLS/FORCE por tenant y migrator policy;
- grants/owners y DML directo rechazado;
- funciones SECURITY DEFINER con search path fijo;
- append-only e inmutabilidad post-snapshot;
- dos finalizaciones y dos publications concurrentes;
- canonicalización de una fila mientras finaliza Snapshot: espera sin omisión;
- canonicalizaciones de filas distintas: ambas confirman;
- finalización con staging no terminal: rechazo;
- canonicalización posterior a SEALED/FINALIZED: rechazo;
- source instance V2 null: rechazo; namespace null no duplica por
  `NULLS NOT DISTINCT`;
- retiro concurrente de authority/manifest y optimistic lock stale;
- `complete_technical_snapshot_v2` recalcula con cursor y coincide con Python
  para cero/uno/múltiples members según cardinalidad contractual;
- members/roots detectan primer/último/intermedio alterado, omisión, adición,
  reordenamiento, repetición, sustitución y conteo incorrecto;
- gap de secuencia se rechaza antes de FINALIZED;
- root esperado distinto o header falso revierte Snapshot, members y sellado;
- varios chunks producen la misma raíz que una secuencia continua y el cálculo
  PostgreSQL mantiene memoria constante por iteración;
- IP coincidente en dos Assets no los fusiona; `SOURCE_ASSET_ID` strong conserva
  unicidad dentro del scope aprobado;
- boundaries: 10,000,000 records aceptados por contrato, 10,000,001
  rechazados; member/header justo en límite y límite+1;
- identity V2 concurrente;
- rollback parcial/fallo inyectado;
- correlation replay igual y payload distinto.

### 21.4 Integración focalizada

- Snapshot V1 intacto y workflow V1 sin cambio;
- Snapshot V2 con `NOT_EVALUATED` por canonical row;
- batch V2 solo mediante binding efectivo resuelto desde source contract;
- replay devuelve Observation; reobservación crea UUID nuevo; nuevo crea
  Finding V2;
- replay bajo mismo manifest; misma entrada bajo otra versión no colisiona;
- identity/fingerprint version desconocida es `NOT_PROCESSABLE`;
- Qualys sin Last Detected es `NOT_PROCESSABLE`;
- misma occurrence/evidencia distinta produce conflicto;
- IP Qualys idéntica y misma occurrence produce replay;
- IP Qualys idéntica con Last Detected posterior produce `REOBSERVED` sin
  convertir la IP en merge cross-asset;
- host-level sin port/protocol;
- una Observation con uno y varios CVE;
- FindingReference agregado y ObservationReference atribuido;
- evidencia externalizada sin rechazo;
- manifest desconocido/incompatible;
- comparación/publicación rechazan Snapshot V2 no finalizado;
- regla suspendida no aplica: no hay motor en `0032`.

### 21.5 Regresión

- Persistent Pentest, Tenable, Greenbone e imports genéricos permanecen V1;
- Assets no fusiona identifiers débiles;
- Findings/Observations históricas conservan UUID e identidad;
- publication, historical comparison, import approval/reconciliation e import
  act V1;
- tenant bootstrap y IAM global `0031`;
- ninguna suite frontend, ML o red es necesaria para `0032`.

### 21.6 Matriz de aceptación de los defectos cerrados

| Caso | Resultado obligatorio |
| --- | --- |
| Retirar authority | Nuevos/in-flight no finalizados rechazados; snapshots históricos legibles |
| Retirar manifest | Binding deja de ser efectivo; descriptor y auditoría permanecen |
| Retiro concurrente/stale | Un comando aplica; replay exacto o version conflict |
| Canonical commit simultáneo a finalize | Finalize espera y lo incluye, o canonicalización ve SEALED y falla |
| Dos filas canonical simultáneas | Ambas pueden confirmar bajo shared barrier |
| Staging pendiente o cardinalidad no 1:1 | Snapshot V2 no finaliza |
| Source asset Qualys | Solo IP normalizada ordenada participa; otros IDs se preservan |
| IP igual en dos Assets | `CONTEXTUAL`; no merge ni unique strong cross-asset |
| IP Qualys + misma occurrence | Replay de la Observation existente |
| IP Qualys + Last Detected posterior | Nueva Observation `REOBSERVED` |
| SOURCE_ASSET_ID strong repetido | Unicidad dentro de source instance/namespace aprobado |
| Selector source asset inválido | Row `NOT_PROCESSABLE`, sin hash inventado |
| Manifest strategy strong | Exactamente occurrence identity version/hash |
| Manifest strategy fingerprint | Exactamente occurrence fingerprint version/hash |
| Qualys sin Last Detected | `NOT_PROCESSABLE`, no publicación |
| Mismo fallback y evidence distinto | Conflicto; no overwrite |
| Last Detected posterior | Nueva Observation, mismo Finding, `REOBSERVED` |
| Otra manifest version | Bytes/hash de occurrence distintos y sin colisión de unique |
| Identifier V2 con source instance null | Rechazo por check |
| Dos namespace null iguales | Unique V2 los considera iguales mediante `NULLS NOT DISTINCT` |
| Identifier débil igual en dos Assets | No merge automático ni unique strong |
| Batch de 10,000,000 records | Root streaming verificable sin lista en header |
| Batch de 10,000,001 records | Rechazo explícito, sin truncamiento |
| Python/PostgreSQL con 0, 1 y N members | Mismo root cuando la cardinalidad contractual lo permite |
| Alterar primer/intermedio/último member | Root distinto |
| Omitir/agregar/reordenar/repetir/sustituir member | Root distinto |
| Sequence gap | Rechazo antes de FINALIZED |
| Member count incorrecto | Rechazo antes de FINALIZED |
| Root esperado o header falso | Rollback de Snapshot, members y SEALED |
| Misma secuencia en uno o varios chunks | Mismo root; la cadena nunca se reinicia |
| Cálculo de cadena | Memoria constante por iteración, sin arrays/string_agg/extensiones |
| Payload tenant elige manifest | Ignorado/rechazado; binding se resuelve por source contract |
| Binding/manifest/authority no efectivo | `UNSUPPORTED_SOURCE_CONTRACT` |
| Downgrade con binding/member/event | Rechazo antes del primer DDL |

## 22. Alcance cerrado

| Incluido en `0032` | Diferido | Prohibido |
| --- | --- | --- |
| Registry/manifest lifecycle, binding infrastructure y seed Qualys documental | Bindings/adapters Qualys/Tenable/Greenbone/Persistent V2 | Authorities de clientes |
| Envelope V1 y cinco estados | Semantic fingerprint | Reglas universales |
| Definition/exposure/finding/occurrence identities | Resolver y drift tenant | Machine Learning |
| Asset identifier extensions | Nuevos assessment types | UI/endpoints/worker |
| SourceTimestampV1 | Manifests sin evidencia | Promoción tenant→global |
| Observation–CVE y Finding V2 | Reglas y receipts posteriores | Backfill/reevaluación |
| Snapshot V2 escalable, members/roots y `NOT_EVALUATED` | Resultado de reglas en Snapshot futuro | Cambiar Snapshot V1 |
| RLS/ACL/triggers/upgrade/downgrade | Métricas operativas futuras | PostgreSQL real |

## 23. Confirmado, inferido y desconocido

### CONFIRMADO

- El modelo vigente, las revisiones Alembic y los tres documentos normativos
  soportan una tabla canonical 1:1 y Snapshot V2 separado sin modificar V1.
- La identidad vigente de Finding/historia aún puede depender de
  `finding_type`; el scheme `UNIVERSAL_FINDING` versión 2 y su índice parcial
  separado son obligatorios.
- `finding_references` es agregado Finding–Knowledge y no atribuye referencias
  a una Observation; `observation_references` pertenece a `0032`.
- Los tipos de asset son checks textuales extensibles y las nuevas columnas
  pueden agregarse nullable sin backfill.
- RLS/FORCE, owners migrator, composite FKs, UUIDv7 y triggers append-only son
  patrones ya usados por el repositorio.
- `imports.classification_rules.manage` existe desde `0031`, pero no es una
  dependencia operativa del fundamento.
- Catálogos universales pueden conservar descriptor histórico y bloquear uso
  nuevo mediante transición terminal auditada.
- Binding, batch contract y barrier hacen consultables y transaccionales el
  opt-in V2 y el cierre de membresía.
- Source asset y replay tienen fórmulas, columnas, strategies y uniques
  separados; una row procesable nunca carece de identidad de replay.
- `IP_ADDRESS` es contextual: puede sostener source asset identity/replay
  contractual sin convertirse en identidad fuerte ni merge cross-asset.
- Snapshot V2 usa una cadena SHA-256 V1 ejecutable con la función aprobada,
  verificación PostgreSQL completa y memoria constante por member.

### INFERIDO

- Una tabla canonical separada reduce bloat y riesgo de divergencia frente a
  ampliar `normalized_payload`; la decisión queda normativa para `0032`.
- Los índices parciales V2 permiten coexistencia sin fusionar findings
  históricos; la medición de costo se hará en disposable.
- Manifest bytes y envelope bytes son preferibles a JSONB para que el hash
  corresponda exactamente a una representación autoritativa.
- Tablas hijas de members y cadenas hash versionadas escalan mejor que listas
  en headers y permiten verificación independiente en Python y PostgreSQL.

### DESCONOCIDO

- El tiempo exacto de creación/validación de índices con volúmenes de cada
  despliegue; se medirá antes de rollout y no cambia el schema objetivo.
- El tamaño TOAST real de futuros artifacts multi-scanner; los límites y
  externalización ya evitan que sea una decisión física abierta.
- El costo físico de persistir y recorrer millones de members en cada entorno;
  la fórmula, memoria constante, límites, chunks y schema ya están cerrados y
  se medirán en disposable.
- Las authorities/manifests universales de Tenable, Greenbone y Persistent
  Pentest; su ausencia bloquea esos adapters V2, no `0032`.

No quedan decisiones físicas fundamentales abiertas para programar
`20260829_0032`.
