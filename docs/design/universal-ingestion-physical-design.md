# Diseño físico — Fundamento universal de Importaciones

| Campo | Valor |
| --- | --- |
| Versión | `0.7` |
| Fecha | `2026-09-13` |
| Estado | `PARCHE FINAL MULTIESCÁNER PARA REVISIÓN EXTERNA` |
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

**Veredicto documental: pendiente de nueva auditoría externa read-only.** Este
parche no aprueba la implementación pausada ni autoriza reanudarla. La
representación canónica, identity V2, multi-CVE, timestamps, Snapshot V2,
RLS/ACL, upgrade y downgrade quedan sujetos a los gates de la sección 29.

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

La revisión externa encontró contradicciones normativas en la versión 0.3. La
versión 0.4 las resuelve mediante las reglas de precedencia y trazabilidad de
las secciones 24 a 30. La incompatibilidad conocida del manifest Persistent
Pentest permanece diferida y no se intenta resolver en `0032`.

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
tipadas. El envelope se persiste en `bytea` como los bytes producidos por
`TIVM_CANONICAL_JSON_V1`, definido en D2 §20, no como JSONB:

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
| `source_record_fingerprint_version` | `smallint` | nullable | reservado; `NULL` obligatorio en `0032` |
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

En la infraestructura histórica de `0032/V1`, el check de occurrence exige
exactamente una política: `STRONG_ID` lleva solo
`occurrence_identity_version`; `FINGERPRINT` lleva solo
`occurrence_fingerprint_version`. Nunca admite ambos o ninguno. Los contratos
posteriores con estrategia `NONE` pertenecen al delta de §33 y no convierten
esta restricción histórica en una regla futura.

`0032` puede insertar únicamente `QUALYS_QID_CATALOG` registry V1.
`QUALYS_SCAN_REPORT_CSV_V1` queda rotulado **HISTÓRICO NO IMPLEMENTABLE — NO
CONSTITUYE MANIFEST OPERATIVO**: la reconstrucción de 33 columnas no representa
ningún perfil Qualys real y `0032` no la siembra. No puede crearse, registrarse,
activarse, vincularse ni implementarse después para «completar» `0032`; tampoco
habilita un adapter, source instance o binding productivo. Los perfiles Qualys
reales siguen la unidad formato×perfil de D2 §22 y §29 de este documento. No se
crean entries Tenable, Greenbone o Persistent Pentest. Para estos, optar a V2
devuelve `UNSUPPORTED_SOURCE_CONTRACT` hasta una revisión posterior con contrato
exacto y evidencia propia.

El modelo futuro es híbrido: el manifest declarativo fija mappings, aliases,
límites, selectores y versiones; parser y normalizadores viven en código
revisado. Hashes y suite de conformidad ligan ambos. No se convierten todos los
parsers en datos. La activación V2 exige coincidencia exacta entre descriptor,
código revisado y source contract. Un payload tenant no elige authority.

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
produce conflicto. El downgrade exige cero receipts/eventos de catálogo y el
seed authority exactamente en estado/version inicial, además de las demás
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

`0032` crea la tabla vacía. El manifest Qualys no se siembra en `0032`; no
existe binding ni adapter Qualys. Tenable, Greenbone,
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
| `exposure_identity_version` | `smallint` | nullable | `1` solo si construible |
| `exposure_identity_sha256` | `bytea` | nullable | 32 bytes solo si construible |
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
- una row `PROCESSABLE` exige definition, exposure, source asset y exactamente
  una identidad de occurrence; una row `NOT_PROCESSABLE` admite cualquiera de
  esos pares en null con basis e issue explícitos;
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

Todas las preimágenes de esta sección usan exclusivamente la gramática
autocontenida `TIVM_IDENTITY_BINARY_V1` de §25.6. Los textos son exactamente
los bytes UTF-8 estrictos ya producidos por el normalizador contractual del
campo: la preimagen no aplica NFKC, casefold, trim, normalización de whitespace
ni ninguna otra transformación Unicode. Cada fórmula usa `0x00` entre domain
separator e identity version y rechaza cualquier input que no pueda codificarse
con la gramática.

### 6.1 Definition identity V1

Con ID estable:

```text
SHA-256(
  ascii("TIVM/DEFINITION_IDENTITY") || 0x00 || uint16_be(1)
  || lp_utf8(definition_authority_key)
  || lp_utf8(normalized_source_definition_id)
)
```

Sin ID estable, la fórmula normativa futura es:

```text
SHA-256(
  ascii("TIVM/DEFINITION_IDENTITY") || 0x00 || uint16_be(1)
  || lp_utf8(definition_authority_key)
  || lp_utf8(definition_kind)
  || uint16_be(semantic_fingerprint_version)
  || sha256_bytes(semantic_fingerprint)
)
```

`0032` no calcula semantic fingerprint; por tanto materializa basis
`UNAVAILABLE`, hash null e issue. No publica un Finding V2 sin definition
identity. Una migración posterior podrá admitir basis `SEMANTIC` relajando el
check, sin actualizar filas existentes.

### 6.2 Exposure identity V1

```text
SHA-256(
  ascii("TIVM/EXPOSURE_IDENTITY") || 0x00 || uint16_be(1)
  || field("port", port_state, port_value, UINT16)
  || field("transport_protocol", transport_protocol_state,
           transport_protocol_value, UTF8_STRING)
  || field("application_service", application_service_state,
           application_service_value, UTF8_STRING)
  || field("url", url_state, url_value, UTF8_STRING)
  || field("tls_enabled", tls_enabled_state, tls_enabled_value, BOOLEAN)
  || field("protocol_name", protocol_name_state, protocol_name_value,
           UTF8_STRING)
  || field("protocol_version", protocol_version_state,
           protocol_version_value, UTF8_STRING)
)
```

`field()` es exactamente la construcción de §25.6.4. La proyección
`EMPTY_EQ_ABSENT`, cuando el manifest la autoriza para el campo, sustituye solo
el token de `EMPTY`/`ABSENT` por `0x06` y conserva longitud de valor cero.
`source_indicator` se conserva, pero no participa porque no es una semántica
universal normalizada. `INVALID` impide construir la identidad; no se convierte
en `ABSENT`.

### 6.3 Source asset identity V1

`source_asset_identity_v1` identifica el conjunto de identificadores de activo
que el manifest declara participante en replay. No es el UUID de Asset ni
autoriza merge automático.

```text
SHA-256(
  ascii("TIVM/SOURCE_ASSET_IDENTITY") || 0x00 || uint16_be(1)
  || uint16_be(selector_count)
  || for selector in manifest_order:
       lp_utf8(identifier_type)
       || presence_token(identity_presence_state)
       || uint16_be(present_value_count)
       || for value in sorted_present_values:
            namespace_presence_token(identifier_namespace_state)
            || optional_lp_utf8(namespace)
            || lp_utf8(normalizer_key)
            || uint16_be(normalizer_version)
            || lp_utf8(normalized_value)
)
```

El manifest fija selectores, orden de tipos, namespace permitido, normalizador,
cardinalidad mínima/máxima y si `ABSENT`, `EMPTY` o `NOT_APPLICABLE` son
admisibles. Dentro de cada selector, valores `PRESENT` se deduplican y ordenan
por los bytes completos de su `value_entry` —desde
`namespace_presence_token` hasta `lp_utf8(normalized_value)`—. El estado forma
parte de los bytes; `INVALID` nunca entra. Si un selector participante es
inválido, excede cardinalidad o no satisface su mínimo, no se construye hash y
la observación es `NOT_PROCESSABLE`.
`namespace_presence_token` distingue ausencia de namespace de un namespace
presente; un namespace presente vacío es inválido. No se usa string sentinel.

`identity_strength` no entra en los bytes porque es política de resolución, no
identidad. El helper verifica que la strength materializada coincida con el
manifest. Identificadores `WEAK` o `CONTEXTUAL` pueden preservarse y participar
si el manifest lo declara, pero nunca crean por sí solos un merge de Asset.

Qualys V1 fija exactamente un selector requerido `IP_ADDRESS`, namespace
ausente, normalizador `IP_CANONICAL_V1`, cardinalidad 1..16 y orden por bytes
completos del `value_entry` ya normalizado. Si existieran varias IP en una
observación lógica, todas se deduplican y ordenan. `FQDN`, `DNS_NAME` y
`NETBIOS` se conservan en el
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
`staging_canonical_observations` y forma parte del record member de Snapshot
V2; no se serializa dentro del envelope. Sus inputs sí proceden exclusivamente
del envelope. Excluye artifact, nombre de archivo, batch, import, fila, locator,
clasificación y severidad; dividir o renombrar el archivo no lo cambia.

### 6.4 Finding identity V2

```text
SHA-256(
  ascii("TIVM/FINDING_IDENTITY") || 0x00 || uint16_be(2)
  || uuid_bytes(tenant_id)
  || uuid_bytes(resolved_asset_id)
  || sha256_bytes(definition_identity_v1)
  || sha256_bytes(exposure_identity_v1)
)
```

El scope criptográfico incluye tenant y asset resuelto. Todo lookup e índice
exige `(tenant_id, asset_id, finding_identity_scheme,
finding_identity_version, finding_identity_sha256)`. No contiene `finding_type`,
clasificación, severidad, CVE, fechas, evidencia, Observation UUID, artifact,
batch, fila o locator.

### 6.5 Occurrence, replay y record

Esta sección fija exclusivamente los bytes históricos de `0032`/V1 y sus
golden vectors. Su inclusión de `manifest_key/version` no es la fórmula de los
contratos posteriores a la enmienda multiescáner: para ellos gobiernan D2
§22.7 y D3 §33.2, con `occurrence_semantics_key/version` independiente del
manifest técnico.

> **HISTÓRICO CONGELADO — 0032/V1 — NO REUTILIZABLE EN CONTRATOS FUTUROS.**
> Las dos preimágenes siguientes describen únicamente los bytes congelados de
> `0032/V1`; no constituyen una alternativa a las fórmulas futuras de §33.2.

Con occurrence ID fuerte:

```text
SHA-256(
  ascii("TIVM/SOURCE_OCCURRENCE_IDENTITY") || 0x00 || uint16_be(version)
  || uuid_bytes(source_instance_id)
  || lp_utf8(source_namespace)
  || lp_utf8(manifest_key)
  || uint16_be(manifest_version)
  || lp_utf8(normalized_source_occurrence_id)
)
```

Su scope de unicidad es `(tenant_id, source_instance_id,
source_namespace, version, hash)`. Sin ID fuerte, la fórmula incorpora el
manifest exacto dentro de los bytes:

```text
SHA-256(
  ascii("TIVM/SOURCE_OCCURRENCE_FINGERPRINT") || 0x00
  || uint16_be(fingerprint_version)
  || lp_utf8(manifest_key)
  || uint16_be(manifest_version)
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
  || sha256_bytes(definition_identity_sha256)
  || sha256_bytes(source_asset_identity_sha256)
  || sha256_bytes(exposure_identity_sha256)
  || presence_token(PRESENT)
  || lp_utf8(last_seen_at.local_datetime)  # YYYY-MM-DDTHH:MM:SS
  || lp_utf8(zone_basis)

qualys_source_occurrence_fingerprint_v1 =
SHA-256(
  ascii("TIVM/SOURCE_OCCURRENCE_FINGERPRINT") || 0x00 || uint16_be(1)
  || lp_utf8("QUALYS_SCAN_REPORT_CSV_V1")
  || uint16_be(1)
  || qualys_occurrence_bytes_v1
)
```

Qualys V1 fija `occurrence_strategy=FINGERPRINT`. `Last Detected` es obligatorio
y tiene precisión de segundos; ausencia o parse inválido impide el hash.

En `0032`, cada manifest declara exactamente `STRONG_ID` o `FINGERPRINT`, nunca
ambos ni ninguno. Toda canonical observation `PROCESSABLE` materializa exactamente el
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

`source_record_fingerprint_version/sha256` permanece `NULL` y bloqueado por
check en `0032`; queda reservado a una correlación contractual futura distinta
de occurrence y no decide replay V2. `validation_fingerprint`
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
| `materialization_fingerprint_version` | `smallint` | `1`, derivado server-side |
| `materialization_fingerprint_sha256` | `bytea` | fórmula de §27.4, 32 bytes |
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
| `materialization_fingerprint_version` | `smallint` nullable | `1`, derivado server-side |
| `materialization_fingerprint_sha256` | `bytea` nullable | fórmula de resolución §27.4.1 |
| `state` | `varchar(16)` | `PENDING` o `MATERIALIZED` |
| `version_no` | `bigint` | 1; sube a 2 al materializar |
| `created_at`, `materialized_at` | `timestamptz` | shape por estado |

Un trigger permite solo `PENDING → MATERIALIZED`, con optimistic lock
`version_no=1`; luego rechaza UPDATE/DELETE. La transición valida que el asset
sea el mismo de `staging_records`, exige Snapshot V2 FINALIZED y calcula
Finding identity desde el objeto tipado. Ninguna función pública acepta un hash
de materialización aportado por el caller. La función toma lock `FOR UPDATE` de
batch, Snapshot, staging y asset en ese orden. Esta tabla no pertenece a los
manifests congelados: es el resultado posterior que consume la comparación
histórica.

### 6.8 Inventario de hashes y unicidad

Las filas de occurrence ligadas a manifest en este inventario son
**HISTÓRICO CONGELADO — 0032/V1 — NO REUTILIZABLE EN CONTRATOS FUTUROS**.
Los contratos posteriores usan `occurrence_semantics_key/version` y las
preimágenes exactas de §33.2; cambiar solo una versión técnica no cambia replay.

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
| Source record | `source_record_fingerprint_sha256` | futura | no decide replay V2 | no ejecutado en `0032` | null obligatorio |
| Semantic definition | `semantic_fingerprint_sha256` | futura | null y no indexada en `0032` | no ejecutado | identity unavailable |
| Classification materialization | `result_manifest_sha256` | 1 | PK 1:1 canonical | pre-Snapshot | ninguno |
| Classification decision fingerprint | `staging_classification_materializations.materialization_fingerprint_sha256` | 1 | PK 1:1 canonical; no caller input | pre-Snapshot | ninguno |
| Resolution materialization | `staging_universal_resolutions.materialization_fingerprint_sha256` | 1 | PK 1:1 post-Snapshot; no caller input | resolución | null hasta match |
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
  tenant_id, asset_id, finding_identity_scheme,
  finding_identity_version, finding_identity_sha256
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
| `canonical_records` | `integer` | no null | `=total_records` |
| `processable_records` | `integer` | no null | `>=0` y `<=canonical_records` |
| `not_processable_records` | `integer` | no null | `canonical_records - processable_records` |
| `not_evaluable_records` | `integer` | no null | `>=0` y `<=canonical_records`; no se confunde con resultado `NOT_EVALUATED` |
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
  || uint16_be(chain_version)
  || uint64_be(member_count)
)

membership_chain_state_i =
SHA-256(
  membership_chain_state_(i-1)
  || uint64_be(member_sequence_i)
  || uint32_be(octet_length(member_bytes_i))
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
4. un verificador independiente puede reproducir las tres raíces con la misma
   especificación; esa capacidad no introduce parámetros de root en la
   frontera pública ni vuelve autoritativo un valor externo;
5. `complete_technical_snapshot_v2` abre cursores PostgreSQL en el orden
   contractual y recalcula de principio a fin las tres cadenas: inicializa
   `state_0` con chain version y conteo, exige secuencias continuas, vuelve a
   hashear cada `member_bytes` persistido y mantiene solo el estado anterior;
6. la función controlada compara cada root recalculado con el que ella misma
   incorpora al header, además de conteos, secuencias, cobertura 1:1 y cada
   hash generated; no recibe un root esperado del caller;
7. solo si todo coincide cambia a FINALIZED/version 2 y retorna la fila;
8. cualquier diferencia o fallo revierte sellado, Snapshot y members.

El trigger permite solo BUILDING→FINALIZED cambiando exclusivamente state,
finalized_at y version; bloquea DELETE y toda mutación posterior. No hay
supersedencia V2. Un retry con mismos bytes devuelve el snapshot; mismos
identificadores con payload distinto producen correlation conflict.
La operación usa `ingestion.command_receipts` vigente con command type
`FINALIZE_TECHNICAL_SNAPSHOT_V2`. La función controlada construye server-side
su request fingerprint final con batch, expected versions, tres roots, hashes
de los cuatro headers y conteos; ninguno de esos derivados se acepta desde el
caller. No requiere otra tabla de receipts.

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
El lookup exige igualdad de tenant, asset resuelto, scheme, version y hash.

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
obtienen de la canonical row inmutable mediante lineage tenant-aware
obligatorio. La canonical row y sus timestamps no pueden eliminarse mientras
una Observation los referencie. Observation UUID continúa opaco,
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
| `SOURCE_ASSET_IDENTITY_UNAVAILABLE` | ERROR/CANONICALIZE | `NOT_PROCESSABLE`; source asset y occurrence dependiente pueden quedar null |
| `OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE` | ERROR/CANONICALIZE | `NOT_PROCESSABLE`; publicación prohibida |
| `CLASSIFICATION_PROJECTION_NOT_EVALUABLE` | WARNING/CLASSIFY | abstención, no resolver |
| `SOURCE_TIMEZONE_UNSPECIFIED` | INFO/CANONICALIZE | procesable; instante global no evaluable |
| `SOURCE_TIMESTAMP_INCONSISTENT` | ERROR/CANONICALIZE | `OBSERVATION_NOT_PROCESSABLE` si afecta un ancla/orden obligatorio; en otro caso proyección no evaluable e issue |
| `EVIDENCE_EXTERNALIZED` | INFO/VALIDATE | procesable por referencia |
| `MULTIPLE_CVE_ASSOCIATIONS` | INFO/CANONICALIZE | N referencias, una Observation |

`NOT_PROCESSABLE` es estado de observación. `NOT_EVALUABLE` es estado de
proyección. `NOT_EVALUATED` es resultado porque el motor no existe en `0032`.
Review es workflow posterior; warning/info son severidades de issue. No se
crea ledger global ni se incluye tenant en registry/manifests globales.

La allowlist y la relación 1:1 mínima entre `basis_codes`, issues obligatorios
e identidades nullable son las de D2 §21.3.1. El error operativo
`SNAPSHOT_V2_LIMIT_EXCEEDED` no es `staging_issue`, issue de envelope ni
`basis_code`: la función controlada lo devuelve/registra en su receipt al
fallar el límite físico, conserva staging/evidencia y no finaliza Snapshot.

## 13. Evidencia y artifacts

La infraestructura vigente de `ingestion.ingestion_artifacts` conserva
artifact SHA-256, storage provider/reference, status y aislamiento tenant. En
`0032` se reutiliza; no se crea otro almacén.

Para V2:

- para contratos posteriores a D2 §22, `raw_record_sha256` cubre el slice
  exacto de bytes del artifact original y nunca una reserialización; los hashes
  congelados de `0032` conservan solo su significado histórico;
- `evidence_sha256` del envelope cubre evidencia completa según manifest;
- evidencia inline sanitizada tiene límite independiente de 4.096 bytes UTF-8;
- texto semántico tiene límites por campo definidos por manifest y hard ceiling
  global de 16.384 bytes UTF-8 por campo, sin truncamiento;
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

Todas fijan `SET search_path=pg_catalog,pg_temp` con `pg_temp` al final,
califican schemas, revocan PUBLIC,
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
| Root/header interno falsificado o member alterado | recálculo PostgreSQL completo bajo barrier EXCLUSIVE | rollback de Snapshot, members y sellado |

Los advisory keys se construyen con domain estable y UUIDs completos; no son la
única defensa. PKs/unique constraints deciden el resultado final.

### 15.1 Scope exacto de unicidad

La descripción «manifest dentro del hash» para occurrence es
**HISTÓRICO CONGELADO — 0032/V1 — NO REUTILIZABLE EN CONTRATOS FUTUROS**.
Los índices futuros conservan el scope de unicidad, pero su hash de occurrence
se calcula exclusivamente conforme a §33.2, sin manifest técnico en la
preimagen.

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
| `uq_findings_identity_v2` | tenant + asset + scheme + Finding identity version/hash | un Finding universal, sin classification |
| `uq_obs_occ_identity_v2` | tenant + source instance + namespace + occurrence identity version/hash; strategy strong | un occurrence fuerte publicado |
| `uq_obs_occ_fingerprint_v2` | tenant + source instance + namespace + occurrence fingerprint version/hash; strategy fingerprint | un fallback publicado; para `0032/V1`, manifest dentro del hash histórico; contratos futuros usan §33.2 sin versión técnica |
| `uq_technical_snapshots_v2_batch` | tenant + batch | un Snapshot V2 |
| `uq_tech_snapshot_v2_record_staging` | tenant + snapshot + staging record | membresía record exacta |
| `uq_tech_snapshot_v2_issue_id` | tenant + snapshot + staging issue | membresía issue exacta |
| `uq_observation_references_exact` | tenant + Observation + type + authority + namespace + normalized value | CVE atribuido una vez |

Todo identifier V2 tiene source instance no null. Un
`identifier_namespace NULL` se compara con `NULLS NOT DISTINCT`, no con
sentinel; esto no relaja `source_namespace`, que es obligatorio. Los uniques strong no incluyen IP,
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
4. crear las cinco tablas globales, lifecycle functions/triggers, el seed
   authority `QUALYS_QID_CATALOG` exacto, ningún manifest y bindings vacíos;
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
14. validar el seed authority, cero manifests/bindings, FKs, checks, chain
   version, roots reproducibles, RLS/FORCE,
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
- cualquier manifest, cualquier authority distinta del seed exacto propio de
  `0032`, o el seed cuyo status/version/hash no sea el inicial;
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
9. comprueba que manifests esté vacío, elimina el seed authority Qualys exacto
   tras verificar status, version y hash inicial, y luego elimina
   manifests/registry con `RESTRICT`;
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
| Qualys | Infraestructura declarada, sin adapter/manifest | Cada formato/perfil real requiere contrato nuevo bajo §29; nunca el descriptor histórico de 33 columnas |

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
| Replay incorrecto en `0032/V1` — histórico congelado, no reutilizable en contratos futuros | fecha posterior omitida | perder Observation | fingerprint histórico con ancla de manifest | Qualys V1 reobservación |
| Scope fallback divergente en `0032/V1` — histórico congelado, no reutilizable en contratos futuros | manifest fuera de hash/índice V1 | replay cross-version V1 | key/version dentro de bytes V1 | versiones históricas de manifest |
| Replay incorrecto en contratos futuros | cambio técnico tratado como cambio semántico | falso `REOBSERVED` | misma `occurrence_semantics_key/version` y mismos bytes/ID producen el mismo hash de §33.2 | cambio compatible de parser, mapping, manifest o contrato |
| NULL en unique V2 | source scope null | duplicados | source instance obligatorio + NULLS NOT DISTINCT | null negativo |
| IP tratada como strong | resolver fusiona Assets por IP | merge incorrecto | strength CONTEXTUAL + fuera de unique strong | dos Assets, misma IP |
| Snapshot manifest gigante | lista en bytea | límite/DoS | member tables + cadena hash streaming | 10M boundary |
| Root suministrado falso | aplicación controla integridad | snapshot incompleto | recálculo PostgreSQL y comparación triple | root/header falso |
| Member alterado/reordenado | manipulación antes de finalizar | membresía falsa | hash por member + sequence uint64 + cadena V1 | alteración/gap/duplicado |
| Binding inyectado | manifest desde payload tenant | authority falsa | FK SourceContract→binding y lookup server-side | payload manipulado |
| Evidencia perdida | inline demasiado grande | auditoría incompleta | artifact/ref/hash, sin truncate | >4096 bytes inline y ceiling privado de 64 MiB |
| Timestamp inventado | asumir UTC | orden falso | timestamp without TZ + UNSPECIFIED checks | no instant UTC |
| Authority falsa | payload tenant | colisión global | registry+manifest exacto | authority no autorizada |
| Downgrade destructivo | objetos con filas | pérdida | preflight total + RESTRICT | downgrade bloqueado |
| DoS JSON/celda/artifact | tamaño no acotado | memoria/locks | límites separados, streaming adapter futuro, TOAST | límites boundary |
| Migración parcial | DDL/grants incompletos | schema inseguro | transacción Alembic + postchecks | fallo inyectado |
| Cache suspendida | identidad/regla stale | decisión incorrecta | `0032` no contiene reglas; snapshots materializados | regresión futura |

## 21. Matriz de pruebas de `0032/V1` y contratos futuros

Las pruebas heredadas de §§21.1–21.6 que nombran el manifest Qualys V1 o hacen
variar occurrence por `manifest_key/version` quedan calificadas expresamente
como **HISTÓRICO CONGELADO — 0032/V1 — NO REUTILIZABLE EN CONTRATOS FUTUROS**.
Solo describen la norma y los golden vectors congelados de `0032/V1`.
Las expectativas rotuladas «contratos futuros» en esta sección y las fórmulas
binarias de §33.2 son la única familia normativa futura.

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
- **HISTÓRICO CONGELADO — 0032/V1 — NO REUTILIZABLE EN CONTRATOS
  FUTUROS:** Last Detected local cambia el occurrence fingerprint Qualys V1;
- **HISTÓRICO CONGELADO — 0032/V1 — NO REUTILIZABLE EN CONTRATOS
  FUTUROS:** manifest key/version cambian el occurrence fingerprint fallback
  de `0032/V1`;
- contratos futuros: un cambio técnico compatible de manifest, parser,
  mapping o versión técnica del contrato conserva la misma source occurrence
  identity/fingerprint cuando no cambian source instance, namespace,
  `occurrence_semantics_key/version` y el ID normalizado o
  `occurrence_semantic_bytes`;
- contratos futuros: nombre de archivo, digest del artifact completo, número
  o posición de fila e ID de batch/importación no participan en la preimagen;
- contratos futuros: cambiar `occurrence_semantics_version` exige una
  transición semántica explícita y produce otra identity/fingerprint;
- strategy strong/fingerprint exige exactamente un par version/hash;
- múltiples CVE ordenados/deduplicados, límite 64 y rechazo 65;
- evidencia semántica e inline con límites independientes.

### 21.2 Migración

- base nueva hasta `0032` y `0031→0032`;
- único head, metadata ORM y `alembic check`;
- upgrade con staging/findings/observations poblados sin cambios de filas;
- hashes Snapshot V1 antes/después idénticos;
- checks/FKs NOT VALID validados;
- seed authority Qualys exacto, cero manifests y cero bindings;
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
- source instance o source namespace V2 null/vacío: rechazo antes de identidad;
- retiro concurrente de authority/manifest y optimistic lock stale;
- `complete_technical_snapshot_v2` recalcula con cursor y coincide con Python
  para cero/uno/múltiples members según cardinalidad contractual;
- members/roots detectan primer/último/intermedio alterado, omisión, adición,
  reordenamiento, repetición, sustitución y conteo incorrecto;
- gap de secuencia se rechaza antes de FINALIZED;
- root interno distinto del recálculo o header falso revierte Snapshot,
  members y sellado;
- varios chunks producen la misma raíz que una secuencia continua y el cálculo
  PostgreSQL mantiene memoria constante por iteración;
- IP coincidente en dos Assets no los fusiona; `SOURCE_ASSET_ID` strong conserva
  unicidad dentro del scope aprobado;
- boundaries: 10.000.000 records aceptados solo con manifest configurado a ese
  máximo, 10.000.001 rechazados; member/header justo en límite y límite+1;
- identity V2 concurrente;
- rollback parcial/fallo inyectado;
- correlation replay igual y payload distinto.

### 21.4 Integración focalizada

- Snapshot V1 intacto y workflow V1 sin cambio;
- Snapshot V2 con `NOT_EVALUATED` por canonical row;
- batch V2 solo mediante binding efectivo resuelto desde source contract;
- replay devuelve Observation; reobservación crea UUID nuevo; nuevo crea
  Finding V2;
- **HISTÓRICO CONGELADO — 0032/V1 — NO REUTILIZABLE EN CONTRATOS
  FUTUROS:** replay bajo el mismo manifest V1; la misma entrada bajo otra
  versión histórica no colisiona;
- contratos futuros: cambiar solo `manifest_version`, parser, mapping o
  versión técnica del contrato devuelve la misma occurrence y no fabrica
  `REOBSERVED`;
- contratos futuros: cambiar `occurrence_semantics_version` sigue una
  transición explícita y produce una occurrence identity/fingerprint distinta;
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
| Otra manifest version en `0032/V1` — **HISTÓRICO CONGELADO — 0032/V1 — NO REUTILIZABLE EN CONTRATOS FUTUROS** | Bytes/hash históricos distintos y sin colisión de unique |
| Contrato futuro: cambio técnico compatible, semántica idéntica | Misma source occurrence identity/fingerprint; no crea `REOBSERVED` |
| Contrato futuro: cambia `occurrence_semantics_version` | Transición semántica explícita; identity/fingerprint diferente |
| Contrato futuro: cambia `manifest_version` sin cambio semántico | Occurrence inalterada |
| Identifier V2 con source instance null | Rechazo por check |
| Source namespace null o vacío | Rechazo; la columna y las preimágenes exigen 1..128 bytes UTF-8 |
| Identifier débil igual en dos Assets | No merge automático ni unique strong |
| Batch de 10,000,000 records | Root streaming verificable sin lista en header |
| Batch de 10,000,001 records | Rechazo explícito, sin truncamiento |
| Python/PostgreSQL con 0, 1 y N members | Mismo root cuando la cardinalidad contractual lo permite |
| Alterar primer/intermedio/último member | Root distinto |
| Omitir/agregar/reordenar/repetir/sustituir member | Root distinto |
| Sequence gap | Rechazo antes de FINALIZED |
| Member count incorrecto | Rechazo antes de FINALIZED |
| Root interno distinto del recálculo o header falso | Rollback de Snapshot, members y SEALED |
| Misma secuencia en uno o varios chunks | Mismo root; la cadena nunca se reinicia |
| Cálculo de cadena | Memoria constante por iteración, sin arrays/string_agg/extensiones |
| Payload tenant elige manifest | Ignorado/rechazado; binding se resuelve por source contract |
| Binding/manifest/authority no efectivo | `UNSUPPORTED_SOURCE_CONTRACT` |
| Downgrade con binding/member/event | Rechazo antes del primer DDL |

## 22. Alcance cerrado

| Incluido en `0032` | Diferido | Prohibido |
| --- | --- | --- |
| Registry/manifest lifecycle, binding infrastructure y seed authority Qualys | Manifests/bindings/adapters Qualys/Tenable/Greenbone/Persistent V2 | Authorities de clientes |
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

La conclusión de la versión 0.3 sobre ausencia de decisiones abiertas queda
sustituida por los gates y la trazabilidad de las secciones siguientes. Este
texto no autoriza programar ni reanudar `20260829_0032`.

## 24. Precedencia del parche y tabla normativa única de límites

Las secciones 24 a 31 de la versión 0.4 sustituyen cualquier regla incompatible
de las secciones 1 a 23. D2 define el objeto lógico y
`TIVM_CANONICAL_JSON_V1`; D3 define persistencia, bytes de miembros/headers y
gates físicos; D4 solo describe reglas futuras. D3 no depende de una sección no
aprobada de D4 para que `0032` sea válido. Ningún texto de la versión 0.4
autodeclara aprobado el conjunto ni la implementación existente.

Esta es la única tabla normativa de límites. Toda cifra anterior incompatible
queda sustituida.

| Recurso | Default operativo | Configurable por manifest | Hard ceiling físico | Unidad/efecto |
| --- | ---: | ---: | ---: | --- |
| Registros por batch | 1.000.000 | 1..10.000.000 | 10.000.000 | registros lógicos; superar el contrato rechaza el batch, sin omitir filas |
| Issues por Snapshot | según datos | no | 50.000.000 | filas; falla cerrado |
| Identifiers por Observation | hasta 64 | menor sí | 64 | elementos normalizados |
| CVE por Observation | hasta 64 | menor sí | 64 | elementos normalizados |
| Evidencia sanitizada inline | 4.096 | menor sí | 4.096 | bytes UTF-8; exceso externaliza, no trunca ni cambia processability por sí solo |
| Evidencia privada en `0032` | hasta el artifact | menor sí | 67.108.864 | bytes por artifact Qualys V1; referencia + tamaño + SHA-256 |
| String semántico | 16.384 | menor sí | 16.384 | bytes UTF-8 por campo; título conserva límite menor de 500 caracteres |
| Definición semántica agregada | 196.608 | menor sí | 196.608 | bytes UTF-8 sumados antes de escaping |
| Envelope | 1.048.576 | menor sí | 1.048.576 | bytes de `TIVM_CANONICAL_JSON_V1` |
| Member canonical/classification | 2.048 | no | 2.048 | bytes canónicos |
| Member issue | 4.096 | no | 4.096 | bytes canónicos |
| Cada header | 65.536 | no | 65.536 | bytes canónicos |
| Chunk de transporte | 1.000 | menor sí | 1.000 | filas; no cambia roots |
| Memoria de trabajo del helper | 8.388.608 | menor sí | 8.388.608 | bytes por operación streaming |

Peor caso contractual del envelope: 32.768 bytes de schema/provenance, 196.608
de definición, 196.608 de identifiers/selectores, 32.768 de exposición y
timestamps, 4.096 inline, 65.536 de issues derivados acotados, 4.096 de CVE y
65.536 de estructura/escaping: 598.016 bytes. El hard ceiling de 1.048.576 deja
450.560 bytes de margen y contiene el schema completo. Los issues de batch no
se embeben todos en cada envelope: cada envelope incorpora exactamente el
subconjunto completo de `staging_issues` de su observación, mientras la
colección batch-wide completa vive también en `staging_issues` y su
submanifest. Los 65.536 bytes del desglose son una reserva de dimensionamiento,
no un límite que autorice selección o truncamiento. Si el conjunto completo
supera 64 elementos o hace que el envelope exceda 1.048.576 bytes, falla
cerrado con `SNAPSHOT_V2_LIMIT_EXCEEDED`, no se crea envelope parcial y no se
finaliza Snapshot; staging y evidencia privada permanecen conservados. Esta
falla física no se materializa como `NOT_PROCESSABLE`.

Un límite se evalúa en la unidad indicada. Caracteres y bytes no son
intercambiables. El límite de columna es enforcement físico; el de manifest
puede ser menor pero nunca mayor al hard ceiling. Evidencia superior a inline
usa custodia privada íntegra y verificable. Un objeto externo mayor de 64 MiB
requiere revisión futura de storage/retención y otro manifest; no se habilita
por configuración tenant.

## 25. Bytes normativos de miembros y headers

Todos los objetos de esta sección se serializan exactamente con
`TIVM_CANONICAL_JSON_V1`. No se acepta una variante equivalente por `jsonb`.
UUID y hashes usan la representación JSON definida en D2 §20.3; contadores son
enteros; no hay `null`. Un par opcional version/hash usa exactamente
`{"state":"ABSENT"}` o
`{"sha256":"<64 hex lowercase>","state":"PRESENT","version":<int>}`.

### 25.1 `canonical_member_bytes`

Objeto cerrado, domain `TIVM/SNAPSHOT_V2/CANONICAL_MEMBER`, versión 1 y estas
claves exactas:

| Clave | Tipo/regla |
| --- | --- |
| `domain` | literal anterior |
| `canonical_member_version` | entero `1` |
| `record_sequence` | entero 1..10.000.000 |
| `staging_record_id` | UUID canónico |
| `canonical_envelope_sha256` | hash hex |
| `processability_state` | `PROCESSABLE` o `NOT_PROCESSABLE` |
| `definition_identity` | par opcional |
| `exposure_identity` | par opcional |
| `source_asset_identity` | par opcional |
| `occurrence_strategy` | `STRONG_ID` o `FINGERPRINT`, aun si no pudo construirse |
| `source_occurrence_identity` | par opcional; solo para estrategia strong procesable |
| `source_occurrence_fingerprint` | par opcional; solo para fallback procesable |
| `source_record_fingerprint` | `ABSENT` obligatorio en `0032` |

`PROCESSABLE` exige presentes definition/exposure/source asset y exactamente
el par de occurrence de su estrategia. `NOT_PROCESSABLE` permite cualquiera de
ellos ausente y conserva la causa en envelope/issues. Tamaño 1..2.048 bytes.

### 25.2 `classification_member_bytes`

Objeto cerrado con: `domain="TIVM/SNAPSHOT_V2/CLASSIFICATION_MEMBER"`,
`classification_member_version=1`, `record_sequence`, `staging_record_id`,
`projection_state`, `evaluation_result="NOT_EVALUATED"`,
`result_contract_version=1`, `result_manifest_sha256`,
`materialization_fingerprint_version=1` y
`materialization_fingerprint_sha256` (son los de clasificación y se proyectan
desde la tabla de clasificación). En `0032` no se admite otro resultado ni
un fingerprint del caller. Tamaño 1..2.048 bytes.

### 25.3 `issue_member_bytes`

Objeto cerrado con: `domain="TIVM/SNAPSHOT_V2/ISSUE_MEMBER"`,
`issue_member_version=1`, `issue_sequence`, `staging_issue_id`,
`record_sequence` como `FieldValueV1<int>`, `phase`, `severity`, `code`,
`field_path` como `FieldValueV1<string>`, `disposition_effect`,
`safe_message_sha256` como hash hex obligatorio y `safe_details_sha256` como
par opcional de hash sin versión, exactamente `{"state":"ABSENT"}` o
`{"sha256":"<64 hex lowercase>","state":"PRESENT"}`. `issue_sequence` es
la posición continua 1..N después de ordenar por
`record_sequence ABSENT` primero, valor presente después, `occurred_at` y bytes
UUID. Es un orden total sobre el conjunto cerrado: UUID desempata cualquier
igualdad anterior. La secuencia es única batch-wide, dos issues del batch no
pueden compartirla y el array del envelope copia esa misma secuencia sin
renumeración local. `occurred_at` decide orden pero no se duplica en el member.
Tamaño 1..4.096 bytes.

### 25.4 Headers exactos

| Header/domain | Claves exactas adicionales a `domain` |
| --- | --- |
| Canonical `TIVM/SNAPSHOT_V2/CANONICAL_HEADER` | `algorithm="SHA-256"`, `canonical_manifest_version=1`, `canonical_schema_version=1`, `canonicalization="TIVM_CANONICAL_JSON_V1"`, `chain_version=1`, `compatibility_sha256`, `member_count`, `membership_root_sha256`, `total_records`, `canonical_records`, `processable_records`, `not_processable_records` |
| Classification `TIVM/SNAPSHOT_V2/CLASSIFICATION_HEADER` | `algorithm="SHA-256"`, `classification_manifest_version=1`, `chain_version=1`, `compatibility_sha256`, `evaluation_result="NOT_EVALUATED"`, `member_count`, `membership_root_sha256`, `projection_evaluable_records`, `not_evaluable_records`, `not_evaluated_records`, `result_contract_version=1` |
| Issue `TIVM/SNAPSHOT_V2/ISSUE_HEADER` | `algorithm="SHA-256"`, `issue_manifest_version=1`, `chain_version=1`, `compatibility_sha256`, `batch_seal_version=2`, `member_count`, `membership_root_sha256`, `warning_count`, `error_count` |
| Snapshot `TIVM/SNAPSHOT_V2/SNAPSHOT_HEADER` | `algorithm="SHA-256"`, `snapshot_manifest_version=1`, `snapshot_schema_version=2`, `tenant_id`, `batch_id`, `artifact_sha256`, `manifest_key`, `manifest_version`, `canonical_header_sha256`, `classification_header_sha256`, `issue_header_sha256`, `total_records` |

Cada header es un objeto cerrado de 1..65.536 bytes. `canonical_records =
total_records`, `processable_records + not_processable_records =
canonical_records`, `classification.member_count = canonical_records`,
`projection_evaluable_records + not_evaluable_records = canonical_records`,
`not_evaluated_records = canonical_records` y, en el issue header V1,
`member_count >= warning_count + error_count`. El conteo INFO se deriva
exclusivamente como `member_count - warning_count - error_count`; V1 no define,
serializa ni admite una clave `info_count`. Esta relación es exacta y no permite
inferir que INFO sea warning.

Todo campo `*_sha256` de un header es un string de 64 hex lowercase; todo UUID
usa D2 §20.3; `manifest_key` es ASCII allowlisted de 1..128 bytes;
`manifest_version` es entero 1..65.535; los conteos son enteros no negativos
dentro de D3 §24. Ninguna clave de header admite `null` ni omisión.

`compatibility_sha256` es SHA-256 de un objeto
`TIVM_CANONICAL_JSON_V1` cerrado con `domain="TIVM/SNAPSHOT_V2/COMPATIBILITY"`,
`compatibility_version=1`, `manifest_key`, `manifest_version`,
`authority_registry_version`, `source_contract_descriptor_sha256`,
`parser_descriptor_sha256`, `mapping_descriptor_sha256` y
`normalizer_manifest_sha256`. No contiene tenant, batch ni contadores. Los
tres headers usan exactamente el mismo digest.

`snapshot_sha256` es SHA-256 de `snapshot_manifest_bytes`, es decir, del
Snapshot header exacto. Principal, timestamps de creación/finalización,
Snapshot UUID y correlation ID quedan fuera por ser auditoría no determinista.

### 25.5 Cadena conservada

La fórmula de cadena de §11.2 se conserva sin cambios. `lp_utf8(domain)` usa
longitud en bytes; sequence usa `uint64`; tamaño usa `uint32`; el hash del
member son 32 bytes. Los member bytes provienen exclusivamente de los schemas
25.1–25.3. Python y PostgreSQL deben construir o verificar esos mismos bytes;
una representación JSON alternativa no es válida.

Los domains de miembro singular y cadena plural son deliberadamente distintos:
`TIVM/SNAPSHOT_V2/CANONICAL_MEMBER` identifica los bytes JSON de un miembro;
`TIVM/SNAPSHOT_V2/CANONICAL_MEMBERS` separa la cadena que agrega miembros. La
misma diferencia singular/plural aplica a `CLASSIFICATION_MEMBER(S)` e
`ISSUE_MEMBER(S)`. No son aliases y cambiar una letra cambia el hash.

### 25.6 Anexo normativo `TIVM_IDENTITY_BINARY_V1`

Esta es la única gramática de preimágenes binarias para las identidades de
§6/§27. Es autocontenida, prefix-free y no depende del código pausado. `||`
significa concatenación de los octetos de izquierda a derecha, sin separador
implícito. Un octeto tiene exactamente 8 bits. SHA-256 siempre recibe la
preimagen completa resultante y devuelve 32 octetos.

#### 25.6.1 Primitivas y anchos

| Construcción | Ancho/codificación exacta | Usos V1 |
| --- | --- | --- |
| `ascii(x)` | bytes ASCII 0x00..0x7f exactos; rechaza otro carácter | domain separators |
| `uint8_be(x)` | 1 octeto unsigned, rango 0..255 | booleanos y tokens |
| `uint16_be(x)` | 2 octetos unsigned big-endian, rango 0..65.535 | versiones, puerto, selector/value count, normalizer version |
| `uint32_be(x)` | 4 octetos unsigned big-endian, rango 0..4.294.967.295 | longitudes de UTF-8/value/member |
| `uint64_be(x)` | 8 octetos unsigned big-endian, rango 0..18.446.744.073.709.551.615 | member count y member sequence de la cadena |
| `uuid_bytes(x)` | exactamente 16 octetos RFC 9562 en network order | tenant, asset, source instance, batch/staging/Snapshot cuando la fórmula los nombre |
| `sha256_bytes(x)` | exactamente 32 octetos del digest; nunca hex textual | identidades/hashes embebidos |
| `lp_utf8(x)` | `uint32_be(octet_length(utf8(x))) || utf8(x)` | todo texto variable fuera de `field()` |

`utf8(x)` exige Unicode scalar values codificados en UTF-8 estricto, sin BOM,
surrogates ni secuencias inválidas/overlong. Usa exactamente el valor ya
producido por el normalizador contractual: no aplica NFKC, NFC, casefold, trim,
normalización de whitespace ni otra transformación. Un valor que no cumpla el
tipo, rango o límite contractual se rechaza antes de hashear.

#### 25.6.2 Tokens

| Construcción | Octeto exacto |
| --- | --- |
| `presence_token(PRESENT)` | `0x01` |
| `presence_token(EMPTY)` | `0x02` |
| `presence_token(ABSENT)` | `0x03` |
| `presence_token(INVALID)` | `0x04`, reservado para detección; nunca se emite en una identidad |
| `presence_token(NOT_APPLICABLE)` | `0x05` |
| proyección de identidad `EMPTY_EQ_ABSENT` | `0x06` tanto para `EMPTY` como para `ABSENT` |
| `namespace_presence_token(ABSENT)` | `0x00` |
| `namespace_presence_token(PRESENT)` | `0x01` |
| boolean `false` / `true` | `0x00` / `0x01` |

`EMPTY_EQ_ABSENT` no es un sexto estado del envelope. Solo una declaración de
manifest por campo puede proyectar los dos estados conservados al token
exclusivo `0x06`; raw y envelope permanecen sin cambios. `INVALID` siempre
aborta la identidad, aunque su token esté reservado para validar/rechazar una
entrada. Namespace `PRESENT` exige 1..128 bytes UTF-8 y va seguido por
`lp_utf8(namespace)`; namespace `ABSENT` no lleva bytes posteriores. Namespace
vacío, `INVALID` o `NOT_APPLICABLE` se rechaza. Por tanto:

```text
optional_lp_utf8(namespace) =
  empty_octet_string                    si namespace state = ABSENT
  lp_utf8(namespace)                    si namespace state = PRESENT
```

#### 25.6.3 Codificación de valores

| Codec | `value_bytes` exactos |
| --- | --- |
| `UTF8_STRING` | `utf8(valor_normalizado)` sin otro prefijo |
| `ENUM` | token ASCII exacto de la allowlist, sin otro prefijo |
| `BOOLEAN` | un octeto `0x00` o `0x01` |
| `UINT16` | `uint16_be(valor)` |
| `UUID` | `uuid_bytes(valor)` |
| `SHA256` | `sha256_bytes(valor)` |

Una fórmula que nombra directamente `lp_utf8`, `uuid_bytes` o
`sha256_bytes` usa esa primitiva y no vuelve a envolverla como `field()`. Un
componente requerido no admite ausencia. Un componente nullable solo se omite
o representa mediante token si la fórmula lo declara expresamente; nunca usa
sentinel, string vacío, `null` ni cero inventado.

#### 25.6.4 `field()`

Para los siete campos de exposure, y solo después de aplicar la proyección de
identidad permitida por manifest:

```text
field(field_name, state, value, codec) =
    lp_utf8(field_name)
  || effective_presence_token(state)
  || uint32_be(octet_length(value_bytes))
  || value_bytes
```

`field_name` es el nombre lógico literal de §6.2. Para `PRESENT`,
`value_bytes` es obligatorio y usa exactamente el codec declarado. Para
`EMPTY`, `ABSENT` y `NOT_APPLICABLE`, `value_bytes` es la cadena de cero
octetos y su longitud es `uint32_be(0)`. Si aplica `EMPTY_EQ_ABSENT`, el token
efectivo es `0x06` y la longitud sigue siendo cero. `INVALID`, valor en estado
sin valor, ausencia de valor `PRESENT`, codec equivocado o bytes fuera de
límite rechazan toda la identidad.

#### 25.6.5 Domain separation y propiedad prefix-free

Toda preimagen empieza exactamente con
`ascii(domain) || 0x00 || uint16_be(version)`. Los domains son los literales
publicados en cada fórmula, no contienen NUL y no admiten aliases. Después del
prefijo, cada componente es de ancho fijo, length-prefixed o precedido por un
token que determina inequívocamente si siguen bytes. Arrays incluyen un conteo
antes de sus elementos y estos se ordenan como declare la fórmula. La entrada
con clave/version desconocida, conteo discordante, duplicado, orden incorrecto,
trailing bytes o componente no consumido se rechaza; ninguna implementación
puede aceptar dos decodificaciones para la misma preimagen.

## 26. Frontera de confianza, procesabilidad y sellado

### 26.1 Verificación de canonicidad

PostgreSQL no puede aceptar bytes porque produzcan un `jsonb` equivalente. El
hash de bytes aportados solo prueba integridad de esos bytes, no canonicidad.
La frontera controlada debe adoptar exactamente una de estas dos formas:

1. construir dentro de la frontera los bytes desde el objeto tipado que el
   caller no controla como `bytea`; o
2. reserializar con una implementación conforme a
   `TIVM_CANONICAL_JSON_V1` y exigir igualdad byte por byte antes de persistir.

El caller nunca aporta envelope hash, identities, fingerprints, member bytes,
roots, headers, contadores ni lifecycle de Snapshot. Tampoco aporta
`created_by_principal_id`: se toma del contexto IAM autenticado, se valida que
el principal esté activo y que el tenant global/tenant corresponda a la
operación. Una discrepancia revierte toda la transacción.

La frontera tipada es estricta: `bool` no es `int`, un entero no se coacciona a
string y un protocolo no allowlisted se rechaza. Todo identifier V2, participe
o no en source asset identity, debe declarar exactamente normalizer key/version
del descriptor efectivo del manifest; no se acepta una versión libre.

Criterios obligatorios:

```text
NONCANONICAL_ENVELOPE_ACCEPTED = False
CANONICAL_HEADER_EQUAL = True
CLASSIFICATION_HEADER_EQUAL = True
ISSUE_HEADER_EQUAL = True
SNAPSHOT_HEADER_EQUAL = True
```

### 26.2 Una row por staging row

Toda staging row de un batch V2 tiene exactamente una canonical row, incluso
si es `OBSERVATION_NOT_PROCESSABLE`. La nullabilidad condicional es:

| Par | `PROCESSABLE` | `NOT_PROCESSABLE` |
| --- | --- | --- |
| definition identity | obligatorio | nullable con basis/issue |
| source asset identity | obligatorio | nullable con basis/issue |
| exposure identity | obligatorio | nullable con basis/issue |
| source occurrence identity | obligatorio solo `STRONG_ID` | nullable |
| source occurrence fingerprint | obligatorio solo `FINGERPRINT` | nullable |
| occurrence fingerprint de estrategia opuesta | null | null |
| source-record fingerprint | null en `0032` | null en `0032` |

No existe token sustituto de identidad para `INVALID`. Last Detected
ausente/inválido, puerto/protocolo inválido, definición sin ID estable o source
asset no identificable generan canonical row `NOT_PROCESSABLE`, evidencia e
issue; no impiden por sí solos finalizar el resto. Una fila válida con issue no
bloqueante permanece `PROCESSABLE`.

Criterio exacto: 89 staging rows = 89 canonical rows = 89 record members; una
o más pueden ser `NOT_PROCESSABLE`; cero desaparecen y el Snapshot puede quedar
`FINALIZED` si las restantes precondiciones se cumplen.

### 26.3 Barrera de issues y estado del batch

Toda escritura controlada de `staging_issues` para un batch V2 toma la barrera
`TIVM/CANONICAL_BATCH_BARRIER/V1` en modo compartido y verifica conjunto
`OPEN`. Inserción, modificación o eliminación después del sellado se rechaza;
append-only continúa aplicando antes del sellado. Finalización toma la barrera
exclusiva, bloquea batch contract e import batch, revalida estado y versión y
solo entonces cambia `OPEN → SEALED`.

Para un issue asociado a staging record, el conjunto de esa observación se
cierra antes de insertar su canonical row: la misma transacción y staging row
lock escribe todos sus issues, asigna/copia `issue_sequence`, construye el array
completo del envelope y persiste canonical/classification. Una vez existe la
canonical row, cualquier alta, cambio o eliminación de un issue para ese
staging record se rechaza aunque el batch siga `OPEN`. Issues batch-wide sin
record pueden seguir escribiéndose bajo la barrera hasta el sellado. La
finalización compara 1:1 cada array del envelope con las filas
`staging_issues` asociadas y falla ante omisión, exceso, renumeración o distinto
orden.

La finalización exige simultáneamente:

- `import_batches.state = VALIDATED` bajo `FOR UPDATE`;
- expected version vigente;
- conjuntos canonical e issues abiertos antes del sellado;
- cero staging rows no terminales;
- cobertura 1:1 canonical/classification;
- issue set cerrado antes de calcular members/root;
- conteos recalculados desde filas visibles bajo la misma transacción.

`issue_count` es `issue_header.member_count`; `warning_count` y `error_count`
son subconjuntos exactos por severidad; INFO se deriva como la diferencia. El
batch seal fija el conjunto que alimenta issue members/root. Rollback restaura
`OPEN` y elimina Snapshot/members no confirmados. No puede confirmarse un issue
después del cálculo de root.

```text
batch_state=VALIDATING AND snapshot_state=FINALIZED -> 0 filas
```

## 27. Identidades, replay y materialización de `0032`

### 27.1 Occurrence final congelada en `0032`

> **HISTÓRICO CONGELADO — 0032/V1 — NO REUTILIZABLE EN CONTRATOS FUTUROS.**
> Las fórmulas y consecuencias de esta subsección documentan el legado exacto;
> para cualquier contrato posterior gobiernan D2 §22.7 y D3 §33.2.

La única semántica normativa de `0032` es:

- `source_occurrence_identity` para `STRONG_ID`;
- `source_occurrence_fingerprint` para fallback contractual;
- `source_record_fingerprint_version/sha256` separado, `NULL` y bloqueado en
  `0032`.

La fórmula strong de §6.5 incluye source instance UUID, namespace, manifest
key/version y occurrence ID normalizado. Tenant permanece en el scope del
índice. El mismo ID bajo dos manifests no colisiona.

Qualys V1 usa exactamente:

```text
qualys_occurrence_bytes_v1 =
    uuid_bytes(source_instance_id)
  || lp_utf8(source_namespace)
  || sha256_bytes(definition_identity_sha256)
  || sha256_bytes(source_asset_identity_sha256)
  || sha256_bytes(exposure_identity_sha256)
  || presence_token(PRESENT)
  || lp_utf8(last_seen_at.local_datetime)  # YYYY-MM-DDTHH:MM:SS
  || lp_utf8(zone_basis)                   # UNSPECIFIED para CSV V1

qualys_source_occurrence_fingerprint_v1 =
SHA-256(
  ascii("TIVM/SOURCE_OCCURRENCE_FINGERPRINT") || 0x00 || uint16_be(1)
  || lp_utf8("QUALYS_SCAN_REPORT_CSV_V1") || uint16_be(1)
  || qualys_occurrence_bytes_v1
)
```

Los pares se persisten solo en columnas occurrence. Dentro del contrato
histórico congelado de `0032`, cambiar `manifest_version` cambia el fingerprint
y la primera reimportación puede producir `REOBSERVED`; esta consecuencia no se
exporta a contratos futuros. Después de la enmienda multiescáner, un cambio
técnico de manifest conserva occurrence y solo un cambio explícito de
`occurrence_semantics_key/version` puede alterarla, bajo el plan de transición
de D2 §22.7. Replay exacto/evidencia variante/conflicto siguen D2 §21.2.

La decisión es físicamente verificable mediante el candidato
`staging_record_id`/canonical row, el `observation_id` previo y el
`evidence_sha256` condicional de ambos envelopes. El comparison record persiste
los dos IDs y la disposición `DUPLICATE`, `EVIDENCE_VARIANT` o `CONFLICT`.
Si el schema de comparación vigente no conserva ambos IDs, el cambio físico
mínimo obligatorio es agregar `candidate_staging_record_id` y
`matched_observation_id` tenant-aware con FK `RESTRICT`; no se permite emitir
`EVIDENCE_VARIANT` sin esos datos. La evidencia adicional se asocia por ese
lineage append-only, sin overwrite.

### 27.2 Exposición y Finding V2

El envelope conserva los cinco estados. Para identidad, `INVALID` nunca
participa; `EMPTY` y `ABSENT` son distintos salvo equivalencia de transporte
por campo declarada por manifest. Qualys CSV V1 usa `EMPTY_EQ_ABSENT` para los
siete campos enumerados en D2 §11.2. La equivalencia solo proyecta los bytes de
identidad y no altera el envelope/raw.

`source_indicator` se excluye; participan `tls_enabled`, `protocol_name` y
`protocol_version`. Finding identity V2 incluye `tenant_id` y
`resolved_asset_id` como bytes, además de definition/exposure. Todo lookup,
índice y comparación exige tenant, asset, scheme, version y hash. CVE,
clasificación y severidad permanecen fuera. Findings legacy no cambian.

`protocol_name`/`protocol_version` son los nombres lógicos únicos del envelope;
se proyectan respectivamente a las columnas físicas históricamente nombradas
`tls_protocol_value`/`tls_version_value`. Esas columnas no crean aliases
serializados. Todo manifest de adapter incluye una tabla de estados legacy. La
base obligatoria es `PRESENT→PRESENT`, `PRESENT_EMPTY→EMPTY` y
`ABSENT→ABSENT`; `UNKNOWN` y `UNSUPPORTED` no tienen mapping implícito y se
rechazan hasta que el manifest declare por campo `INVALID`, `ABSENT` o
`NOT_APPLICABLE` con evidencia. Qualys CSV V1 obtiene estados directamente de
presencia/valor de columna y no usa `UNKNOWN`/`UNSUPPORTED`.

### 27.3 Estados calificados

| Nombre conceptual | Dominio | Productor | Consumidor | Persistencia |
| --- | --- | --- | --- | --- |
| `RULE_MATCHED` | resolver futuro | motor de reglas | orquestación | futura; enum físico puede seguir `MATCHED` |
| `ASSET_MATCHED` | resolución asset | resolver de asset | publicación | `staging_universal_resolutions.resolution_state` |
| `OBSERVATION_NOT_PROCESSABLE` | observación canónica | canonicalización | Snapshot/publicación | `processability_state=NOT_PROCESSABLE` |
| `COMPARISON_NOT_PROCESSABLE` | comparación histórica | comparator | conciliación | disposición histórica homónima |
| `ASSET_RESOLUTION_NOT_PROCESSABLE` | resolución asset | resolver | publicación | `resolution_state=NOT_PROCESSABLE` |
| `REFERENCE_AMBIGUOUS` | match Knowledge | normalizador/reference matcher | UI/enrichment | `observation_references.match_status=AMBIGUOUS` |

Los nombres calificados son obligatorios en documentación, logs y APIs aunque
`0032` no cambie los enums PostgreSQL existentes.

### 27.4 Materialización fija `NOT_EVALUATED`

Cada canonical row recibe exclusivamente `NOT_EVALUATED`; la aplicación no
elige estado ni aporta fingerprint. No existe parámetro público
`p_materialization_hash`. El servidor deriva:

```text
classification_materialization_fingerprint_v1 = SHA-256(
  ascii("TIVM/CLASSIFICATION_MATERIALIZATION") || 0x00 || uint16_be(1)
  || uuid_bytes(tenant_id)
  || uuid_bytes(batch_id)
  || uuid_bytes(staging_record_id)
  || sha256_bytes(canonical_envelope_sha256)
  || lp_utf8(manifest_key)
  || uint16_be(manifest_version)
  || lp_utf8("NOT_EVALUATED")
)
```

`staging_record_id` identifica simultáneamente la staging row y su única
canonical row porque la PK/FK tenant-aware de esta última es
`(tenant_id, staging_record_id)`; no existe un segundo ID canónico omitido de la
preimagen.

`staging_canonical_observations.classification_projection_state` debe ser
idéntico a `staging_classification_materializations.projection_state`; una
constraint trigger diferible comprueba la igualdad en la transacción de
canonicalización.

#### 27.4.1 Resolución post-Snapshot

El fingerprint homónimo de `staging_universal_resolutions` tiene otro domain y
no se copia desde clasificación:

```text
resolution_materialization_fingerprint_v1 = SHA-256(
  ascii("TIVM/UNIVERSAL_RESOLUTION_MATERIALIZATION") || 0x00 || uint16_be(1)
  || uuid_bytes(tenant_id)
  || uuid_bytes(staging_record_id)
  || uuid_bytes(technical_snapshot_v2_id)
  || uuid_bytes(resolved_asset_id)
  || lp_utf8(resolution_state)
  || lp_utf8(finding_identity_scheme)
  || uint16_be(finding_identity_version)
  || sha256_bytes(finding_identity_sha256)
)
```

Solo existe con `ASSET_MATCHED/MATERIALIZED`; en otros estados el par es null.
También se deriva server-side y ninguna firma pública recibe su hash.

`NOT_EVALUATED` no equivale a `NOT_EVALUABLE`, `NO_MATCH`, `INCOMPATIBLE` ni
`REVIEW_REQUIRED`. No hay bindings productivos entre `0032` y la migración de
reglas. Una reevaluación futura no muta Snapshot V2: crea otra materialización
auditada/derivada y versionada, y conserva la decisión histórica.

### 27.5 Principal y trusted computing base

`created_by_principal_id` proviene del contexto IAM autenticado, nunca de UUID
libre del payload. El rol migrator pertenece al trusted computing base de
`0032`. SHA-256 detecta errores y alteraciones por rutas no privilegiadas, pero
no prueba inmutabilidad frente a un migrator o DBA comprometido ni frente al
owner de la base. Firma externa/KMS/HSM y paquete exportable quedan diferidos
al gate de cadena de custodia externa; este parche no los implementa ni afirma
protección criptográfica contra el propietario de PostgreSQL.

## 28. Orden total normativo de locks

El migration advisory lock pertenece a un dominio separado y se toma antes de
cualquier DDL. Su texto exacto es el ASCII
`TIVM/MIGRATION/DDL/V1:20260829_0032`; su key PostgreSQL es
`hashtextextended(texto_utf8, 0)`. Runtime usa el siguiente orden total y solo
el subconjunto necesario:

| Orden | Recurso |
| ---: | --- |
| 1 | authority |
| 2 | manifest |
| 3 | binding |
| 4 | barrera del batch |
| 5 | batch universal contract |
| 6 | import batch |
| 7 | staging record por `record_sequence` |
| 8 | canonical/classification/issues children |
| 9 | Snapshot y members |
| 10 | resolución Asset/Finding/Observation |

Nunca se adquiere en orden inverso. Retirement/disable conserva el mismo orden
relativo; canonicalización y finalización se alinean. Los domains runtime
permitidos son exactamente `TIVM/AUTHORITY_LOCK/V1`,
`TIVM/MANIFEST_LOCK/V1`, `TIVM/BINDING_LOCK/V1` y
`TIVM/CANONICAL_BATCH_BARRIER/V1`. Los tres primeros concatenan
`domain || ":" || object_uuid`; la barrera concatena
`domain || ":" || tenant_uuid || ":" || batch_uuid`. Cada UUID usa texto
lowercase canónico de D2 §20.3, toda la cadena es UTF-8 y la key PostgreSQL es
`hashtextextended(texto_utf8, 0)`. No se usa la representación dependiente de
locale ni UUID con llaves/uppercase. Las keys binarias futuras usarán los 16
bytes UUID en network order y deberán declarar otro domain/version.

Aceptación concurrente: canonicalización, finalización, retiro de authority y
disable de binding sobre el mismo batch en repeticiones suficientes no produce
deadlock ni inversión; revisión estática enumera, por función, locks en el
orden anterior y falla si un nivel menor precede a uno mayor.

## 29. Seeds, división y gates previos a producción

`0032` puede sembrar `QUALYS_QID_CATALOG`; no siembra
`QUALYS_SCAN_REPORT_CSV_V1` ni bindings. Ese descriptor de 33 columnas es
**HISTÓRICO NO IMPLEMENTABLE — NO CONSTITUYE MANIFEST OPERATIVO**: no puede
crearse, sembrarse, registrarse, activarse, vincularse ni implementarse en una
revisión posterior, no habilita bindings productivos y no es un entregable
pendiente para completar `0032`.

Cada formato/perfil Qualys real requiere un contrato separado y una identidad
distinta del descriptor histórico. Antes de cualquier binding explícito
posterior, ese contrato futuro exige: artifact real o corpus representativo;
encabezados y estructura comprobados; delimitación exacta de registros;
estrategias temporal y de occurrence; mapping; normalizadores; golden vectors;
suite de conformidad; y revisión independiente. Manifest, descriptor, código y
source contract deben coincidir exactamente antes del binding; ninguno se
infiere del nombre de archivo o del descriptor histórico imposible.

Los golden vectors de §30 conservan el nombre histórico solo para reproducir
los bytes sellados de `0032/V1`; no prueban la existencia de un perfil real ni
autorizan un objeto operativo. Si la implementación congelada contiene algún
camino que trate ese descriptor como operativo, la divergencia queda bajo gate
para una corrección de implementación futura y separada; este documento no
modifica código. El downgrade solo conoce el seed authority propio exacto y
falla cerrado ante ledger/dependencias; no elimina receipts ni usa `CASCADE`.

No se divide normativamente `0032` ahora. La recomendación externa queda
`DIFERIDA CON GATE EXPLÍCITO`: medir locks y duración del recambio de índices
de `asset_identifiers`, analizar el efecto del ledger sobre downgrade y dividir
solo si la medición demuestra beneficio operativo. Cantidad de líneas/tablas no
es criterio y no se reservan números de revisiones.

Antes del primer binding productivo son obligatorios:

| Gate | Evidencia requerida | Criterio de avance |
| --- | --- | --- |
| Verificador offline | herramienta independiente que rederive envelope, identities, members, headers, roots y Snapshot | 100 % de golden/corpus coincide byte a byte |
| Corpus multi-scanner | muestras privadas anonimizadas Qualys, Tenable y Greenbone/OpenVAS | manifests revisados sin fuga tenant ni mapping aproximado |
| Property-based canonicalization | Unicode, claves, estados, sets, límites y rechazo inválido | cero variante semántica con bytes distintos aceptada |
| Paridad ORM/DDL | comparación explícita de `pg_get_constraintdef` y metadata para cada constraint nuevo; `alembic check` no basta para expresiones CHECK | cero diferencia literal/normalizada no justificada |
| Rendimiento | presupuesto publicado para parse/canonicalización/finalización | p95 y memoria dentro del presupuesto aprobado |
| Locks legacy | medición con volumen representativo de `asset_identifiers` y batches | ventana/rollback aceptados; decisión documentada sobre división |
| Retención | política para artifacts, evidencia, members, receipts y events | owner, plazos y legal hold aprobados |
| Métricas tenant | conteos/latencia/issues sin telemetría cross-tenant | aislamiento y cardinalidad validados |
| Runbook de issues | owner, severidad, triage, retry y escalamiento | simulacro completo sin pérdida de fila |
| Cadena de custodia externa | decisión explícita sobre firma/KMS/HSM y paquete exportable | aceptar riesgo TCB o aprobar mecanismo externo antes de afirmarlo |

D2, D3 y D4 permanecen en revisión externa; este parche no autodeclara aprobado
ninguno. Reglas, resolver, drift y ML permanecen no aprobados/no implementados.
D3 es el diseño físico en revisión y D4 referencia este fundamento; el
fundamento no depende de D4.

## 30. Golden vectors normativos

> **HISTÓRICO NO IMPLEMENTABLE — NO CONSTITUYE MANIFEST OPERATIVO.** El nombre
> `QUALYS_SCAN_REPORT_CSV_V1` que aparece en esta escena reproduce únicamente
> bytes congelados de `0032/V1`; no autoriza crearlo, sembrarlo, activarlo,
> vincularlo o implementarlo para un perfil Qualys real.

Todos los hashes son SHA-256 sobre los bytes exactos indicados, sin newline
final. Los objetos JSON se serializan recursivamente con
`TIVM_CANONICAL_JSON_V1`; los bloques de una línea son sus bytes UTF-8
completos. Esta sección define una sola escena integral autoritativa:
`TIVM_GOLDEN_SCENE_0032_V1`.

### 30.1 Escena lógica autoritativa

Todos los bloques marcados **BATCH INTEGRAL** pertenecen al mismo tenant,
batch, source contract, manifest, authority, conjunto canonical, conjunto de
clasificación, conjunto de issues y Snapshot. Solo esos bloques se combinan
para formar sus tres roots y cuatro headers.

| Propiedad | Valor integral |
| --- | --- |
| Scene ID | `TIVM_GOLDEN_SCENE_0032_V1` |
| Tenant | `00000000-0000-7000-8000-000000000001` |
| Batch | `00000000-0000-7000-8000-000000000032` |
| Artifact SHA-256 | `cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc` |
| Raw record SHA-256 | record 1: `dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd`; record 2: `3d33c117b9ff0db8474f9237c677701b0b7dc93000b54684f26ecf3769da16db` desde los bytes UTF-8 exactos `TIVM_GOLDEN_SCENE_0032_V1/RAW_RECORD/2` |
| Source contract | `QUALYS_SCAN_REPORT_CSV` versión `1`, descriptor `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa` |
| Manifest/mapping | `QUALYS_SCAN_REPORT_CSV_V1` versión `1`, descriptor `bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb` |
| Authority | `QUALYS_QID_CATALOG`, registry versión `1` |
| Source instance/namespace | `00000000-0000-7000-8000-000000000002` / `scanner-a` |
| Staging/canonical records | exactamente `2` / `2` |
| Classification materializations | exactamente `2`, ambas `NOT_EVALUATED` |
| Staging issues/envelope issues/issue members | exactamente `5` / `5` / `5` |

| Record | Staging record | Processability | Projection | Materialization | Issues | Identidades |
| ---: | --- | --- | --- | --- | --- | --- |
| 1 | `00000000-0000-7000-8000-000000000011` | `PROCESSABLE` | `NOT_EVALUABLE` | `NOT_EVALUATED` | sequence `1`, proyección | cuatro pares válidos; occurrence `FINGERPRINT` |
| 2 | `00000000-0000-7000-8000-000000000012` | `NOT_PROCESSABLE` | `NOT_EVALUABLE` | `NOT_EVALUATED` | sequences `2..5`, uno por basis | pares ausentes solo según §26.2 |

`PROCESSABLE` pertenece al dominio de la observación; `NOT_EVALUABLE`, al de
la proyección; `NOT_EVALUATED`, a la materialización fija de `0032`; y
`PROJECTION_NOT_EVALUABLE`, al efecto del issue. El issue del record 1 no
convierte la observación en `NOT_PROCESSABLE`. El record 2 no se publica, pero
permanece en canonical set, classification set y Snapshot.

Inputs auxiliares exactos del batch integral. Estos objetos fijan únicamente
los bytes de este vector; no crean un segundo schema general de descriptors o
result manifests.

Parser descriptor — BATCH INTEGRAL:
```json
{"domain":"TIVM/PARSER_DESCRIPTOR","key":"qualys-scan-report-csv","version":"1.0.0"}
```

Longitud 84; SHA-256 `86e15d8f94154589d539e8811c869a579058f9e5c30dbda1ae742ef40207928b`.

Normalizer manifest — BATCH INTEGRAL:
```json
{"domain":"TIVM/NORMALIZER_MANIFEST","normalizers":[{"key":"IP_CANONICAL_V1","version":1}],"version":1}
```

Longitud 103; SHA-256 `867196c12ff6389458cc6d546f8c6e2a52a2ce2ddec02df16f62e9a38e9cb664`.

Classification result manifest común a ambos records — BATCH INTEGRAL:
```json
{"domain":"TIVM/CLASSIFICATION_RESULT_MANIFEST","evaluation_result":"NOT_EVALUATED","result_contract_version":1}
```

Longitud 112; SHA-256 `9a854d0fb17eb5d13b5f6e17a5b1f5fcdd29fcca7efed5a971bf9c59e570fb94`.

Objeto de compatibilidad de §25.4 — BATCH INTEGRAL:
```json
{"authority_registry_version":1,"compatibility_version":1,"domain":"TIVM/SNAPSHOT_V2/COMPATIBILITY","manifest_key":"QUALYS_SCAN_REPORT_CSV_V1","manifest_version":1,"mapping_descriptor_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","normalizer_manifest_sha256":"867196c12ff6389458cc6d546f8c6e2a52a2ce2ddec02df16f62e9a38e9cb664","parser_descriptor_sha256":"86e15d8f94154589d539e8811c869a579058f9e5c30dbda1ae742ef40207928b","source_contract_descriptor_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
```

Longitud 552; `compatibility_sha256=c75fa862bff6c97f57b3ae548e3151f8fc0091b725c7400d753ac8f1b0c7a24a`.

### 30.2 Envelopes completos — BATCH INTEGRAL

#### Record 1 — `PROCESSABLE`, proyección `NOT_EVALUABLE`

Conserva los valores lógicos del vector procesable: severidad raw numérica o
textual `3` normalizada a `"3"`; título raw `"  Café\tTLS  "` normalizado a
`"Café TLS"`; evidencia multilínea; dos CVE ordenados por bytes; Last
Detected local sin zona. Añade exactamente el issue de proyección sequence 1
con `WARNING/CLASSIFY`. Tiene trece miembros top-level.
```json
{"assessment_type":"VULNERABILITY_SCAN","asset":{"identifiers":[{"identifier_namespace":{"state":"ABSENT"},"identifier_type":"IP_ADDRESS","identity_strength":"CONTEXTUAL","normalized_value":"192.0.2.10","normalizer_key":"IP_CANONICAL_V1","normalizer_version":1,"presence_state":"PRESENT"}],"source_asset_selectors":[{"identifier_type":"IP_ADDRESS","identity_presence_state":"PRESENT","selected_values":["192.0.2.10"],"selector_key":"QUALYS_IP","selector_sequence":1}]},"classification":{"evaluation_result":"NOT_EVALUATED","projection_state":"NOT_EVALUABLE","result_contract_version":1},"definition":{"authority_registry_version":1,"cve_ids":{"state":"PRESENT","value":["CVE-2024-10","CVE-2024-9"]},"definition_authority_key":"QUALYS_QID_CATALOG","definition_kind":"SCANNER_VULNERABILITY_DEFINITION","normalized_technical_severity":{"state":"PRESENT","value":"HIGH"},"reported_severity":{"state":"PRESENT","value":"3"},"source_category":{"state":"PRESENT","value":"General"},"source_definition_id":{"state":"PRESENT","value":"12345"},"source_description":{"state":"ABSENT"},"source_impact":{"state":"ABSENT"},"source_recommendation":{"state":"EMPTY"},"source_subcategory":{"state":"ABSENT"},"source_type":{"state":"PRESENT","value":"Vulnerability"},"title":{"state":"PRESENT","value":"Café TLS"}},"evidence":{"evidence_sha256":{"state":"PRESENT","value":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},"payload_sanitized":{"state":"PRESENT","value":{"text":"línea 1\n\"dos\"\\fin"}},"private_reference":{"state":"PRESENT","value":"evidence://opaque/1"},"sensitivity_flags":["NETWORK_DATA"],"size_bytes":{"state":"PRESENT","value":27},"summary_sanitized":{"state":"PRESENT","value":"Café TLS"}},"exposure":{"application_service":{"state":"EMPTY"},"port":{"state":"PRESENT","value":443},"transport_protocol":{"state":"PRESENT","value":"tcp"},"transport_security":{"protocol_name":{"state":"ABSENT"},"protocol_version":{"state":"ABSENT"},"source_indicator":{"state":"PRESENT","value":"SSL"},"tls_enabled":{"state":"ABSENT"}},"url":{"state":"ABSENT"}},"integrity":{"artifact_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","locator":{"kind":"CSV_RECORD","value":"11"},"raw_record_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","record_sequence":1},"issues":[{"code":"CLASSIFICATION_PROJECTION_NOT_EVALUABLE","disposition_effect":"PROJECTION_NOT_EVALUABLE","field_path":{"state":"PRESENT","value":"definition.title"},"issue_sequence":1,"phase":"CLASSIFY","severity":"WARNING"}],"occurrence":{"first_seen_at":{"state":"PRESENT","value":{"instant_utc":{"state":"ABSENT"},"local_datetime":"2026-08-31T23:59:58","offset":{"state":"ABSENT"},"precision":"SECOND","source_text_sha256":{"state":"PRESENT","value":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"},"zone_basis":"UNSPECIFIED","zone_name":{"state":"ABSENT"}}},"last_fixed_at":{"state":"EMPTY"},"last_seen_at":{"state":"PRESENT","value":{"instant_utc":{"state":"ABSENT"},"local_datetime":"2026-09-01T00:00:01","offset":{"state":"ABSENT"},"precision":"SECOND","source_text_sha256":{"state":"PRESENT","value":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"},"zone_basis":"UNSPECIFIED","zone_name":{"state":"ABSENT"}}},"observed_at":{"state":"ABSENT"},"source_occurrence_id":{"state":"ABSENT"},"source_status":{"state":"PRESENT","value":"ACTIVE"},"times_detected":{"state":"PRESENT","value":1}},"processability":{"basis_codes":[],"state":"PROCESSABLE"},"provenance":{"definition_authority_registry_version":1,"mapping":{"descriptor_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","key":"QUALYS_SCAN_REPORT_CSV_V1","version":1},"normalized_schema_version":1,"parser":{"key":"qualys-scan-report-csv","version":"1.0.0"},"source_contract":{"descriptor_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","family":"QUALYS_SCAN_REPORT_CSV","version":1},"source_instance_id":"00000000-0000-7000-8000-000000000002","source_namespace":"scanner-a","source_tool_key":"QUALYS","source_tool_version":{"state":"PRESENT","value":"1.0"}},"schema":{"canonicalization":"TIVM_CANONICAL_JSON_V1","name":"CanonicalSecurityObservationV1","version":1},"tenant_scope":{"tenant_id":"00000000-0000-7000-8000-000000000001"}}
```

Longitud 4308; `canonical_envelope_sha256=a81e0724a205145503d8437afcd2969f2edaafbcff01bd2c8c6235634f96e469`.

#### Record 2 — `NOT_PROCESSABLE`, proyección `NOT_EVALUABLE`

Conserva definition ID, IP, puerto, protocolo y Last Detected inválidos; URL
vacía; source indicator no aplicable; cero CVE y evidencia conservada. Sus
cuatro basis producen exactamente los issues batch-wide 2, 3, 4 y 5. Tiene
trece miembros top-level. Su raw record es distinto del record 1 y su hash se
deriva del input exacto publicado en §30.1. Su projection state se deriva como `NOT_EVALUABLE`:
la definition identity, el source asset y el ancla de occurrence no están
disponibles de forma segura y existen campos contractuales `INVALID`. Los
cuatro issues bloqueantes ya expresan esas causas; no se inventa un quinto
issue de proyección para este record.
```json
{"assessment_type":"VULNERABILITY_SCAN","asset":{"identifiers":[{"identifier_namespace":{"state":"ABSENT"},"identifier_type":"IP_ADDRESS","identity_strength":"CONTEXTUAL","presence_state":"INVALID"}],"source_asset_selectors":[{"identifier_type":"IP_ADDRESS","identity_presence_state":"INVALID","selected_values":[],"selector_key":"QUALYS_IP","selector_sequence":1}]},"classification":{"evaluation_result":"NOT_EVALUATED","projection_state":"NOT_EVALUABLE","result_contract_version":1},"definition":{"authority_registry_version":1,"cve_ids":{"state":"ABSENT"},"definition_authority_key":"QUALYS_QID_CATALOG","definition_kind":"SCANNER_VULNERABILITY_DEFINITION","normalized_technical_severity":{"state":"PRESENT","value":"HIGH"},"reported_severity":{"state":"PRESENT","value":"3"},"source_category":{"state":"PRESENT","value":"General"},"source_definition_id":{"state":"INVALID"},"source_description":{"state":"ABSENT"},"source_impact":{"state":"ABSENT"},"source_recommendation":{"state":"EMPTY"},"source_subcategory":{"state":"ABSENT"},"source_type":{"state":"PRESENT","value":"Vulnerability"},"title":{"state":"PRESENT","value":"Café TLS"}},"evidence":{"evidence_sha256":{"state":"PRESENT","value":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},"payload_sanitized":{"state":"PRESENT","value":{"text":"línea 1\n\"dos\"\\fin"}},"private_reference":{"state":"PRESENT","value":"evidence://opaque/1"},"sensitivity_flags":["NETWORK_DATA"],"size_bytes":{"state":"PRESENT","value":27},"summary_sanitized":{"state":"PRESENT","value":"Café TLS"}},"exposure":{"application_service":{"state":"ABSENT"},"port":{"state":"INVALID"},"transport_protocol":{"state":"INVALID"},"transport_security":{"protocol_name":{"state":"ABSENT"},"protocol_version":{"state":"ABSENT"},"source_indicator":{"state":"NOT_APPLICABLE"},"tls_enabled":{"state":"ABSENT"}},"url":{"state":"EMPTY"}},"integrity":{"artifact_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","locator":{"kind":"CSV_RECORD","value":"12"},"raw_record_sha256":"3d33c117b9ff0db8474f9237c677701b0b7dc93000b54684f26ecf3769da16db","record_sequence":2},"issues":[{"code":"DEFINITION_IDENTITY_UNAVAILABLE","disposition_effect":"OBSERVATION_NOT_PROCESSABLE","field_path":{"state":"PRESENT","value":"definition.source_definition_id"},"issue_sequence":2,"phase":"CANONICALIZE","severity":"ERROR"},{"code":"OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE","disposition_effect":"OBSERVATION_NOT_PROCESSABLE","field_path":{"state":"PRESENT","value":"occurrence.last_seen_at"},"issue_sequence":3,"phase":"CANONICALIZE","severity":"ERROR"},{"code":"REQUIRED_FIELD_INVALID","disposition_effect":"OBSERVATION_NOT_PROCESSABLE","field_path":{"state":"PRESENT","value":"exposure.port"},"issue_sequence":4,"phase":"CANONICALIZE","severity":"ERROR"},{"code":"SOURCE_ASSET_IDENTITY_UNAVAILABLE","disposition_effect":"OBSERVATION_NOT_PROCESSABLE","field_path":{"state":"PRESENT","value":"asset.identifiers"},"issue_sequence":5,"phase":"CANONICALIZE","severity":"ERROR"}],"occurrence":{"first_seen_at":{"state":"PRESENT","value":{"instant_utc":{"state":"ABSENT"},"local_datetime":"2026-08-31T23:59:58","offset":{"state":"ABSENT"},"precision":"SECOND","source_text_sha256":{"state":"PRESENT","value":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"},"zone_basis":"UNSPECIFIED","zone_name":{"state":"ABSENT"}}},"last_fixed_at":{"state":"EMPTY"},"last_seen_at":{"state":"INVALID"},"observed_at":{"state":"ABSENT"},"source_occurrence_id":{"state":"ABSENT"},"source_status":{"state":"PRESENT","value":"ACTIVE"},"times_detected":{"state":"PRESENT","value":1}},"processability":{"basis_codes":["DEFINITION_IDENTITY_UNAVAILABLE","OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE","REQUIRED_FIELD_INVALID","SOURCE_ASSET_IDENTITY_UNAVAILABLE"],"state":"NOT_PROCESSABLE"},"provenance":{"definition_authority_registry_version":1,"mapping":{"descriptor_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","key":"QUALYS_SCAN_REPORT_CSV_V1","version":1},"normalized_schema_version":1,"parser":{"key":"qualys-scan-report-csv","version":"1.0.0"},"source_contract":{"descriptor_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","family":"QUALYS_SCAN_REPORT_CSV","version":1},"source_instance_id":"00000000-0000-7000-8000-000000000002","source_namespace":"scanner-a","source_tool_key":"QUALYS","source_tool_version":{"state":"PRESENT","value":"1.0"}},"schema":{"canonicalization":"TIVM_CANONICAL_JSON_V1","name":"CanonicalSecurityObservationV1","version":1},"tenant_scope":{"tenant_id":"00000000-0000-7000-8000-000000000001"}}
```

Longitud 4615; `canonical_envelope_sha256=4b87bc27eced99713c6881dbe85b646f73b6181620c0a1e7d39db11c81096f49`.

### 30.3 Identidades binarias confirmadas — BATCH INTEGRAL

Las cuatro preimágenes pertenecen al record 1 y aplican §6 y
`TIVM_IDENTITY_BINARY_V1` de §25.6. Los inputs lógicos no cambian; la escena
recalcula y confirma exactamente los cuatro resultados congelados.

#### Definition identity V1

Input: authority `QUALYS_QID_CATALOG`, source definition ID `12345`, versión 1.
```text
5449564d2f444546494e4954494f4e5f4944454e54495459000001000000125155414c59535f5149445f434154414c4f47000000053132333435
```

Longitud 58; SHA-256 `2594424f396ff86c23fb4ede7790747bc634bbf48f247fc306c37e6c881e68da`.

#### Source asset identity V1

Input: selector `IP_ADDRESS=PRESENT`, namespace `ABSENT`, normalizador
`IP_CANONICAL_V1` versión 1, valor `192.0.2.10`.
```text
5449564d2f534f555243455f41535345545f4944454e5449545900000100010000000a49505f41444452455353010001000000000f49505f43414e4f4e4943414c5f563100010000000a3139322e302e322e3130
```

Longitud 84; SHA-256 `8b7a5e866c303b6a2a78b744c0bd63b819658fbc60aa1abd572e278fee07b5fc`.

#### Exposure identity V1

Input: port `PRESENT(443)`, transport protocol `PRESENT("tcp")`, service
`EMPTY`; URL y TLS semántico `ABSENT`, proyectados por Qualys a token `0x06`.
```text
5449564d2f4558504f535552455f4944454e5449545900000100000004706f7274010000000201bb000000127472616e73706f72745f70726f746f636f6c0100000003746370000000136170706c69636174696f6e5f7365727669636506000000000000000375726c06000000000000000b746c735f656e61626c656406000000000000000d70726f746f636f6c5f6e616d6506000000000000001070726f746f636f6c5f76657273696f6e0600000000
```

Longitud 177; SHA-256 `61243de7a3f1e38911062c57f17976e73872e4c406b11633b52b4867ca2b1730`.

#### Qualys source occurrence fingerprint V1

Input: source instance/namespace de la escena, los tres digests anteriores,
`last_seen_at=PRESENT(2026-09-01T00:00:01)`, `zone_basis=UNSPECIFIED` y
manifest `QUALYS_SCAN_REPORT_CSV_V1` versión 1.
```text
5449564d2f534f555243455f4f4343555252454e43455f46494e4745525052494e54000001000000195155414c59535f5343414e5f5245504f52545f4353565f5631000100000000000070008000000000000002000000097363616e6e65722d612594424f396ff86c23fb4ede7790747bc634bbf48f247fc306c37e6c881e68da8b7a5e866c303b6a2a78b744c0bd63b819658fbc60aa1abd572e278fee07b5fc61243de7a3f1e38911062c57f17976e73872e4c406b11633b52b4867ca2b17300100000013323032362d30392d30315430303a30303a30310000000b554e535045434946494544
```

Longitud 232; SHA-256 `226687b35e1c6c8a8fd8c0759d8af23f473727968d1187a38d8144d47ced3f87`.

### 30.4 Canonical members — BATCH INTEGRAL

Cada bloque referencia por hash exactamente su envelope de §30.2.

#### Canonical member 1
```json
{"canonical_envelope_sha256":"a81e0724a205145503d8437afcd2969f2edaafbcff01bd2c8c6235634f96e469","canonical_member_version":1,"definition_identity":{"sha256":"2594424f396ff86c23fb4ede7790747bc634bbf48f247fc306c37e6c881e68da","state":"PRESENT","version":1},"domain":"TIVM/SNAPSHOT_V2/CANONICAL_MEMBER","exposure_identity":{"sha256":"61243de7a3f1e38911062c57f17976e73872e4c406b11633b52b4867ca2b1730","state":"PRESENT","version":1},"occurrence_strategy":"FINGERPRINT","processability_state":"PROCESSABLE","record_sequence":1,"source_asset_identity":{"sha256":"8b7a5e866c303b6a2a78b744c0bd63b819658fbc60aa1abd572e278fee07b5fc","state":"PRESENT","version":1},"source_occurrence_fingerprint":{"sha256":"226687b35e1c6c8a8fd8c0759d8af23f473727968d1187a38d8144d47ced3f87","state":"PRESENT","version":1},"source_occurrence_identity":{"state":"ABSENT"},"source_record_fingerprint":{"state":"ABSENT"},"staging_record_id":"00000000-0000-7000-8000-000000000011"}
```

Longitud 947; SHA-256 `312fc06f893e75a11dde3347a0596a47ef9ab5c73accae8f98de64d890a02ac1`.

#### Canonical member 2
```json
{"canonical_envelope_sha256":"4b87bc27eced99713c6881dbe85b646f73b6181620c0a1e7d39db11c81096f49","canonical_member_version":1,"definition_identity":{"state":"ABSENT"},"domain":"TIVM/SNAPSHOT_V2/CANONICAL_MEMBER","exposure_identity":{"state":"ABSENT"},"occurrence_strategy":"FINGERPRINT","processability_state":"NOT_PROCESSABLE","record_sequence":2,"source_asset_identity":{"state":"ABSENT"},"source_occurrence_fingerprint":{"state":"ABSENT"},"source_occurrence_identity":{"state":"ABSENT"},"source_record_fingerprint":{"state":"ABSENT"},"staging_record_id":"00000000-0000-7000-8000-000000000012"}
```

Longitud 595; SHA-256 `497448cde5792e1ac0d885437b7bc989672c7090817123880df901edbbd9b69c`.

### 30.5 Classification members — BATCH INTEGRAL

Ambos records reciben exclusivamente `NOT_EVALUATED`. Sus fingerprints se
derivan server-side con §27.4 usando tenant, batch, staging record, el hash de
su propio envelope, manifest `QUALYS_SCAN_REPORT_CSV_V1` versión 1 y el token
`NOT_EVALUATED`. Ambos tienen projection state `NOT_EVALUABLE`.

#### Classification materialization 1

Preimagen hexadecimal:
```text
5449564d2f434c415353494649434154494f4e5f4d4154455249414c495a4154494f4e000001000000000000700080000000000000010000000000007000800000000000003200000000000070008000000000000011a81e0724a205145503d8437afcd2969f2edaafbcff01bd2c8c6235634f96e469000000195155414c59535f5343414e5f5245504f52545f4353565f563100010000000d4e4f545f4556414c5541544544
```

Longitud 166; fingerprint SHA-256 `fcabe9bf8fa2a941c33924824a3cfe724bf167edbe9e836fbf03b8a8b22561c4`.

```json
{"classification_member_version":1,"domain":"TIVM/SNAPSHOT_V2/CLASSIFICATION_MEMBER","evaluation_result":"NOT_EVALUATED","materialization_fingerprint_sha256":"fcabe9bf8fa2a941c33924824a3cfe724bf167edbe9e836fbf03b8a8b22561c4","materialization_fingerprint_version":1,"projection_state":"NOT_EVALUABLE","record_sequence":1,"result_contract_version":1,"result_manifest_sha256":"9a854d0fb17eb5d13b5f6e17a5b1f5fcdd29fcca7efed5a971bf9c59e570fb94","staging_record_id":"00000000-0000-7000-8000-000000000011"}
```

Longitud del member 499; SHA-256 `570462a54ed530763b4a860286fcd346eab0292d062c6b61a007f4ebc91e6108`.

#### Classification materialization 2

Preimagen hexadecimal:
```text
5449564d2f434c415353494649434154494f4e5f4d4154455249414c495a4154494f4e0000010000000000007000800000000000000100000000000070008000000000000032000000000000700080000000000000124b87bc27eced99713c6881dbe85b646f73b6181620c0a1e7d39db11c81096f49000000195155414c59535f5343414e5f5245504f52545f4353565f563100010000000d4e4f545f4556414c5541544544
```

Longitud 166; fingerprint SHA-256 `850f30c325d02a6c6507ee7dfcc79a268c28fabd2827ade73036bde7c3b8404b`.

```json
{"classification_member_version":1,"domain":"TIVM/SNAPSHOT_V2/CLASSIFICATION_MEMBER","evaluation_result":"NOT_EVALUATED","materialization_fingerprint_sha256":"850f30c325d02a6c6507ee7dfcc79a268c28fabd2827ade73036bde7c3b8404b","materialization_fingerprint_version":1,"projection_state":"NOT_EVALUABLE","record_sequence":2,"result_contract_version":1,"result_manifest_sha256":"9a854d0fb17eb5d13b5f6e17a5b1f5fcdd29fcca7efed5a971bf9c59e570fb94","staging_record_id":"00000000-0000-7000-8000-000000000012"}
```

Longitud del member 499; SHA-256 `d8073ad9f9387b097b64142591f4aa31d73f9dfbc63c690b7cdb106bbd16504d`.

### 30.6 Staging issues e issue members — BATCH INTEGRAL

La tabla fija el conjunto cerrado y el orden total. `occurred_at` e ID
determinan la secuencia conforme a §25.3; `occurred_at` no se copia al member.
`safe_message_sha256` es SHA-256 de los bytes UTF-8 de la columna mensaje
exacta mostrada, sin newline.

| Seq | Record | Staging issue / occurred_at | Código | Severity/phase | Field / disposition | Mensaje seguro exacto |
| ---: | ---: | --- | --- | --- | --- | --- |
| 1 | 1 | `00000000-0000-7000-8000-000000000021`<br>`2026-09-01T00:00:02Z` | `CLASSIFICATION_PROJECTION_NOT_EVALUABLE` | `WARNING/CLASSIFY` | `definition.title`<br>`PROJECTION_NOT_EVALUABLE` | `Classification projection is not evaluable`<br>SHA-256 `a89f47c8625b707f33c69144e174954a4c6a5d632dda36a62bdc83c158f41e01` |
| 2 | 2 | `00000000-0000-7000-8000-000000000022`<br>`2026-09-01T00:00:03Z` | `DEFINITION_IDENTITY_UNAVAILABLE` | `ERROR/CANONICALIZE` | `definition.source_definition_id`<br>`OBSERVATION_NOT_PROCESSABLE` | `Definition identity is unavailable`<br>SHA-256 `ed84e51ac002c61191aa514610558fedf0dffd3c609b1c7872d23f42cdaf9fcf` |
| 3 | 2 | `00000000-0000-7000-8000-000000000023`<br>`2026-09-01T00:00:04Z` | `OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE` | `ERROR/CANONICALIZE` | `occurrence.last_seen_at`<br>`OBSERVATION_NOT_PROCESSABLE` | `Occurrence replay identity is unavailable`<br>SHA-256 `77004e1d91aa611397f24fa38e214179bce7cc7988de86bdebb9786d12bd818b` |
| 4 | 2 | `00000000-0000-7000-8000-000000000024`<br>`2026-09-01T00:00:05Z` | `REQUIRED_FIELD_INVALID` | `ERROR/CANONICALIZE` | `exposure.port`<br>`OBSERVATION_NOT_PROCESSABLE` | `Required exposure port is invalid`<br>SHA-256 `8c2583aeb049c3086a736199573ef5c9797b4b0294b249e41b83e0a5c16c6eba` |
| 5 | 2 | `00000000-0000-7000-8000-000000000025`<br>`2026-09-01T00:00:06Z` | `SOURCE_ASSET_IDENTITY_UNAVAILABLE` | `ERROR/CANONICALIZE` | `asset.identifiers`<br>`OBSERVATION_NOT_PROCESSABLE` | `Source asset identity is unavailable`<br>SHA-256 `2aa3b2e44f1eca2866483548d2a27cbdc345b43940b6f9af68ea6b1bad0b5be6` |

#### Issue member 1 — sequence 1

```json
{"code":"CLASSIFICATION_PROJECTION_NOT_EVALUABLE","disposition_effect":"PROJECTION_NOT_EVALUABLE","domain":"TIVM/SNAPSHOT_V2/ISSUE_MEMBER","field_path":{"state":"PRESENT","value":"definition.title"},"issue_member_version":1,"issue_sequence":1,"phase":"CLASSIFY","record_sequence":{"state":"PRESENT","value":1},"safe_details_sha256":{"state":"ABSENT"},"safe_message_sha256":"a89f47c8625b707f33c69144e174954a4c6a5d632dda36a62bdc83c158f41e01","severity":"WARNING","staging_issue_id":"00000000-0000-7000-8000-000000000021"}
```

Longitud 519; SHA-256 `e541120aaa1e7b22988cedf58853af8c2b3fcf5713421cd229976abff73e9fbe`.

#### Issue member 2 — sequence 2

```json
{"code":"DEFINITION_IDENTITY_UNAVAILABLE","disposition_effect":"OBSERVATION_NOT_PROCESSABLE","domain":"TIVM/SNAPSHOT_V2/ISSUE_MEMBER","field_path":{"state":"PRESENT","value":"definition.source_definition_id"},"issue_member_version":1,"issue_sequence":2,"phase":"CANONICALIZE","record_sequence":{"state":"PRESENT","value":2},"safe_details_sha256":{"state":"ABSENT"},"safe_message_sha256":"ed84e51ac002c61191aa514610558fedf0dffd3c609b1c7872d23f42cdaf9fcf","severity":"ERROR","staging_issue_id":"00000000-0000-7000-8000-000000000022"}
```

Longitud 531; SHA-256 `284133c886404e4496723665b59a051da8a94b973318c1eb3826178482c807d7`.

#### Issue member 3 — sequence 3

```json
{"code":"OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE","disposition_effect":"OBSERVATION_NOT_PROCESSABLE","domain":"TIVM/SNAPSHOT_V2/ISSUE_MEMBER","field_path":{"state":"PRESENT","value":"occurrence.last_seen_at"},"issue_member_version":1,"issue_sequence":3,"phase":"CANONICALIZE","record_sequence":{"state":"PRESENT","value":2},"safe_details_sha256":{"state":"ABSENT"},"safe_message_sha256":"77004e1d91aa611397f24fa38e214179bce7cc7988de86bdebb9786d12bd818b","severity":"ERROR","staging_issue_id":"00000000-0000-7000-8000-000000000023"}
```

Longitud 530; SHA-256 `01c624934f3742274945002bc615842e8a34314447d8de3410e0e7a9eb746d17`.

#### Issue member 4 — sequence 4

```json
{"code":"REQUIRED_FIELD_INVALID","disposition_effect":"OBSERVATION_NOT_PROCESSABLE","domain":"TIVM/SNAPSHOT_V2/ISSUE_MEMBER","field_path":{"state":"PRESENT","value":"exposure.port"},"issue_member_version":1,"issue_sequence":4,"phase":"CANONICALIZE","record_sequence":{"state":"PRESENT","value":2},"safe_details_sha256":{"state":"ABSENT"},"safe_message_sha256":"8c2583aeb049c3086a736199573ef5c9797b4b0294b249e41b83e0a5c16c6eba","severity":"ERROR","staging_issue_id":"00000000-0000-7000-8000-000000000024"}
```

Longitud 504; SHA-256 `096ef37fcb62a6e2f787b2b46758ce78c0f9f74d69cdf89d3b23afb443ea58a5`.

#### Issue member 5 — sequence 5

```json
{"code":"SOURCE_ASSET_IDENTITY_UNAVAILABLE","disposition_effect":"OBSERVATION_NOT_PROCESSABLE","domain":"TIVM/SNAPSHOT_V2/ISSUE_MEMBER","field_path":{"state":"PRESENT","value":"asset.identifiers"},"issue_member_version":1,"issue_sequence":5,"phase":"CANONICALIZE","record_sequence":{"state":"PRESENT","value":2},"safe_details_sha256":{"state":"ABSENT"},"safe_message_sha256":"2aa3b2e44f1eca2866483548d2a27cbdc345b43940b6f9af68ea6b1bad0b5be6","severity":"ERROR","staging_issue_id":"00000000-0000-7000-8000-000000000025"}
```

Longitud 519; SHA-256 `f66e80c9cc310eb23000e82bd05f3802c63f315f6c134391259bf79e0e70a6ee`.

Correspondencia cerrada: el issue member 1 coincide con el único issue del
envelope 1; los issue members 2..5 coinciden, en el mismo orden y sin
renumeración, con los cuatro issues del envelope 2. No existe otro staging
issue ni otro issue member en la escena.

### 30.7 Roots integrales

Las tres cadenas usan exclusivamente los members de §§30.4–30.6, en sequence
1..N y con los domains plurales de §25.5.

| Cadena integral | N | Membership root SHA-256 |
| --- | ---: | --- |
| Canonical | 2 | `06cab197d6dd4c29a3ae62782bbec9ac03e353a74996fcdb4379c8cdc60cbdc5` |
| Classification | 2 | `fcbf9a5b27ab275f4595ee43dba19a3f9e2932b2ad4586997fe7596832ba4f63` |
| Issue | 5 | `14fba3c9a35b289f856fed9d2ca20a6744b2e7fed73ecd7eb949867dd1586d24` |

### 30.8 Headers y Snapshot — BATCH INTEGRAL

Los tres subheaders usan el mismo `compatibility_sha256` de §30.1. El Snapshot
referencia sus hashes exactos, el artifact del mismo batch y `total_records=2`.

#### Canonical header
```json
{"algorithm":"SHA-256","canonical_manifest_version":1,"canonical_records":2,"canonical_schema_version":1,"canonicalization":"TIVM_CANONICAL_JSON_V1","chain_version":1,"compatibility_sha256":"c75fa862bff6c97f57b3ae548e3151f8fc0091b725c7400d753ac8f1b0c7a24a","domain":"TIVM/SNAPSHOT_V2/CANONICAL_HEADER","member_count":2,"membership_root_sha256":"06cab197d6dd4c29a3ae62782bbec9ac03e353a74996fcdb4379c8cdc60cbdc5","not_processable_records":1,"processable_records":1,"total_records":2}
```

Longitud 481; SHA-256 `12b558aacbfc049cb6d4a7d17fd571b977c3391a3eb4258c481547f73c1a6767`.

#### Classification header
```json
{"algorithm":"SHA-256","chain_version":1,"classification_manifest_version":1,"compatibility_sha256":"c75fa862bff6c97f57b3ae548e3151f8fc0091b725c7400d753ac8f1b0c7a24a","domain":"TIVM/SNAPSHOT_V2/CLASSIFICATION_HEADER","evaluation_result":"NOT_EVALUATED","member_count":2,"membership_root_sha256":"fcbf9a5b27ab275f4595ee43dba19a3f9e2932b2ad4586997fe7596832ba4f63","not_evaluable_records":2,"not_evaluated_records":2,"projection_evaluable_records":0,"result_contract_version":1}
```

Longitud 475; SHA-256 `84baaeeb1b0c94e8e7474bbb3cde4f0cee688cf7008536f453465753c363b3f0`.

#### Issue header
```json
{"algorithm":"SHA-256","batch_seal_version":2,"chain_version":1,"compatibility_sha256":"c75fa862bff6c97f57b3ae548e3151f8fc0091b725c7400d753ac8f1b0c7a24a","domain":"TIVM/SNAPSHOT_V2/ISSUE_HEADER","error_count":4,"issue_manifest_version":1,"member_count":5,"membership_root_sha256":"14fba3c9a35b289f856fed9d2ca20a6744b2e7fed73ecd7eb949867dd1586d24","warning_count":1}
```

Longitud 365; SHA-256 `8b59c8751654443f754a10f6ec197ca319c144dc22580ac16678b317e43c37dd`.

#### Snapshot header
```json
{"algorithm":"SHA-256","artifact_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","batch_id":"00000000-0000-7000-8000-000000000032","canonical_header_sha256":"12b558aacbfc049cb6d4a7d17fd571b977c3391a3eb4258c481547f73c1a6767","classification_header_sha256":"84baaeeb1b0c94e8e7474bbb3cde4f0cee688cf7008536f453465753c363b3f0","domain":"TIVM/SNAPSHOT_V2/SNAPSHOT_HEADER","issue_header_sha256":"8b59c8751654443f754a10f6ec197ca319c144dc22580ac16678b317e43c37dd","manifest_key":"QUALYS_SCAN_REPORT_CSV_V1","manifest_version":1,"snapshot_manifest_version":1,"snapshot_schema_version":2,"tenant_id":"00000000-0000-7000-8000-000000000001","total_records":2}
```

Longitud 673; `snapshot_sha256=d091addcea8c3c44b853ef98789737b3596cf8a17f259b1ddb87971c9e3da4c8`.

### 30.9 Contadores, cobertura y grafo de dependencias

| Contador integral | Valor | Derivación desde members |
| --- | ---: | --- |
| `total_records` | 2 | record sequences únicos `1,2` |
| `canonical_records` / canonical `member_count` | 2 / 2 | dos canonical members |
| `processable_records` | 1 | canonical member 1 |
| `not_processable_records` | 1 | canonical member 2 |
| classification `member_count` | 2 | un member por canonical record |
| `projection_evaluable_records` | 0 | ningún member `EVALUABLE` |
| `not_evaluable_records` | 2 | ambos members `NOT_EVALUABLE` |
| `not_evaluated_records` | 2 | ambos members `NOT_EVALUATED` |
| issue `member_count` / `issue_count` | 5 / 5 | sequences únicas `1..5` |
| `warning_count` | 1 | issue member 1 |
| `error_count` | 4 | issue members 2..5 |
| INFO derivado | 0 | `5 - 1 - 4` |
| Missing/additional records | 0 / 0 | cobertura exacta de staging `1,2` |
| Duplicate record/issue sequences | 0 / 0 | PKs y secuencias publicadas |

Demostración 1:1:

```text
2 staging records
= 2 canonical rows
= 2 canonical members
= 2 classification materializations
= 2 classification members

5 staging issues
= 1 + 4 issues agregados en los dos envelopes
= 5 issue members
```

Grafo recalculado:

```text
logical records + closed staging issues
  -> two envelopes -> two envelope hashes
  -> two canonical members -> canonical root N=2 -> canonical header
  -> two server-side classification fingerprints
     -> two classification members -> classification root N=2
     -> classification header
  -> five issue members -> issue root N=5 -> issue header
  -> hashes of the three headers -> Snapshot header -> snapshot_sha256
```

Las identidades de §30.3 no cambian porque sus inputs no incluyen
clasificación ni issues. Todos los hashes integrales posteriores sí fueron
recalculados desde sus dependencias: envelope 1 cambia por su issue y estado de
proyección; envelope 2 por las sequences 2..5; canonical members por los hashes
de envelope; classification fingerprints/members por envelope, staging y
manifest; issue members por phase, sequences y mensajes; roots, headers y
Snapshot por sus respectivos miembros, contadores y referencias.

### 30.10 Vectores de frontera independientes

**VECTOR DE FRONTERA INDEPENDIENTE — NO FORMA PARTE DEL BATCH INTEGRAL**

Los bloques siguientes prueban solo una primitive o `state_0`. No se combinan
entre sí ni con los members integrales para formar un Snapshot, header o root
de `TIVM_GOLDEN_SCENE_0032_V1`.

| Caso independiente | Bytes/input | Longitud | SHA-256/root |
| --- | --- | ---: | --- |
| Presence `ABSENT` | `{"state":"ABSENT"}` | 18 | `13e6ff7c920dcc801b12d0fafa8f90fdbc307bb4c9ba39a499d47bef3b29355f` |
| Un CVE | `{"state":"PRESENT","value":["CVE-2024-9"]}` | 42 | `5600abc97080cc36628e6851b3cc770371fc555f41926d1e4702de7dcf7398e5` |
| Canonical chain N=0 | domain plural, chain version 1, count 0 | — | `6b278ee5dbbcf379f4b755c5f14feb358a59f369e71d5102f70c204a2012c633` |
| Classification chain N=0 | domain plural, chain version 1, count 0 | — | `846bda462ab2a4f6dba004670e224a33827f641570eaf7af42c727277170669d` |
| Issue chain N=0 | domain plural, chain version 1, count 0 | — | `1fa8247815b0ac57d5b2247cfec3cf9b571c210cc80091fa710f7497e1649038` |

La aceptación adicional conserva casos ASCII/no ASCII, escapes, límites exactos
y límite+1, pero ningún test futuro sustituye los bytes integrales publicados.


## 31. Anexo de trazabilidad completa del parche

La clasificación siguiente expresa la disposición **documental**. No afirma
que el código pausado cumpla el parche. `D2` es
`universal-ingestion-contract.md`, `D3` este documento y `D4`
`import-classification-learning.md`.

### 31.1 Revisión arquitectónica C/A/M/B

| ID | Disposición | Sección exacta / justificación |
| --- | --- | --- |
| C-1 | RESUELTO ENTRE VARIOS | D2 §21.1 y D3 §26.2: canonical row total y identidades nullable condicionales |
| C-2 | RESUELTO ENTRE VARIOS | D2 §11.6–11.7 y D3 §27.1: occurrence fuerte/fallback únicos; source-record null en `0032` |
| C-3 | RESUELTO ENTRE VARIOS | D2 §3/§20–21 y D3 §25.6/§30.3–30.4: un único schema, gramática binaria y golden bytes reales |
| A-1 | RESUELTO EN D3 | §24: tabla única de límites y peor caso del envelope |
| A-2 | RESUELTO ENTRE VARIOS | D2 §8 y D3 §11.4/§26.2: timestamp publicado por lineage inmutable |
| A-3 | RESUELTO EN D3 | §26.3: barrera compartida/exclusiva incluye issues |
| A-4 | RESUELTO ENTRE VARIOS | D2 §11.2 y D3 §25.6.2/§25.6.4/§27.2: token exclusivo `0x06` solo en identidad, sin alterar raw/envelope |
| A-5 | RESUELTO EN D3 | Histórico `0032/V1`, §§6.5/27.1: manifest e instancia dentro de strong occurrence; no reutilizable en contratos futuros |
| A-6 | RESUELTO EN D3 | §26.1 y §27.5: canonicidad, caller inputs y alcance real de SHA-256/TCB |
| A-7 | RESUELTO ENTRE VARIOS | D3 §27.4/§29 y D4 cabecera/§15: solo `NOT_EVALUATED`, cero binding productivo y reevaluación derivada futura |
| A-8 | RESUELTO ENTRE VARIOS | Cabeceras D2 0.6, D3 0.7 y D4 0.9: todos permanecen en revisión |
| M-1 | RESUELTO EN D3 | §6.4/§27.2: tenant+asset en preimagen y lookup completo |
| M-2 | RESUELTO EN D3 | §27.4: igualdad de projection state mediante constraint trigger |
| M-3 | RESUELTO EN D3 | §25.4: identidades exactas de contadores |
| M-4 | RESUELTO EN D3 | §26.1/§27.5: principal desde contexto IAM |
| M-5 | RESUELTO EN D3 | §28: orden total único |
| M-6 | RESUELTO ENTRE VARIOS | D2 §11.7/§21.2 y D3 §27.1: evidence hash y resultados verificables |
| M-7 | RESUELTO EN D3 | §§4.2/29: el descriptor Qualys imposible nunca se siembra ni se implementa; perfiles reales requieren contratos separados |
| M-8 | RESUELTO ENTRE VARIOS | D2 §8 y D3 §12: `SOURCE_TIMESTAMP_INCONSISTENT` y efecto |
| M-9 | RESUELTO EN D2 | §3.1/§20: severidad única como texto; raw separado |
| M-10 | RESUELTO EN D2 | §3.1/§21: una sola ruta occurrence serializada |
| M-11 | RESUELTO EN D3 | §27.3: matriz de nombres calificados por dominio |
| M-12 | RESUELTO EN D2 | §21: `times_detected`/`source_status` solo en envelope |
| M-13 | RESUELTO ENTRE VARIOS | D2 §7.1/§21.1 y D3 §26.2: sin ID estable = `NOT_PROCESSABLE`, semantic futuro |
| M-14 | RESUELTO EN D3 | Histórico `0032/V1` en §27.1; para contratos futuros solo un cambio de `occurrence_semantics_version` puede producir identidad distinta, bajo transición explícita |
| M-15 | RESUELTO ENTRE VARIOS | D2 §11.2 y D3 §27.2: source indicator fuera; TLS normalizado dentro |
| M-16 | RESUELTO EN D3 | §§4.2/29: infraestructura sin adapter/binding; cada perfil real exige contrato propio y binding explícito bajo gates |
| M-17 | DIFERIDO CON GATE EXPLÍCITO | §29: medir locks/downgrade y dividir solo por beneficio demostrado |
| B-1 | RESUELTO EN D3 | §14.2: `search_path=pg_catalog,pg_temp`, nombres calificados |
| B-2 | RESUELTO EN D2 | §21: identifier sequence refleja orden canónico exacto |
| B-3 | RESUELTO EN D3 | §25.4: contenido exacto de compatibility digest |
| B-4 | RESUELTO EN D3 | §27.3: `REFERENCE_AMBIGUOUS` documentado |
| B-5 | RESUELTO EN D2 | §3.1/§21: evidence hash condicional, sin hash vacío inventado |
| B-6 | RESUELTO ENTRE VARIOS | D2 §6 y D3 §6.2/§27.2: nombres lógicos únicos `protocol_name`/`protocol_version` y mapping físico explícito |
| B-7 | RESUELTO EN D3 | §27.2: tabla base y obligación de mapping legacy por adapter |
| B-8 | RESUELTO EN D3 | §28: UUID/texto exacto para advisory key |
| B-9 | RESUELTO EN D3 | §6.5/§27.1: se codifica `zone_basis` efectivo |

### 31.2 Diez puntos del contraste

| Punto | Disposición | Sección exacta / alcance |
| --- | --- | --- |
| 1.1 Envelope incompleto | RESUELTO EN D2 | §3 remite sin alternativa a §21; §21 es el schema cerrado de trece miembros; la reparación de código permanece fuera |
| 1.2 JSON no canónico aceptado | RESUELTO ENTRE VARIOS | D2 §20 y D3 §26.1/§30 |
| 1.3 Headers Python/PostgreSQL distintos | RESUELTO EN D3 | §25 y golden headers integrales §30.8 |
| 1.4 `NOT_PROCESSABLE` sin occurrence | RESUELTO ENTRE VARIOS | D2 §21.1 y D3 §26.2 |
| 1.5 Finalización `VALIDATING` | RESUELTO EN D3 | §26.3, criterio de cero filas |
| 1.6 Fingerprint materialización caller | RESUELTO EN D3 | §27.4 fórmula server-side y firma sin hash |
| 1.7 Tipos/coerciones | RESUELTO EN D3 | §26.1 tipos estrictos y descriptor de normalizadores |
| 1.8 Orden CVE | RESUELTO ENTRE VARIOS | D2 §7.2/§20 y D3 §30 aceptación |
| 1.9 Drift ORM/migración | RESUELTO EN D3 | §29 gate de paridad explícita; `alembic check` insuficiente |
| 1.10 Orden inverso de locks | RESUELTO EN D3 | §28 |

### 31.3 Defectos físicamente reproducidos por Codex

Estos renglones no declaran reparado el código. La disposición documental fija
la especificación; toda corrección física queda **DIFERIDA CON GATE EXPLÍCITO**
hasta una tarea autorizada posterior y nueva auditoría.

| ID físico | Defecto reproducido | Disposición documental | Gate |
| --- | --- | --- | --- |
| F-1 | Envelope parcial | RESUELTO EN D2 | implementar D2 §21 y vector §30.1/30.2 |
| F-2 | Bytes no canónicos aceptados | RESUELTO ENTRE VARIOS | criterio `NONCANONICAL...=False` de §26.1 |
| F-3 | Headers divergentes | RESUELTO EN D3 | cuatro hashes integrales de §30.8 byte a byte |
| F-4 | `NOT_PROCESSABLE` rechazado | RESUELTO ENTRE VARIOS | caso 89=89 de §26.2 |
| F-5 | Snapshot desde `VALIDATING` | RESUELTO EN D3 | cero filas del criterio §26.3 |
| F-6 | Fingerprint `abab...` del caller | RESUELTO EN D3 | firma sin parámetro y fórmula §27.4 |
| F-7 | bool/int/string y normalizer 999 | RESUELTO EN D3 | negativos estrictos §26.1 |
| F-8 | CVE desordenados aceptados | RESUELTO EN D2 | orden por bytes y rechazo/normalización contractual |
| F-9 | Drift ORM/DDL | RESUELTO EN D3 | gate de catálogo §29 |

### 31.4 Trece hallazgos no cubiertos por probes

Se mantienen explícitos aunque dupliquen IDs anteriores.

| ID no probado | Hallazgo original | Disposición |
| --- | --- | --- |
| NP-1 / A-1 | Límites contradictorios | RESUELTO EN D3 §24 |
| NP-2 / A-2 | Timestamp local publicado | RESUELTO ENTRE VARIOS: D2 §8, D3 §11.4 |
| NP-3 / A-3 | Issues fuera de barrera | RESUELTO EN D3 §26.3 |
| NP-4 / A-4 | `EMPTY`/`ABSENT` fragmenta exposición | RESUELTO ENTRE VARIOS: D2 §11.2, D3 §25.6.2/§25.6.4/§27.2 |
| NP-5 / A-5 | Strong occurrence sin manifest | RESUELTO históricamente para `0032/V1` en D3 §27.1; contratos futuros siguen §33.2 |
| NP-6 / A-7 | `NOT_EVALUATED` irreversible | RESUELTO ENTRE VARIOS: D3 §27.4/§29, D4 §15 |
| NP-7 / A-8 | Gobernanza de estados | RESUELTO ENTRE VARIOS: cabeceras 0.6/0.7/0.9 |
| NP-8 / M-1 | Finding sin asset en bytes | RESUELTO EN D3 §6.4/§27.2 |
| NP-9 / M-3 | Checks laxos de conteos | RESUELTO EN D3 §25.4 |
| NP-10 / M-4 | Origen del principal | RESUELTO EN D3 §26.1/§27.5 |
| NP-11 / M-6 | Evidencia variante sin dato verificable | RESUELTO ENTRE VARIOS: D2 §21.2, D3 §27.1 |
| NP-12 / M-7 | Seed con descriptores inexistentes | RESUELTO EN D3 §§4.2/29: solo authority; descriptor imposible no operativo |
| NP-13 / M-8 | Issue cronológico ausente | RESUELTO ENTRE VARIOS: D2 §8, D3 §12 |

### 31.5 Reauditoría externa N-1 a N-10

La reauditoría recibió como parciales `C-3`, contraste `1.1`, `A-4` y `NP-4`.
Solo se marcan resueltos tras las correcciones exactas indicadas aquí; no se
altera la contabilidad ni la disposición de los 47 hallazgos anteriores.

| ID | Estado después del parche | Sección de resolución | Evidencia normativa | Gate restante |
| --- | --- | --- | --- | --- |
| N-1 | RESUELTO ENTRE VARIOS | D2 §3 y §21 | §3 ya no contiene schema alternativo; §21 es el único schema serializable, con exactamente trece miembros top-level y sin claves adicionales | segunda reauditoría documental |
| N-2 | RESUELTO EN D3 | §6, §25.6 y §30.3 | `TIVM_IDENTITY_BINARY_V1` cierra primitivas, anchos, presence, `field()`, orden y rechazo; cuatro preimágenes reales publican longitud y SHA-256 | conformidad de implementación en una tarea futura autorizada y segunda reauditoría |
| N-3 | RESUELTO ENTRE VARIOS | D2 §21.3.1 y D3 §12/§30.2 | allowlist cerrada y ordenada; cada basis fija productor, resultado, issue e identidad nullable; el vector ejerce cuatro relaciones | segunda reauditoría documental |
| N-4 | RESUELTO EN D2 | §21.3.2 | `sensitivity_flags` es set cerrado y ordenado; `NETWORK_DATA` es el único valor de `0032` y tiene productor, consumidores y significado | segunda reauditoría documental |
| N-5 | RESUELTO ENTRE VARIOS | D2 §21.3.3 y D3 §24/§26.3 | el envelope contiene todos los issues de la observación; exceder 64 issues o 1 MiB falla cerrado sin envelope parcial ni Snapshot | prueba física queda fuera de este parche |
| N-6 | RESUELTO EN D3 | §6 y §25.6.1 | la preimagen consume exactamente los octetos del normalizador contractual y prohíbe NFKC u otra normalización Unicode adicional | conformidad de implementación futura |
| N-7 | RESUELTO ENTRE VARIOS | D2 §21.3.3 y D3 §25.3/§26.3 | `issue_sequence` es único y batch-wide, se asigna con orden total reproducible, se copia sin renumerar y queda bajo la barrera de sellado | prueba concurrente futura |
| N-8 | RESUELTO EN D3 | §6.2 y §27.2 | la exposición usa exclusivamente `protocol_name` y `protocol_version`; cualquier nombre físico distinto exige mapping explícito | conformidad de implementación futura |
| N-9 | RESUELTO EN D3 | §25.5 | se documenta la separación intencional entre domains singulares de miembro y plurales de cadena | segunda reauditoría documental |
| N-10 | RESUELTO EN D3 | §25.4 | V1 no serializa ni permite `info_count`; se deriva como `member_count - warning_count - error_count` | segunda reauditoría documental |

### 31.6 Segunda reauditoría: R-1 a R-3

Esta tabla añade la escena de cierre sin reabrir N-1 a N-10 ni modificar las
filas o la contabilidad de los 47 hallazgos anteriores.

| ID | Estado después del cierre | Sección exacta | Evidencia | Gate restante |
| --- | --- | --- | --- | --- |
| R-1 | RESUELTO EN D3 | §12 y §§30.1–30.9 | `CLASSIFICATION_PROJECTION_NOT_EVALUABLE` usa exclusivamente `WARNING/CLASSIFY`; el record 1 contiene su issue sequence 1 y projection `NOT_EVALUABLE`; el record 2 contiene sequences 2..5; existen exactamente 2 canonical, 2 classification y 5 issue members; roots, contadores, headers, referencias y `snapshot_sha256` se derivan del mismo batch integral | reauditoría externa final enfocada |
| R-2 | RESUELTO EN D2 | D2 §11.3 | D2 difiere expresamente la única codificación de definition identity a D3 §6.1 y `TIVM_IDENTITY_BINARY_V1` de §25.6, sin formular otra preimagen | reauditoría externa final enfocada |
| R-3 | RESUELTO EN D3 | §§30.1 y 30.10 | `TIVM_GOLDEN_SCENE_0032_V1` identifica todos los bloques integrales; los casos N=0 y atómicos llevan la etiqueta de frontera independiente y se prohíbe combinarlos en el Snapshot integral | reauditoría externa final enfocada |

Ningún hallazgo se descarta silenciosamente. No se usa
`DESCARTADO CON JUSTIFICACIÓN`: la recomendación de división se conserva como
gate medible, y los defectos físicos permanecen fuera del alcance documental.

## 32. Decisiones congeladas por el parche

Permanecen sin rediseño: Definition/Finding/Observation separados; CVE
many-to-many y fuera de identidades; IP contextual; cinco presence states;
RLS/FORCE; catálogos globales; opt-in server-side; Snapshot V2 con membresía en
tablas y cadena incremental; coexistencia V1/V2; ausencia de backfill;
downgrade fail-closed; reglas/drift/ML fuera de `0032`; ninguna equivalencia
cross-scanner automática; ningún merge por texto. D4 continúa borrador y sus
reglas futuras no validan retroactivamente la implementación pausada.

## 33. Delta físico multiescáner posterior a `0032`

Esta sección traduce D2 §22 a requisitos físicos. El subconjunto OpenVAS CSV
aprobado fue materializado por `20260920_0033`, posterior y lineal a
`20260829_0032`; no modifica los golden vectors ni la semántica V1 de `0032`.
Los restantes perfiles multiescáner continúan diferidos y sin bindings
productivos.

### 33.1 Precedencia y compatibilidad

- D2 §22 gobierna contratos y bindings creados después de la enmienda
  multiescáner y prevalece sobre las fórmulas y expectativas históricas
  incompatibles de §§6.5, 6.8, 15.1, 20, 21 y 27.1.
- `CanonicalSecurityObservationV1` y `TIVM_GOLDEN_SCENE_0032_V1` no cambian.
- No se añaden claves a un envelope V1 cerrado ni se recalculan snapshots.
- Todo cambio de envelope requiere versión nueva; todo cambio de identidad u
  occurrence usa su versión semántica propia.
- La coexistencia V1/V2 y la ausencia de backfill permanecen congeladas.

### 33.2 Objetos físicos mínimos futuros

| Área | Requisito físico | Invariante |
| --- | --- | --- |
| Source contract | `scanner_family`, `artifact_format`, `export_profile`, `contract_version`, hashes de recognition/encoding/mapping | la clave completa es única e inmutable; lifecycle global existente |
| Capacidades | nivel máximo `CUSTODIABLE/CANONICALIZABLE/PUBLISHABLE` y estrategia occurrence | el binding no puede exceder la capacidad aprobada |
| Occurrence | `occurrence_semantics_key/version`, separadas del manifest | un parche técnico no cambia replay |
| Scope | estado `COMPLETE/PARTIAL/UNKNOWN`, descriptor canónico y digest ligados al batch/artifact | ausencia o remediación por desaparición solo con scopes completos comparables |
| Locator raw | variante cerrada CSV/XML con offsets y longitud | el digest cubre el slice original, no reserializado |
| Source extensions | schema/version/hash, bytes inline canónicos o referencia privada+size+SHA | sin objeto libre, sin truncamiento y fuera de identidad |
| Asset selector | selector scheme, scope, normalizer y precedencia | exactamente un basis; fallback determinista |
| Recognition | descriptor required/optional/forbidden y resultado de selección | exactamente un candidato o abstención |

Los nombres de columnas/tablas y la distribución exacta requieren revisión de
schema contra la implementación vigente; esta sección fija semántica e
invariantes, no un DDL improvisado.

Para los contratos futuros, ambas preimágenes de occurrence contienen
`source_instance_id`, `source_namespace`,
`occurrence_semantics_key/version` y, según la estrategia, el ID normalizado o
los bytes semánticos cerrados por el contrato. Excluyen `manifest_key/version`,
parser, mapping, `contract_version` técnico, nombre de archivo, hash del
artifact completo, número/posición de fila e ID de batch/importación. Si solo cambia uno de esos
componentes técnicos, replay debe producir la misma occurrence. Si cambia la
semántica, debe cambiar `occurrence_semantics_key/version` y existir una
transición probada contra falsos replay y falsos `REOBSERVED`.

Las fórmulas binarias futuras son exactas y usan las primitivas de §25.6:

```text
source_occurrence_identity_v2 =
SHA-256(
  ascii("TIVM/SOURCE_OCCURRENCE_IDENTITY_V2") || 0x00
  || uint16_be(occurrence_identity_version)
  || uuid_bytes(source_instance_id)
  || lp_utf8(source_namespace)
  || lp_utf8(occurrence_semantics_key)
  || uint16_be(occurrence_semantics_version)
  || lp_utf8(normalized_source_occurrence_id)
)

source_occurrence_fingerprint_v2 =
SHA-256(
  ascii("TIVM/SOURCE_OCCURRENCE_FINGERPRINT_V2") || 0x00
  || uint16_be(occurrence_fingerprint_version)
  || uuid_bytes(source_instance_id)
  || lp_utf8(source_namespace)
  || lp_utf8(occurrence_semantics_key)
  || uint16_be(occurrence_semantics_version)
  || uint32_be(octet_length(occurrence_semantic_bytes))
  || occurrence_semantic_bytes
)
```

`occurrence_semantic_bytes` son los bytes cerrados y versionados por
`occurrence_semantics_key/version`; no incluyen el nombre o versión del
manifest técnico. Cambiar su composición exige cambiar esa versión semántica.
Un contrato `NONE` no calcula ninguno de los dos hashes.

#### 33.2.1 Aclaración preproductiva 4C para los cuatro CSV

Para `TENABLE_CSV_V1`, `OPENVAS_CSV_V1`,
`QUALYS_TECHNICAL_REPORT_CSV_V1` y `QUALYS_SCAN_RESULTS_CSV_V1`, esta sección
del 2026-09-20 sustituye exclusivamente las preimágenes incompatibles de
§33.2. Es una corrección anterior a bindings e imports productivos; no crea V2,
DDL ni persistencia.

```text
scope_4c =
    lp_utf8(contract_key)
  || uint16_be(contract_version)
  || uuid_bytes(source_instance_id)
  || lp_utf8(source_namespace)

strong_occurrence_preimage_4c =
    ascii("TIVM/CSV/STRONG_OCCURRENCE") || 0x00 || uint16_be(1)
  || scope_4c
  || lp_utf8(normalized_source_occurrence_id)

functional_occurrence_preimage_4c =
    ascii("TIVM/CSV/OCCURRENCE_FINGERPRINT") || 0x00 || uint16_be(1)
  || scope_4c
  || definition_identity_sha256
  || source_asset_identity_sha256
  || exposure_identity_sha256
  || lp_utf8(selected_basis)
  || lp_utf8(basis_value)
  || (lp_utf8(zone_basis) solo para CONTRACT_TIMESTAMP/SOURCE_OBSERVED_AT)
```

`selected_basis` es exactamente `CONTRACT_TIMESTAMP`, `SOURCE_RUN_ID` o
`SOURCE_OBSERVED_AT`. `basis_value` es, respectivamente, el local datetime
canónico o el run ID normalizado. No se concatenan dos bases. La prioridad es
strong ID, timestamp contractual, run ID explícito y observed-at explícito.

Qualys Technical usa `Last Detected.local_datetime` y `zone_basis`; OpenVAS usa
`Result ID` UUID. Tenable y Qualys Scan Results solo usan contexto externo
explícito porque el corpus no demostró metadata de ejecución segura. La etiqueta
`Launch Date` del Qualys Scan medido no contiene un timestamp interpretable.

La source finding identity usada por el comparador puro tiene domain propio y
el mismo `scope_4c`, seguido por definition, source asset y exposure identities.
No presume tenant ni resolved Asset. Filename, ruta, extensión, artifact hash,
record sequence/position, import/batch ID, reception time y UUID aleatorio quedan
fuera de todas estas preimágenes.

```text
inline_evidence_preimage_4c =
    ascii("TIVM/CSV/EVIDENCE/INLINE") || 0x00 || uint16_be(1)
  || uint32_be(octet_length(evidence_bytes)) || evidence_bytes

private_evidence_preimage_4c =
    ascii("TIVM/CSV/EVIDENCE/PRIVATE") || 0x00 || uint16_be(1)
  || verified_evidence_sha256 || uint64_be(size_bytes)
```

Evidencia `ABSENT` o `EMPTY` no genera fingerprint. El comparador indexa el
baseline sin depender de su orden y devuelve exactamente una decisión por fila
actual: `NEW`, `REOBSERVED`, `DUPLICATE`, `EVIDENCE_VARIANT` o
`NOT_PROCESSABLE`. No elimina filas. Una variación de material canónico con la
misma occurrence emite `CANONICAL_VARIANT` y no puede clasificarse
`DUPLICATE`.

#### 33.2.2 Aclaración preproductiva 4E-P2 para la identidad de activo OpenVAS

Para `OPENVAS_CSV_V1`, esta sección del 2026-09-24 retira la rama hostname de
`source_asset_identity_v1`. OpenVAS publica con `OPENVAS_CONTEXTUAL_IP_V1`
(tenant + source instance + namespace + IP canónica): el hostname se conserva
como selector observado, pero no es identidad fuerte ni sustituye a una IP
ausente, vacía o inválida. Una fila sin IP válida queda `NOT_PROCESSABLE` con
`SOURCE_ASSET_IDENTITY_UNAVAILABLE`, conserva raw, evidencia y timestamps,
entra en el Snapshot y no se publica. Tenable y Qualys no cambian.

La función física `ingestion.openvas_source_asset_identity_v1`, sembrada por
`20260829_0033`, queda redefinida por `20260922_0034` sin la rama hostname; la
preimagen de la rama IP no cambia, por lo que las identidades de filas con IP
válida son idénticas byte a byte. Bajo el mismo principio de §33.2.1 no se crea
versión nueva: la corrección es anterior a bindings productivos e imports reales
con este contrato. `0034` rechaza el upgrade si existe alguna fila OpenVAS
persistida con hostname presente y sin IP válida, y rechaza el downgrade en la
situación simétrica; nunca deja identidades de ambas definiciones mezcladas.
Occurrence, `occurrence_semantics_key/version` y el digest de secuencia canónica
no cambian.

### 33.3 Estado de soporte y publicación

La función controlada que abre un batch verifica server-side:

1. un único `SourceContractKey` habilitado;
2. reconocimiento determinista contra el descriptor sellado;
3. nivel requerido por la operación;
4. hashes de parser, recognition, encoding, mapping y normalizadores;
5. estrategia occurrence aprobada;
6. scope inicial derivado de fuente o `UNKNOWN`;
7. expected versions vigentes.

Un contrato `CUSTODIABLE` no crea canonical rows. Uno
`CANONICALIZABLE` puede finalizar un snapshot canónico con filas
`NOT_PROCESSABLE`, pero no publicar. Solo `PUBLISHABLE` llega a resolución y
publicación. La aplicación no eleva el nivel ni sustituye `UNKNOWN`.

### 33.4 Raw locator y decodificación

Los locators futuros se serializan bajo `TIVM_CANONICAL_JSON_V1` mediante
schemas cerrados:

```json
{"byte_length":456,"byte_start":123,"kind":"CSV_LOGICAL_RECORD_V1","logical_record_ordinal":8}
```

```json
{"byte_length":456,"byte_start":123,"kind":"XML_ELEMENT_SLICE_V1","logical_record_ordinal":1,"record_selector":"/get_reports_response/report/results/result","source_element_id":{"state":"ABSENT"}}
```

Los enteros son no negativos, `byte_length > 0`, el rango debe estar contenido
en el artifact y el slice recalculado debe reproducir `raw_record_sha256`.
`source_element_id` no es occurrence ID. El terminador externo CSV queda fuera;
los saltos quoted quedan dentro.

El decoder opera por campo bajo una política versionada. Un fallo produce
`SOURCE_TEXT_DECODING_INVALID`, estado `INVALID` y referencia raw. Se prohíbe
fallback global. La función controlada deriva processability según la
participación del campo; el caller no puede elegirla.

### 33.5 Completitud y comparación histórica

El descriptor de scope incluye, cuando la fuente los aporta, filtros, totals,
paginación, ventana temporal, targets y versión. Sus bytes y hash quedan ligados
al batch y al Snapshot. `UNKNOWN` usa un descriptor cerrado que declara la
ausencia de prueba; no usa `NULL` ambiguo.

La comparación histórica calcula `scope_comparable` server-side. Requiere dos
estados `COMPLETE`, misma familia semántica y equivalencia exacta de los campos
de alcance definidos por el contrato. Con `PARTIAL`, `UNKNOWN` o scopes no
comparables:

- se permiten señales positivas observadas;
- se bloquean cierre, remediación o ausencia inferidos;
- se emite un resultado calificado y auditable, nunca silencio.

### 33.6 Cardinalidad source row–Finding–occurrence

Se mantiene una canonical row/member por registro fuente. Antes de introducir
una relación muchos-a-uno se exige un corpus publicable que demuestre la
cardinalidad y cierre:

- preimagen exacta de occurrence;
- asociación de todas las rows y variantes de evidencia;
- unión canónica de CVE sin incorporarlos a identidad;
- orden y member bytes;
- participación en roots y `snapshot_sha256`;
- lifecycle, concurrencia, RLS/ACL y downgrade.

El artifact Tenable no contiene por sí mismo una base segura de occurrence. Sus
1 019 rows y 544 tuplas candidatas no autorizan a crear 544 occurrences. Solo
`source_run_id` o `source_observed_at` reales, suministrados explícitamente,
habilitan el fingerprint 4C; sin ese contexto todas las filas se conservan
`NOT_PROCESSABLE`.

### 33.7 `source_extensions`

Una futura versión del envelope incorpora `source_extensions` como objeto
cerrado con `schema_key`, `schema_version` y valores tipados declarados. Los
bytes inline participan en `canonical_envelope_sha256`; el objeto completo queda
fuera de todas las preimágenes identitarias. El límite agregado se calcula
dentro del ceiling de 1 MiB de §24, descontando el peor caso de los demás campos.
No se fija otro número hasta publicar ese cálculo.

Overflow inline produce referencia privada, `size_bytes` y SHA-256. Si falla la
custodia, la row queda `NOT_PROCESSABLE`; no se trunca. Se requieren golden
vectors con cero, uno y múltiples campos, Unicode, bytes inválidos,
externalización y exceso no custodiable.

### 33.8 Tenable CSV medido

El contrato candidato Tenable debe fijar, como mínimo:

| Tema | Decisión física obligatoria |
| --- | --- |
| Definition | authority aprobada + `Plugin ID`; no inferir `source_type` |
| Asset | FQDN válido o `SOURCE_HOSTNAME` source-scoped; no inventar IP |
| Port | token físico `0` → `PRESENT(0)`; `1..65535` → `PRESENT(n)` |
| Protocol | conservar `tcp`, `udp` o `icmp` medido |
| CVE | colección 0..64; la forma de una fila no cambia el modelo many-to-many |
| Encoding | bytes raw + decoder por campo; tres daños no autorizan cp1252 global |
| Occurrence | `SOURCE_RUN_ID` o `SOURCE_OBSERVED_AT` solo con contexto explícito real; sin contexto, `NONE` |
| Publicación | fuera de 4C; sin contexto, 1 019 rows `NOT_PROCESSABLE`; no inventar fecha |
| Completitud | `UNKNOWN` |

Antes del binding se necesitan golden vectors del mismo export profile y una
segunda muestra para separar campos opcionales/licenciados de marcadores
estables.

### 33.8.1 Qualys CSV sin trending medido

El perfil de 28 columnas carece de ID y fecha de detección por resultado. En el
artifact medido, `Launch Date` no contiene un timestamp interpretable y no
puede poblar occurrence. 4C admite `SOURCE_RUN_ID` o `SOURCE_OBSERVED_AT`
únicamente como contexto real y explícito del caller; sin ese contexto, las 992
filas se conservan `NOT_PROCESSABLE`. 4C no publica ni crea bindings.

### 33.9 Matriz de resolución documental 2026-09-12

| Hallazgo/decisión | Disposición | Norma | Implementación |
| --- | --- | --- | --- |
| `QUALYS-001` | PARCHEADO documentalmente | D2 §22.4 | descriptor por perfil pendiente |
| `GB-002` | PARCHEADO documentalmente | D2 §22.3; D3 §33.5 | persistencia scope pendiente |
| `GB-004` | PARCHEADO documentalmente | D2 §§22.4–22.5 | recognition/locator XML pendiente |
| `TENABLE-001` | RESUELTO PREPRODUCTIVO 4C | D2 §§22.10 y 22.14 | contexto explícito real o `NOT_PROCESSABLE`; sin base inventada |
| `TENABLE-002` | GATE | D2 §22.10; D3 §33.6 | diseño muchos-a-uno diferido |
| `TENABLE-003` | PARCHEADO documentalmente | D2 §§22.4–22.6 | recognition/decoder pendiente |
| `TENABLE-004` | PARCHEADO documentalmente | D2 §§22.8, 22.10 | capacidades condicionales pendientes |
| `TENABLE-005` | RESUELTO PREPRODUCTIVO 4C | D2 §§22.9 y 22.14; D3 §§33.2.1 y 33.8 | `Port=0` como `PRESENT(0)` y golden vector sintético |
| `D1`–`D12` | RESUELTO ENTRE D2/D3/D4 | D2 §22; D3 §33; D4 §23 | ninguna programación autorizada |
| `AUD-MS-001` | CERRADO por reauditoría externa | D2 §§4, 20.4 y 22.5; D3 §§13 y 33.4 | raw slice futuro único; `0032` intacta |
| `AUD-MS-002` | PARCHEADO documentalmente; requiere reauditoría final | D2 §§11.6 y 22.7; D3 §§6.5, 21, 27.1 y 33.2 | pruebas V1 rotuladas; cambio técnico futuro conserva occurrence |
| `AUD-MS-003` | PARCHEADO documentalmente; requiere reauditoría final | `FINDINGS.md` §§0, 1, 6, 7.7, 7.17 y 7.18 | cortes históricos marcados y estado vigente único |
| `AUD-MS-004` | CERRADO por reauditoría externa | `FINDINGS.md` §§0 y 6 | clave cualificada por familia y alias explícitos |
| `AUD-MS-005` | PARCHEADO documentalmente; requiere reauditoría final | D2 §§13.2 y 19; D3 §§4.2, 29 y 30; D4 §§6, 21 y 23 | descriptor imposible solo histórico; perfiles reales separados |
| `AUD-MS-006` | ACLARADO PREPRODUCTIVO 4C | D2 §§22.10, 22.12 y 22.14; D3 §§33.2.1 y 33.8.1 | contexto explícito real; sin contexto queda `NONE`/`NOT_PROCESSABLE` |
| `AUD-MS-007` | CERRADO por reauditoría externa | `FINDINGS.md` §§7.17 y 7.18 | `tools/` queda evidencia histórica fuera de Git |

Los cuatro cierres proceden de la reauditoría externa sustantiva del
2026-09-12, SHA-256
`2f2612c97cd93a5477d4e478b2de06229983e37b97a3bafdde97efa2611cbdc0`;
no son autocierres de este parche. `PARCHEADO documentalmente` significa
corrección aplicada y pendiente de reauditoría final independiente; no equivale
a `CERRADO` ni a conformidad física.

### 33.10 Gates de implementación y aceptación

Antes de programar un adapter nuevo o completo:

1. dos muestras selladas del mismo perfil y, cuando exista, CSV/XML del mismo
   evento;
2. descriptor de reconocimiento sin cero ni múltiples candidatos;
3. raw slices reproducibles con multiline, terminadores y XML complejo;
4. decoder con daño localizado y sin corrupción de texto válido;
5. sentinelas, selectores y extensiones con golden vectors;
6. replay del mismo artifact sin crecimiento;
7. reexport del mismo scan y scan posterior;
8. prueba de scope/completitud e inferencias negativas;
9. revisión de límites, locks, RLS/ACL y downgrade;
10. reauditoría documental externa antes de modificar código.

No se reanuda `0032`, no se crean bindings productivos y no se declara soporte
de Tenable XML/.nessus, Qualys XML ni perfiles Greenbone CSV distintos de
`OPENVAS_CSV_V1` sin artifacts medidos.
