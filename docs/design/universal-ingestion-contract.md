# Contrato de diseño — Contrato universal de Ingestion

| Campo | Valor |
| --- | --- |
| Versión | `0.3` |
| Fecha | `2026-08-29` |
| Estado | `BORRADOR PARA REVISIÓN` |
| Proyecto | `TIVM Core v2` |

Este documento define el contrato canónico al que debe convertir cada adaptador
los registros lógicos de scanners, plataformas de consolidación y fuentes de
pentesting antes de que TIVM resuelva activos, clasifique, compare historia,
publique, deduplique o enriquezca. Su tipo conceptual es
`CanonicalSecurityObservationV1`.

Es una especificación normativa de diseño. No crea modelos, migraciones,
parsers, reglas, endpoints ni datos. El diseño de reglas universales depende de
este contrato mediante
[`import-classification-learning.md`](import-classification-learning.md).

## 1. Objetivo y frontera

Una fila, resultado XML, objeto JSON u otra unidad lógica de fuente produce
como máximo una `CanonicalSecurityObservationV1`. El adaptador interpreta la
fuente; después de esa conversión ningún módulo canónico contiene ramas de
negocio por scanner, plataforma de exportación o cliente.

La fuente solo determina:

- selección del adaptador y parsing;
- semántica y alcance de sus identificadores;
- transformaciones deterministas declaradas por su contrato;
- procedencia, integridad, auditoría y replay.

El contrato no autoriza al adaptador a:

- inventar activos, puertos, protocolos, servicios, URLs, fechas o CVE;
- convertir texto libre de evidencia en campos técnicos estructurados;
- decidir equivalencia entre scanners;
- escribir directamente Assets, Findings, Observations o Knowledge;
- mezclar atributos administrativos del usuario con atributos técnicos;
- sustituir severidad reportada por CVSS, inteligencia o riesgo TIVM.

Los usuarios pueden asignar responsables, ubicación, contexto organizacional u
otros atributos administrativos posteriores. No pueden editar en el import los
atributos técnicos declarados por la fuente; una corrección exige nueva
evidencia o un workflow explícito y auditado distinto.

```mermaid
flowchart LR
    A[Artifact inmutable] --> B[Parse contractual]
    B --> C[CanonicalSecurityObservationV1]
    C --> D[Validación canónica]
    D --> E[Staging mutable]
    E --> F[Clasificación contractual, reglas o revisión]
    F --> G[Materializar resultado o NOT_EVALUATED]
    G --> H[Construir manifests]
    H --> I[Finalizar Snapshot V2 inmutable]
    I --> J[Resolución de Asset y comparación histórica]
    J --> K[Publicación de Finding y Observation]
    K --> L[Enriquecimiento TIVM]
```

## 2. Estado vigente inspeccionado

### 2.1 Capacidades existentes

`NormalizedRecordV1/V2` ya conserva:

- sistema y namespace de fuente;
- IDs de registro, ocurrencia, asset y plugin;
- colección de identificadores observados de activo;
- título, severidad reportada y severidad técnica candidata;
- referencias normalizadas, incluidas varias referencias por registro;
- puerto, protocolo y servicio opcionales;
- evidencia, hash y locator;
- parser, mapping y versión del contrato normalizado;
- familia, solución, metadata, detalles sanitizados y tiempos adicionales en
  V2.

Staging conserva payload normalizado, hashes, validación, resolución y
publicación bajo RLS tenant. Technical Snapshot fija artifact, parser, mapping,
normalización, staging, revisión de clasificación e issues. La comparación histórica distingue `NEW`,
`REOBSERVED`, `EVIDENCE_VARIANT`, `DUPLICATE`, `REJECTED` y
`NOT_PROCESSABLE`. La publicación enlaza Observations con artifact, batch,
source instance, staging record y snapshot.

Assets usa UUID tenant y mantiene identificadores observados separados. El
catálogo Knowledge normaliza CVE globalmente. Findings y Observations conservan
procedencia, exposición, referencias, severidad y evidencia.

### 2.2 Brechas físicas frente a este contrato

| Brecha | Estado vigente | Consecuencia futura |
| --- | --- | --- |
| Estados de presencia | `PRESENT`, `PRESENT_EMPTY`, `ABSENT`, `UNKNOWN`, `UNSUPPORTED` | Deben mapearse sin ambigüedad al contrato V1 |
| Tipos de asset persistibles | `SOURCE_ASSET_ID`, `HOSTNAME`, `FQDN`, `IP_ADDRESS` | Faltan `DNS_NAME`, `NETBIOS` y tipo autorizado extensible |
| URL | No existe campo URL canónico; hay contexto no reversible o detalle de evidencia | Requiere campo tipado, sin extracción desde texto |
| TLS/SSL | No existe atributo universal de exposición; el campo Qualys observado no es booleano | Requiere descriptor tipado, sin coerción a bool |
| Definición semántica | Campos de plugin y resúmenes de evidencia | Falta objeto tipado de definición separado de evidencia |
| Impacto | Sin campo semántico universal | Requiere campo opcional |
| Recomendación | V2 tiene `solution`; algunos parsers la guardan solo en evidencia | Debe converger en campo tipado o quedar fuera de reglas |
| CVSS de scanner | V2 lo promueve a campos normalizados | El contrato universal lo deja como metadata/evidencia de origen; Knowledge es autoridad |
| Ocurrencia | Faltan `last_fixed_at`, `times_detected` y `source_status` tipados | Requiere extensión canónica |
| Fecha sin zona | La validación actual exige timezone | No puede representar fuentes locales sin inventar un instante |
| Varios CVE | La colección y publicación lo permiten parcialmente; algún parser admite uno solo | Adaptadores y límites deben alinearse |
| Relación CVE | `finding_references` permite varios CVE, pero agrega por Finding y no referencia la Observation que declaró cada uno | Requiere relación Observation–referencia y conserva `finding_references` como agregado Finding–Knowledge |
| Snapshot | Formato histórico sin versión explícita de manifest universal | Requiere Snapshot V2, sin reescribir V1 |
| Fingerprint de registro | El fingerprint de todo el payload validado se guarda también como `source_record_fingerprint`; ese payload contiene clasificación y severidad | Separar fingerprint de validación de la proyección contractual de replay |
| Identidad histórica | El hash, la búsqueda y el índice de Finding pueden incorporar `finding_type`; el fingerprint de publicación también lo contiene | Deben versionarse para que clasificación no cambie identidad semántica o histórica |

Estas brechas bloquean la implementación directa del contrato como si V2 ya lo
satisficiera. No invalidan los datos ni snapshots existentes.

## 3. Envelope canónico V1

```text
CanonicalSecurityObservationV1
├── schema_version
├── assessment_type
├── provenance
├── asset_identifiers[]
├── exposure
├── definition
├── occurrence
└── evidence
```

Es inmutable una vez validado. El objeto tipado autoritativo y su serialización
canónica se producen juntos; ninguna frontera acepta payload y fingerprint
independientes.

### 3.1 Tabla completa

| Ruta canónica | Tipo conceptual | Obligación V1 | Participa en | Regla |
| --- | --- | --- | --- | --- |
| `schema_version` | literal `1` | Siempre | Compatibilidad | No mutable |
| `assessment_type` | enum cerrado | Siempre | Compatibilidad y políticas | No se deriva del tenant |
| `provenance.source_tool_key` | clave global | Siempre | Scope de IDs y auditoría | Herramienta real, no cliente |
| `provenance.source_tool_version` | `FieldValue[str]` | Según fuente | Reproducibilidad | No inventar |
| `provenance.source_contract_family` | clave global | Siempre | Compatibilidad | Contrato, no instancia |
| `provenance.source_contract_version` | entero positivo | Siempre | Compatibilidad | Igualdad exacta V1 |
| `provenance.source_contract_descriptor_sha256` | 32 bytes | Siempre | Compatibilidad | Descriptor exacto aprobado |
| `provenance.parser_key` | texto acotado | Siempre | Reproducibilidad | Allowlist contractual |
| `provenance.parser_version` | texto acotado | Siempre | Reproducibilidad | Igualdad exacta V1 |
| `provenance.mapping_version` | entero positivo | Siempre | Reproducibilidad | Descriptor hasheado |
| `provenance.mapping_descriptor_sha256` | 32 bytes | Siempre | Reproducibilidad | Mapping exacto aprobado |
| `provenance.normalized_schema_version` | entero positivo | Siempre | Compatibilidad | No reinterpretar |
| `provenance.definition_authority_registry_version` | entero positivo | Siempre | Compatibilidad | Registry exacto que autorizó authority/tool/contrato |
| `provenance.source_occurrence_id` | `FieldValue[str]` | Si existe | Replay/ocurrencia | Acotado por contrato/instancia |
| `provenance.artifact_sha256` | 32 bytes | Siempre | Integridad | Hash del artifact original |
| `provenance.raw_record_sha256` | 32 bytes | Siempre | Integridad | Unidad lógica declarada |
| `provenance.source_record_fingerprint` | 32 bytes versionados | Condicional | Replay | No es identidad de finding |
| `provenance.source_record_fingerprint_version` | entero positivo | Con fingerprint | Replay | Algoritmo explícito |
| `provenance.record_sequence` | entero ≥ 1 | Siempre | Trazabilidad | No es identidad semántica |
| `provenance.locator` | objeto cerrado/acotado | Siempre | Trazabilidad | No es identidad semántica |
| `asset_identifiers[]` | colección tipada | ≥ 1 válido | Resolución de asset | No elegir uno destructivamente |
| `exposure.port` | `FieldValue[int]` | Opcional | Identidad de exposición | 0–65535 si `PRESENT` |
| `exposure.transport_protocol` | `FieldValue[str]` | Opcional | Identidad de exposición | Solo valor explícito |
| `exposure.application_service` | `FieldValue[str]` | Opcional | Contexto/exposición | No inferir desde puerto |
| `exposure.url` | `FieldValue[str]` | Opcional | Exposición | Solo campo estructurado |
| `exposure.transport_security` | `FieldValue[SourceTransportSecurityV1]` | Opcional | Exposición | Indicador raw y semántica normalizada separada |
| `definition.definition_authority_key` | clave del authority registry | Siempre | Identidad de definición | Namespace global dueño real |
| `definition.source_definition_id` | `FieldValue[str]` | Condicional | Identidad de definición | No universal sin authority |
| `definition.title` | `FieldValue[str]` | Condicional | Semántica/presentación | Requerido sin CVE |
| `definition.cve_ids` | `FieldValue[list[str]]` | Opcional | Knowledge | Ordenado y sin duplicados |
| `definition.source_description` | `FieldValue[str]` | Opcional | Semántica | Separado de evidencia |
| `definition.source_impact` | `FieldValue[str]` | Opcional | Semántica | Separado de resultados |
| `definition.source_recommendation` | `FieldValue[str]` | Opcional | Semántica | No es enriquecimiento TIVM |
| `definition.source_category` | `FieldValue[str]` | Opcional | Semántica | Taxonomía de origen |
| `definition.source_type` | `FieldValue[str]` | Opcional | Semántica | Tipo reportado |
| `definition.reported_severity` | `FieldValue[str/int]` | Opcional | Procedencia | Valor original conservado |
| `definition.normalized_technical_severity` | `FieldValue[enum]` | Condicional | Clasificación técnica | Mapping contractual |
| `occurrence.observed_at` | `FieldValue[SourceTimestampV1]` | Opcional | Cronología | Sin UTC inventado |
| `occurrence.first_seen_at` | `FieldValue[SourceTimestampV1]` | Opcional | Cronología | Fuente reportada |
| `occurrence.last_seen_at` | `FieldValue[SourceTimestampV1]` | Opcional | Cronología | Fuente reportada |
| `occurrence.last_fixed_at` | `FieldValue[SourceTimestampV1]` | Opcional | Cronología fuente | No demuestra cierre TIVM |
| `occurrence.times_detected` | `FieldValue[int]` | Opcional | Evidencia de recurrencia | No crea ocurrencias |
| `occurrence.source_status` | `FieldValue[str]` | Opcional | Procedencia | No es lifecycle TIVM |
| `occurrence.source_occurrence_id` | `FieldValue[str]` | Opcional | Identidad de ocurrencia | Igual a provenance |
| `evidence.summary_sanitized` | `FieldValue[str]` | Opcional | Evidencia | No identidad/clasificación automática |
| `evidence.payload_sanitized` | objeto cerrado/acotado | Opcional | Evidencia | Sin relaciones críticas |
| `evidence.reference` | `FieldValue[str]` | Condicional | Custodia | Referencia no pública |
| `evidence.evidence_sha256` | 32 bytes | Siempre | Integridad | Hash versionado |
| `evidence.sensitivity_flags` | objeto cerrado | Siempre | Política de acceso | No es feature ML |

`assessment_type` V1 admite únicamente:

- `VULNERABILITY_SCAN`;
- `WEB_APPLICATION_SCAN`;
- `PENETRATION_TEST`;
- `CONFIGURATION_ASSESSMENT`.

Agregar otro valor exige una nueva revisión contractual o una extensión
allowlisted que preserve todas las invariantes.

`definition.source_definition_id` es la única ubicación autoritativa y física
del ID de definición dentro del envelope. Provenance conserva su scope mediante
tool, contrato y authority, pero referencia ese valor; no lo copia. Del mismo
modo, `occurrence.source_occurrence_id` es el único valor autoritativo de
ocurrencia y la vista de provenance solo lo referencia. La serialización
canónica rechaza cualquier alias o copia contradictoria.

## 4. Procedencia e integridad

`source_tool_key` identifica el sistema técnico directo cuyo contrato produjo
el registro importado; puede ser un scanner o una plataforma de consolidación.
`definition_authority_key` identifica separadamente un namespace global,
único, estable e inmutable de identificadores de definición. Una plataforma de
consolidación o exportación solo es authority si crea y mantiene
contractualmente esas definiciones. Un tenant, marca del cliente, source
instance o namespace nunca es `source_tool_key` ni
`definition_authority_key`.

El authority registry contractual es global y versionado. Para cada entrada
declara exactamente:

- `definition_authority_key` y `definition_kind` admitido;
- normalizador versionado de `source_definition_id`;
- herramientas autorizadas para producir esa authority;
- familias y versiones de contrato autorizadas para representarla;
- garantía contractual de unicidad y estabilidad;
- versión del registro y compatibilidad con manifests.

La versión efectiva se materializa en
`provenance.definition_authority_registry_version` y en Snapshot V2. Cambiar
el registry nunca reinterpreta una observación histórica ni altera por sí solo
una `definition_identity_v1` ya calculada.

Herramienta, contrato, parser y mapping prueban procedencia y autorización para
representar la authority; no son partes adicionales de la identidad de una
definición con ID estable. Ninguno de esos valores ni la authority se acepta
desde un payload tenant sin validación contra el manifest y el registry. Si el
manifest no demuestra esa autorización, el resultado es
`UNSUPPORTED_SOURCE_CONTRACT` y abstención.

Para Qualys, los valores cerrados son `source_tool_key=QUALYS` y
`definition_authority_key=QUALYS_QID_CATALOG`; el QID normalizado pertenece a
ese namespace con independencia de que un contrato aprobado lo transporte por
CSV, API u otro formato. `QUALYS` y el contrato validan que el transporte pueda
representar esa authority, pero no fragmentan su identidad. Los clientes nunca
son authority. Si
un exportador no conserva la herramienta original, su manifest debe declarar
una authority propia de catálogo normalizado que realmente cree y mantenga la
definición, o abstenerse con contrato no soportado; nunca puede inferirla desde
tenant, nombre de archivo, instancia o contenido textual.

Los identificadores externos solo se aceptan después de validar:

```text
authority registry versionado
+ definition_authority_key y definition kind
+ source_tool_key autorizado
+ source_contract_family/version autorizado
+ source instance/namespace tenant, para ocurrencias y assets de fuente
```

El artifact SHA-256 cubre el archivo recibido. `raw_record_sha256` cubre la
unidad lógica de fuente según un algoritmo versionado en el contrato: por
ejemplo, el objeto lógico canónico de una fila CSV multilínea. No se presupone
que una fila lógica sea una línea física. `source_record_fingerprint` sirve
para replay cuando no existe occurrence ID fuerte; no sustituye la identidad
semántica de definición o finding.

Locator, secuencia, batch, artifact ID y nombre de archivo son trazabilidad. No
participan en identidad de asset, exposición, definición o finding.

## 5. Asset

`asset_identifiers` es una colección ordenada canónicamente y sin duplicados
exactos después de normalización. Debe conservar cada identidad aportada por la
fuente:

| Tipo | Normalización determinista |
| --- | --- |
| `IP_ADDRESS` | `ipaddress`, forma comprimida y lowercase |
| `FQDN` | trim, lowercase, punto final retirado, ≥ 2 labels válidos |
| `DNS_NAME` | trim, lowercase, nombre DNS válido; no implica FQDN |
| `HOSTNAME` | trim y regla contractual; no se completa dominio |
| `NETBIOS` | trim y normalización contractual case-insensitive |
| `SOURCE_ASSET_ID` | trim; scope por herramienta/contrato/instancia |
| `OTHER` | exige `identifier_namespace` allowlisted y normalizador versionado |

Cada elemento contiene tipo, estado, valor raw acotado cuando sea seguro,
valor normalizado y versión de normalización. Al menos uno debe quedar
`PRESENT` y válido. Si ninguno es válido, el registro se conserva en staging
como `NOT_PROCESSABLE` o cuarentena; no se crea un asset supuesto.

La resolución puede usar identificadores fuertes o débiles según el contrato,
pero no descarta los restantes ni selecciona un único hostname como si los
demás nunca hubieran existido.

## 6. Exposición

Puerto, protocolo de transporte, servicio de aplicación, URL y seguridad de
transporte son independientes. Todos admiten ausencia real.

- Un puerto no autoriza inferir protocolo o servicio.
- Un protocolo no autoriza asignar puerto predeterminado.
- `SSL`, `TLS` o equivalente explícito se conserva como indicador fuente en
  `SourceTransportSecurityV1`; `tls_enabled`, protocolo y versión solo se
  llenan si el manifest declara una traducción exacta. No se deducen por puerto
  ni por el nombre de la columna.
- Una URL solo se materializa desde un campo estructurado o nodo cuya semántica
  contractual sea URL.
- URLs, hosts o rutas encontrados dentro de output permanecen en evidencia.
- Un hallazgo host-level es procesable con `port`, `transport_protocol`,
  `application_service` y `url` en `ABSENT`.

La URL canónica conserva componentes explícitos normalizados de forma
versionada. No agrega scheme, host, puerto, path ni slash ausentes.

`SourceTransportSecurityV1` contiene `source_indicator`, `tls_enabled`,
`protocol_name` y `protocol_version`, cada uno con estado de presencia. Un token
no reconocido puede conservarse como `source_indicator=PRESENT` mientras los
otros quedan `ABSENT`; no vuelve no procesable al registro ni autoriza una
inferencia.

## 7. Definición técnica

`definition_authority_key` identifica el catálogo que realmente define el
sujeto técnico: por ejemplo, el catálogo de plugins de un scanner o el catálogo
de reglas de una plataforma de pentesting. Es una entrada del authority
registry global contractual, no una etiqueta libre.
No representa IAM, actor, aprobador, capability, cliente, tenant, exportador,
source instance ni namespace.

### 7.1 Obligaciones por clase de registro

| Clase | Requisitos mínimos | Tratamiento |
| --- | --- | --- |
| Con uno o más CVE | Asset válido; `cve_ids=PRESENT`; al menos source definition ID o título; conservar ambos si existen; procedencia e integridad | Relacionar cada CVE con Knowledge |
| Sin CVE | Asset válido; título `PRESENT`; source definition ID estable o semantic fingerprint provisional seguro | No fusionar cross-scanner por texto |
| Informativo | Asset válido y definición identificable; clasificación informativa | Severidad técnica `ABSENT`; sin riesgo/SLA |
| Host-level | Igual que su clase; exposición puede estar ausente | No inventar puerto/protocolo |
| Incompleto | Procedencia e integridad suficientes para conservarlo | `NOT_PROCESSABLE`, issue o cuarentena |
| Pentesting | Asset válido; título; definición de origen cuando exista; occurrence ID cuando exista | Revisión si la clasificación no es definitiva |

Un registro publicable necesita una definición identificable. Esto significa:

- source definition ID válido bajo `definition_authority_key`; o
- con o sin CVE, título y semantic fingerprint de definición seguros y
  contractualmente canonicalizados.

`source_description`, `source_impact` y `source_recommendation` solo se llenan
si el contrato prueba que son texto de definición, no output de la ocurrencia.
Si la fuente mezcla semántica y evidencia, el campo queda `INVALID` o fuera de
la proyección semántica; no se extrae un fragmento silenciosamente.

El semantic fingerprint no es un input independiente del envelope. El helper
versionado proyecta estos campos a `CanonicalizedSourceDefinition` y produce en
un solo objeto payload, bytes y fingerprint. Para no-CVE, staging y Snapshot V2
conservan esa salida junto con la definición fuente; el caller no puede
sustituir manualmente el hash.

### 7.2 Múltiples CVE

Decisión cerrada:

- `cve_ids` es una colección normalizada, ordenada y sin duplicados;
- normalización: uppercase y patrón CVE canónico;
- una fila fuente sigue siendo una sola observación;
- una observación puede relacionarse con varios CVE;
- no se duplica evidencia ni se crean occurrence IDs sintéticos por CVE;
- el enriquecimiento se ejecuta por cada CVE relacionado;
- se conserva la definición fuente que declaró el conjunto;
- CVE es una asociación many-to-many ortogonal a la identidad;
- CVE no reemplaza `definition_identity`, no constituye por sí solo finding
  identity y compartirlo no fusiona definiciones ni findings;
- una definición puede relacionarse con cero, uno o varios CVE;
- compartir algún CVE enlaza con el mismo catálogo Knowledge, pero no demuestra
  equivalencia de definiciones o findings entre scanners.

V1 admite hasta 64 CVE por observación. Superar el límite genera
`NOT_PROCESSABLE` y conserva el valor fuente bajo custodia de evidencia; no
trunca la colección silenciosamente.

Compatibilidad actual:

- el contrato normalizado ya usa una colección de referencias;
- publicación y `finding_references` pueden agregar varios CVE por Finding;
- el catálogo global normaliza CVE;
- `source_identity_context` admite actualmente hasta ocho referencias;
- el adaptador Tenable CSV vigente admite un único CVE por celda;
- no existe adaptador Qualys;
- no existe una relación directa Observation–referencia–Knowledge; la relación
  vigente pasa por referencias agregadas del Finding y no prueba qué
  Observation declaró cada CVE.

Frontera física futura cerrada: `0032` debe crear conceptualmente
`detection.observation_references`, tenant-aware, append-only y bajo RLS, entre
Observation y cada referencia normalizada. Incluye `tenant_id`,
`observation_id`, tipo, namespace, raw acotado, valor normalizado,
normalization version, match status y `vulnerability_id` nullable; usa FK
compuesta `RESTRICT` a Observation y FK `RESTRICT` a Knowledge cuando exista
match. Su unicidad es tenant + Observation + tipo + namespace + valor. Esa
relación conserva la atribución exacta de los hasta 64 CVE sin duplicar
evidencia. `finding_references` se mantiene como proyección agregada y
deduplicada Finding–Knowledge para consulta y enriquecimiento; no sustituye la
relación de origen. La Observation sigue enlazada a su staging record y
Snapshot V2.

Los demás límites de compatibilidad son brechas de implementación, no razones
para dividir una fila por CVE ni para incluir CVE en clasificación.

## 8. Ocurrencia y tiempo

Una ocurrencia conserva el estado y cronología reportados por la fuente. No
convierte `last_fixed_at` o `source_status` en cierre, remediación o lifecycle
TIVM.

`SourceTimestampV1` contiene:

| Campo | Semántica |
| --- | --- |
| `local_datetime` | Fecha/hora normalizada sin alterar sus componentes |
| `precision` | `DATE`, `MINUTE`, `SECOND` o precisión aprobada |
| `zone_basis` | `EXPLICIT_OFFSET`, `EXPLICIT_ZONE`, `CONTRACT_DECLARED`, `UNSPECIFIED` |
| `offset` | Solo si fue explícito o declarado por contrato |
| `zone_name` | Solo si la fuente/contrato lo declara |
| `instant_utc` | Solo si existe zona suficiente para calcularlo sin ambigüedad |
| `source_text_sha256` | Opcional, para integridad sin repetir texto sensible |

Una fecha como `MM/DD/YYYY HH:MM:SS` sin zona se representa con
`zone_basis=UNSPECIFIED`, `local_datetime` presente e `instant_utc=ABSENT`. No
se supone UTC ni la zona del servidor, tenant, usuario o archivo. Si el
contrato fuente declara inequívocamente una zona fija, se usa
`CONTRACT_DECLARED` y esa declaración entra en su descriptor/versionado.

El valor raw se conserva bajo custodia; `local_datetime` se parsea sin alterar
componentes. Comparaciones que requieran un instante global devuelven
`NOT_EVALUABLE` o se abstienen. El registro sigue siendo procesable. Si una
versión posterior del reporte o contrato aporta zona confiable, la conversión
es determinista, versionada y no reinterpreta snapshots anteriores.

Brecha física exacta: los validadores vigentes rechazan `datetime` sin
timezone y `detection.observations` solo ofrece columnas `timestamptz` para
`observed_at`, `source_first_seen_at` y `source_last_seen_at`; además no existe
`last_fixed_at`. `0032` debe representar en staging/Snapshot V2 el objeto
`SourceTimestampV1` y, al publicar, persistir por cada fecha el
`local_datetime` como `timestamp without time zone`, `zone_basis`, offset/zona
opcionales e `instant_utc` nullable. Las columnas `timestamptz` vigentes solo
pueden recibir `instant_utc`; nunca reciben el valor local fingiendo UTC.

Fechas sin instante comparable no se usan para ordenar globalmente. Solo una
representación local explícitamente seleccionada y versionada por un manifest
puede actuar como ancla de occurrence/replay dentro de su source instance; no
se convierte por ello en instante UTC ni participa en finding identity. Las
inconsistencias cronológicas producen issue y abstención, no corrección
automática.

## 9. Evidencia

Son evidencia, no semántica automática:

- results y outputs técnicos;
- banners;
- comandos y sus salidas;
- requests/responses;
- rutas y archivos;
- URLs encontradas dentro de texto;
- versiones instaladas observadas;
- metadata adicional no promovida por el contrato;
- referencias de proveedor no soportadas por Knowledge.

La evidencia se conserva mediante artifact inmutable, hash, locator y, cuando
sea seguro, payload o resumen sanitizado y acotado. Un resumen se identifica
como tal y nunca sustituye la evidencia original. Redacción, truncamiento y
custodia se declaran; no existe truncamiento silencioso. La evidencia no
participa automáticamente en:

- identidad de asset, definición o finding;
- clasificación universal;
- deduplicación;
- features o entrenamiento ML;
- enriquecimiento global.

Una promoción desde evidencia hacia un campo técnico exige una regla
determinista explícita en una nueva versión del contrato de fuente y pruebas
golden; no basta una heurística sobre texto libre.

Los permisos aparentes observados en un montaje externo WSL/Windows, incluido
un modo `0777` bajo `/mnt/c`, son una propiedad de interoperabilidad del
montaje, no el modelo objetivo de seguridad de TIVM. El importador no modifica
los permisos del archivo fuente externo ni sirve artifacts directamente desde
Downloads. Una importación autorizada copia o transfiere el artifact a
almacenamiento administrado privado, con mínimo privilegio, aislamiento tenant,
hash verificado antes y después de la custodia, referencias opacas no
enumerables, permisos Linux privados u ACL equivalente de object storage y
retención/eliminación gobernadas por política auditable. Ningún control confía
en los permisos aparentes del montaje externo.

## 10. Semántica de ausencia

Todo campo opcional usa exactamente un estado:

| Estado | Significado | ¿Incluye `value`? | Efecto |
| --- | --- | ---: | --- |
| `ABSENT` | La fuente no aportó el campo o valor | No | No inferir |
| `EMPTY` | El campo existía y estaba vacío | No | Distinto de ausencia |
| `PRESENT` | Existe un valor válido y normalizado | Sí | Consumible |
| `INVALID` | Había valor, pero no satisface el contrato | No; raw queda en evidencia | Issue/abstención |
| `NOT_APPLICABLE` | El contrato demuestra que el concepto no aplica | No | Solo por regla contractual |

Invariantes:

- `PRESENT` exige valor; los demás estados lo prohíben;
- cero es un valor presente válido solo cuando el dominio lo permite;
- cadena vacía nunca se convierte en cero, fecha o identificador;
- `ABSENT` no se convierte en `NOT_APPLICABLE`;
- `NOT_APPLICABLE` permanece distinto y solo existe si el manifest lo autoriza
  para ese campo;
- `INVALID` nunca entra en un fingerprint ni resolver: si afecta identidad o
  procesabilidad obligatoria produce `NOT_PROCESSABLE`; si afecta solo un campo
  opcional de clasificación, la observación puede conservarse pero esa
  proyección es `NOT_EVALUABLE`, crea issue y se abstiene;
- no existen valores por defecto para puerto, protocolo, servicio o zona;
- `UNKNOWN` y `UNSUPPORTED` del contrato vigente no pasan directamente: el
  adaptador debe justificar su traducción a `INVALID`, `ABSENT` o
  `NOT_APPLICABLE`.

## 11. Identidades universales

Las identidades siguientes son independientes y versionadas.

### 11.1 Identidad de asset

El asset canónico es un UUID tenant. Los identificadores observados son
candidatos y relaciones, no sustitutos del UUID. La resolución considera el
tipo, valor normalizado, fuente, autoridad y fortaleza contractual. Varias
identidades compatibles se adjuntan al mismo asset; conflicto o ambigüedad se
abstiene.

### 11.2 Identidad de exposición

Se calcula dentro del asset sobre los estados y valores explícitos de puerto,
protocolo, servicio, URL y transport security. Ausencia forma parte de la
identidad exacta; no se rellena. El algoritmo y normalizador son versionados.

### 11.3 Identidad de definición

La identidad se calcula con un helper puro y versionado. Usa bytes canónicos,
campos length-prefixed y un domain separator propio; no concatena textos de
forma ambigua.

Con un ID estable autorizado por el authority registry:

```text
definition_identity_v1 =
SHA-256(
  domain_separator
  + identity_version
  + definition_authority_key
  + normalized_source_definition_id
)
```

`source_tool_key`, contract family/version, parser y mapping validan que el
origen esté autorizado para representar la authority y permanecen en
procedencia/compatibilidad. No fragmentan esta identidad cuando cambia
únicamente un transporte aprobado. No se aceptan desde un payload tenant no
validado.

Sin un ID estable:

```text
definition_identity_v1 =
SHA-256(
  domain_separator
  + identity_version
  + definition_authority_key
  + definition_kind
  + semantic_fingerprint_version
  + semantic_fingerprint
)
```

Este semantic fingerprint es la proyección semántica transport-neutral
autorizada por la authority, no un fingerprint de validación ni el fingerprint
del resolver de clasificación cuando este incluye compatibilidad contractual.
Definiciones de authorities diferentes nunca se fusionan.

CVE es una relación many-to-many ortogonal. No reemplaza
`definition_identity_v1`, no constituye finding identity y no fusiona
definiciones o findings. Knowledge se enriquece por cada CVE asociado sin
borrar la definición fuente.

### 11.4 Identidad de finding

Dentro del tenant:

```text
asset UUID
+ exposure identity
+ internal definition identity aprobada
+ identity algorithm version
```

Mientras no exista equivalencia cross-scanner aprobada, la internal definition
identity conserva el scope de la definición fuente. Clasificación, severidad,
evidencia, artifact, batch, fila, locator y fechas no forman parte de la
identidad del finding.

Esto exige una corrección física previa a reglas universales. Hoy:

- `validation_service` reutiliza el fingerprint del payload normalizado como
  `source_record_fingerprint`; ese payload incluye
  `finding_type_candidate`, severidad reportada y severidad técnica;
- `historical_identity_key` añade `finding_type` cuando no existe
  `source_identity_context`;
- `uq_findings_dedup` y `_finding_for_identity` incorporan o filtran
  `finding_type`;
- el fingerprint de publicación incluye `finding_type`.

`0032` debe versionar y separar esas funciones. Asset identity, exposure
identity, definition identity, finding identity, source occurrence identity,
replay identity y historical comparison identity excluyen clasificación y
severidad. El fingerprint de validación puede cubrir el payload completo y el
receipt de un comando puede cubrir el resultado solicitado, pero ninguno se
reutiliza como identidad de replay o finding. La migración debe introducir un
`source_record_fingerprint` contractual dedicado y una nueva versión de
identidad/índice de Finding sin `finding_type`, preservando intactas las
versiones históricas.

### 11.5 Identidad de Observation

`Observation` recibe al publicar un UUIDv7 opaco, inmutable y no derivado de
QID, CVE, fechas, archivo, locator o hashes. Cada nueva reobservación recibe una
nueva Observation. Un replay idempotente devuelve la Observation existente y
no asigna otro UUID. El UUID identifica la entidad publicada; no decide por sí
solo replay, reobservación o finding identity.

### 11.6 Source occurrence identity

La source occurrence identity es la clave funcional usada para determinar si
dos registros representan la misma ocurrencia declarada por la fuente. Cuando
existe `source_occurrence_id` fuerte, su scope es:

```text
tenant
+ source instance/namespace
+ source contract
+ source_occurrence_id
```

No se fabrica un occurrence ID. Esta clave funcional no es el UUID de
Observation ni finding identity.

### 11.7 Replay identity, duplicado, reobservación y nuevo

La replay identity usa la source occurrence identity fuerte cuando existe. En
su ausencia usa un occurrence/replay fingerprint contractual versionado,
acotado por tenant y source instance/namespace. El raw record hash, el
fingerprint de validación, el semantic fingerprint y el occurrence/replay
fingerprint son finalidades distintas y nunca se reutiliza uno como otro.

| Resultado | Condición conceptual |
| --- | --- |
| Replay/`DUPLICATE` | Misma identidad fuerte de ocurrencia, o mismo fingerprint autorizado, sin conflicto de evidencia |
| Conflicto | Misma identidad fuerte con evidencia incompatible |
| `REOBSERVED` | Nueva ocurrencia que resuelve al mismo finding identity |
| `NEW` | No existe finding con esa identidad exacta |
| `EVIDENCE_VARIANT` | Evidencia adicional contractualmente agregable al mismo finding, sin crear definición |

Archivo, hash completo del artifact, batch, fila, secuencia y locator nunca
deciden `NEW` o `REOBSERVED`; solo participan en integridad y trazabilidad.

## 12. Frontera de enriquecimiento

| Capa | Contenido |
| --- | --- |
| Importado | Asset identifiers, exposición explícita, CVE, definición fuente, severidad reportada, fechas, IDs, procedencia y evidencia |
| Derivado determinísticamente | Normalización de IP/DNS/protocolo/puerto/URL/CVE/fechas, technical severity contractual, fingerprints y clasificación contractual definitiva |
| Enriquecido por TIVM | Descripción oficial CVE, CVSS oficial/versionado, EPSS, KEV, CWE, exploits/PoC, referencias, inteligencia, riesgo y prioridad |

La fuente puede reportar CVSS u otras métricas, pero en V1 permanecen como
metadata/evidencia de origen y no como atributos canónicos de definición ni
enriquecimiento confiable. CVSS oficial y su versión pertenecen a Knowledge.
La severidad del scanner sí permanece como dato reportado.
`normalized_technical_severity` es una traducción contractual para operación;
no es CVSS oficial ni riesgo TIVM.

Cada CVE relacionado se enriquece independientemente. La ausencia de CVE deja
la definición fuente disponible para clasificación y una futura definición
interna aprobada; no dispara búsqueda o similitud automática.

## 13. Manifest y matriz Qualys V1 confirmados

El archivo privado fue leído una vez en modo binario/read-only desde su
ubicación externa, sin copiar filas ni mostrar valores. SHA-256 antes del
análisis:
`e76aa0676fa87d2b99487ddb55a3375f488cf2cbd76c04dd1626866fc54d9663`.

### 13.1 Evidencia física

| Propiedad | Resultado confirmado |
| --- | --- |
| Tamaño | 257.769 bytes |
| Codificación | UTF-8 estricto, sin BOM; compatible con ASCII pero no ASCII puro: 11 code points no ASCII, 9 distintos |
| CSV | Delimitador coma; quote character comilla doble; parse estricto sin error |
| Terminadores de registro | 100 CRLF fuera de comillas; cero LF/CR aislados fuera de comillas |
| Saltos dentro de campos quoted | 1.157 CRLF y 2.012 LF; 86 observaciones multilínea |
| Líneas físicas | 3.269; no equivalen a observaciones |
| Registros lógicos | 100: preámbulo 10, encabezado lógico 11 y 89 observaciones |
| Columnas/estructura | 33 columnas únicas; 89 filas válidas; cero defectuosas |
| Duplicados | Cero filas completas duplicadas |
| Activos/definiciones | 4 IP, 55 QID y 55 títulos distintos |
| CVE | 42 filas con CVE, 47 sin CVE, 50 menciones, 32 CVE distintos y 5 filas multi-CVE |
| Exposición | 76 filas con puerto+protocolo; 13 con ambos vacíos; cero con solo uno; 89 tuplas IP+QID+puerto+protocolo distintas |
| SSL | 27 filas presentes, 62 vacías, un token no vacío distinto; no es un token booleano contractual |
| Fechas | 89 First/Last Detected válidas en `MM/DD/YYYY HH:MM:SS`, sin zona; Date Last Fixed vacío en las 89 |
| Severidad | 89 enteros válidos, todos entre 1 y 5 |
| URL/Service | No existen columnas explícitas |
| Estabilidad QID | Cero QID inestables en título, severidad, CVE, Threat, Impact, Solution o Category |
| `Results` | 31 QID aparecen varias veces; 23 cambian `Results` y abarcan 49 filas; por tanto es evidencia variable, aunque no cambia en cada repetición |
| Identificadores en definición | Cero filas donde Threat, Impact o Solution contengan IP, DNS, NetBIOS o FQDN de su propia fila |

Threat, Impact y Solution sí contienen URLs genéricas en 13, 2 y 49 filas,
respectivamente. Permanecen texto de definición porque son estables por QID,
pero esas URLs no se promueven a `exposure.url` y la proyección global de
fingerprint las sustituye por el token estable `[URL]`. El texto completo sigue
bajo custodia tenant/origen.

### 13.2 Descriptor cerrado

| Clave | Valor V1 |
| --- | --- |
| `manifest_id` | `QUALYS_SCAN_REPORT_CSV_V1` |
| `assessment_type` | `VULNERABILITY_SCAN` |
| `source_tool_key` | `QUALYS` |
| `contract_family` | `QUALYS_SCAN_REPORT_CSV` |
| `source_contract_version` | `1` |
| `definition_authority_key` | `QUALYS_QID_CATALOG` |
| `definition_authority_registry_version` | `1` |
| `definition_kind` | `SCANNER_VULNERABILITY_DEFINITION` |
| `parser_key` / `parser_version` | `qualys-scan-report-csv` / `1.0.0` |
| `mapping_version` | `1` |
| `normalized_schema_version` | `CanonicalSecurityObservationV1` / `1` |
| `definition_identity_version` | `1` |
| `semantic_fingerprint_version` | `1` |
| `occurrence_fingerprint_version` | `1` |
| encoding/BOM | UTF-8 estricto / ausente |
| CSV | coma, comilla doble, registros CRLF, campos quoted multilínea CRLF o LF |
| preámbulo/header | 10 registros de preámbulo; header exacto en registro lógico 11 |

Orden exacto de header:

```text
IP, DNS, NetBIOS, Tracking Method, OS, IP Status, QID, Title,
Vuln Status, Type, Severity, Port, Protocol, FQDN, SSL,
First Detected, Last Detected, Times Detected, Date Last Fixed,
CVE ID, Vendor Reference, Bugtraq ID, Threat, Impact, Solution,
Exploitability, Associated Malware, Results, PCI Vuln, Ticket State,
Instance, OS CPE, Category
```

Una columna faltante, extra, duplicada o reordenada, otro delimitador/quote,
otro número de preámbulos o una codificación no declarada no cae en un mapping
aproximado: produce `UNSUPPORTED_SOURCE_CONTRACT` y abstención. Una nueva firma
Qualys exige otro manifest versionado.

Límites estructurales y semánticos V1: artifact ≤ 64 MiB, ≤ 1.000.000 registros
lógicos, 33 columnas, celda no-evidencia ≤ 65.536 caracteres, título ≤ 500,
cada texto semántico ≤ 16.384 y ≤ 64 CVE normalizados. Rebasar un límite
estructural que impida parsear/verificar la unidad o un límite semántico
requerido produce `NOT_PROCESSABLE`; no se trunca semántica para fabricar un
fingerprint. Una celda declarada exclusivamente como evidencia no se somete al
límite semántico y usa los límites de seguridad del artifact/registro definidos
por el parser contractual.

El límite independiente de evidencia inline sanitizada es 4.096 caracteres y
solo decide el modo de custodia. Superarlo no vuelve automáticamente
`NOT_PROCESSABLE` la observación: la evidencia completa se conserva mediante
artifact privado, locator, hash, sensitivity flags y referencia opaca. Si se
genera un resumen, queda marcado como resumen y no sustituye el original. Solo
se rechaza la observación si no existe ninguna forma segura, íntegra y
verificable de custodiar la evidencia necesaria.

Estados: columna declarada con contenido válido es `PRESENT`; columna declarada
vacía es `EMPTY`; concepto sin columna, como URL, Service o occurrence ID, es
`ABSENT`; valor no parseable es `INVALID`. V1 no asigna
`NOT_APPLICABLE` automáticamente. En estas 13 filas puerto y protocolo son
`EMPTY` —operacionalmente no hay exposición—, mientras URL y Service son
`ABSENT`. No se inventan defaults.

### 13.3 Proyecciones e identidades

`QID` es obligatorio, trim y decimal ASCII acotado; se persiste una sola vez en
`definition.source_definition_id`. `Title` es obligatorio y no tiene fallback.
Threat, Impact, Solution, Category y Type se proyectan a descripción, impacto,
recomendación, categoría y tipo. `Results` nunca entra en definición. `Instance`
no se declara occurrence ID sin semántica contractual adicional.

La proyección `SOURCE_DEFINITION_SEMANTICS_V1` incluye estados y valores
sanitizados de title, description, impact, recommendation, category y
source_type, además de contract family, authority y definition kind. Aplica
NFKC, normalización de saltos/whitespace, casefold y sustitución estable de
URLs; `subcategory=ABSENT` y `classification_attributes={}`. Excluye QID, CVE,
severidad, asset, exposición, fechas, Results, referencias, instancia y
procedencia tenant. Si quedan identificadores de ocurrencia o evidencia no
saneable, la observación canónica puede conservarse cuando sus campos
obligatorios continúan válidos, pero la proyección de clasificación es
`NOT_EVALUABLE`: no produce semantic fingerprint, no consulta el resolver,
genera un issue tenant y se abstiene. `NOT_PROCESSABLE` se reserva para fallos
de campos obligatorios del contrato o de las identidades necesarias para
procesar la observación.

Qualys V1 no dispone de un `source_occurrence_id` fuerte confirmado. Por ello,
`Last Detected` es obligatorio como ancla local de ocurrencia: conserva raw,
`local_datetime` y `zone_basis=UNSPECIFIED`; su representación local canónica
participa en el occurrence/replay fingerprint sin inventar UTC. Si falta o es
inválido, el adapter no fabrica una ocurrencia fuerte y el registro se conserva
con issue/abstención según la frontera de publicación.

El helper separado calcula conceptualmente:

```text
qualys_source_occurrence_fingerprint_v1 =
SHA-256(
  domain_separator
  + fingerprint_version
  + source instance/namespace
  + definition_identity_v1
  + source asset identity
  + exposure states/values
  + last_detected.local_datetime
  + zone_basis
)
```

En esta fórmula, `fingerprint_version` corresponde a
`occurrence_fingerprint_version` del manifest.

Su resultado se materializa como el
`provenance.source_record_fingerprint` contractual de Qualys V1 junto con
`source_record_fingerprint_version=1`; el nombre físico futuro puede precisar
su finalidad sin cambiar esta separación conceptual.

El scope tenant/source instance puede imponerse externamente en el modelo
físico, pero queda siempre cubierto por la unicidad funcional. Repetir el mismo
archivo o unidad con la misma fecha y los mismos componentes de replay produce
replay; otra `Last Detected` para el mismo finding
identity produce una nueva ocurrencia y `REOBSERVED`; la misma replay identity
con evidencia incompatible produce conflicto. `First Detected` no es el único
diferenciador porque puede permanecer constante y `Times Detected` nunca forma
identidad.

`raw_record_sha256` sigue cubriendo la fila lógica completa para integridad. El
fingerprint de validación cubre su contrato propio; el semantic fingerprint
cubre definición; el occurrence/replay fingerprint decide replay. Ninguno se
reutiliza para otro fin. El occurrence/replay fingerprint excluye
clasificación, severidad, Results, archivo, fila y locator, y nunca participa en
finding identity.

| Qualys | Campo canónico | Regla |
| --- | --- | --- |
| `IP` | `asset_identifiers[IP_ADDRESS]` | Normalización IP |
| `DNS` | `asset_identifiers[DNS_NAME]` | Conservar separado |
| `NetBIOS` | `asset_identifiers[NETBIOS]` | Conservar separado |
| `FQDN` | `asset_identifiers[FQDN]` | Conservar separado |
| `QID` | `definition.source_definition_id` | ID normalizado en authority `QUALYS_QID_CATALOG`; tool/contrato autorizan transporte |
| `Title` | `definition.title` | Texto de definición |
| `CVE ID` | `definition.cve_ids[]` | Parsear colección, ordenar, deduplicar |
| `Threat` | `definition.source_description` | Solo si descriptor confirma semántica |
| `Impact` | `definition.source_impact` | Solo semántica de definición |
| `Solution` | `definition.source_recommendation` | Solo semántica de definición |
| `Severity` | `definition.reported_severity` + mapping contractual | Conservar 1–5; actionable: 1→LOW, 2→MEDIUM, 3→HIGH, 4–5→CRITICAL; informational→severity técnica vacía |
| `Port` | `exposure.port` | Ausencia permitida |
| `Protocol` | `exposure.transport_protocol` | No inferir por puerto |
| `SSL` | `exposure.transport_security.source_indicator` | Conservar token; `tls_enabled=ABSENT` hasta mapping explícito |
| `First Detected` | `occurrence.first_seen_at` | Zona no especificada |
| `Last Detected` | `occurrence.last_seen_at` | Obligatorio; zona no especificada; ancla local de replay V1 |
| `Date Last Fixed` | `occurrence.last_fixed_at` | No implica cierre TIVM |
| `Times Detected` | `occurrence.times_detected` | Contador reportado |
| `Vuln Status` | `occurrence.source_status` | Estado de origen |
| `Type` | `definition.source_type` | Tipo reportado |
| `Category` | `definition.source_category` | Taxonomía fuente |
| `Results` | `evidence.payload_sanitized` | Nunca semántica automática |
| Vendor Reference/Bugtraq/Exploitability | Evidencia o referencia fuente | No enriquecimiento oficial |
| URL | `exposure.url=ABSENT` | No existe columna explícita |
| Service | `exposure.application_service=ABSENT` | No existe columna explícita |

Decisiones derivadas de la evidencia confirmada:

- el parser debe contar registros lógicos con un lector CSV que soporte campos
  quoted multilínea; `wc -l` no cuenta observaciones;
- los diez registros de preámbulo y el header lógico 11 forman parte de la
  firma contractual, no de las observaciones;
- las 89 observaciones se conservan como 89 unidades lógicas;
- las cinco filas con múltiples CVE siguen siendo cinco observaciones;
- las trece filas con puerto y protocolo vacíos siguen siendo procesables con
  ambos campos `EMPTY` y sin exposición inventada;
- URL y servicio permanecen `ABSENT`; no se extraen desde `Results`;
- la combinación observada de IP, QID, puerto y protocolo no se declara
  identidad universal por el solo hecho de ser única en un artifact;
- durante `0032`, como todavía no existe resolver de reglas, el submanifest de
  clasificación se materializa como `NOT_EVALUATED` antes de finalizar
  Snapshot V2;
- después de implementar la migración de reglas, una observación con proyección
  evaluable consulta el resolver exacto; `NO_MATCH`, `INCOMPATIBLE` o ausencia
  de decisión segura conducen a la orquestación `REVIEW_REQUIRED`;
- una proyección `NOT_EVALUABLE` no consulta el resolver y se abstiene con issue
  tenant.

## 14. Reglas universales y ML

Las reglas de clasificación se ejecutan únicamente después de validar
`CanonicalSecurityObservationV1` y proyectar su `SourceDefinitionSemantics`.

- no contienen tenant, cliente ni branches por marca;
- no alteran asset, exposición, definición, finding identity, occurrence,
  replay, deduplicación o enriquecimiento;
- la herramienta solo limita interpretación, compatibilidad y scope de IDs;
- una regla `ACTIVE` exacta puede reutilizarse entre tenants;
- las reglas exactas de la migración posterior a `0032` no resuelven
  equivalencias entre scanners;
- una decisión tenant nunca se convierte automáticamente en regla global;
- para CVE, la convergencia ocurre en Knowledge por CVE;
- sin CVE, se conserva definición fuente y semantic fingerprint hasta una
  definición interna aprobada.

ML permanece diferido. En el futuro podrá sugerir clasificación, mappings o
equivalencias cross-scanner, pero debe incluir confianza, novedad/OOD,
abstención y revisión humana. No puede reescribir imports históricos ni
promover automáticamente conocimiento tenant.

### 14.1 Alcance de manifests restantes

El manifest Qualys V1 de la sección 13 queda cerrado documentalmente. Los
adapters Qualys, Tenable, Greenbone y pentesting deben producir exactamente el
mismo envelope universal; ninguno puede crear un modelo canónico alterno.

El contrato Persistent Pentest vigente se conserva para sus snapshots
históricos, pero todavía no es elegible para reglas universales: descripción y
recomendación se almacenan como resúmenes de evidencia; el mapping declara
`SOURCE_DEFINITION_AFFECTED_RESOURCE_V1` mientras el parser usa
`PERSISTENT_PENTEST_VULNERABILITY_RESOURCE_V1`; y falta una authority de
definición contractual inequívoca. Su manifest universal posterior debe cerrar
esas contradicciones sin reinterpretar imports previos.

No se inventan manifests Tenable o Greenbone sin artifacts representativos y
golden vectors. Son trabajos posteriores independientes. Manifest ausente o
desconocido produce `UNSUPPORTED_SOURCE_CONTRACT` y abstención; nunca mapping
aproximado, heurístico o aprendido automáticamente.

## 15. Snapshot y reproducibilidad

Snapshot V1 es histórico e inmutable. No se amplía su hash de forma implícita.

La materialización futura requiere Snapshot V2 con:

- versión del contrato universal;
- hash del canonical observation manifest;
- versiones y hashes de parser/mapping/normalizadores;
- estados de ausencia e invalidación;
- submanifests versionados: canonical observation obligatorio y resultado de
  clasificación siempre materializado;
- issues y decisiones de revisión;
- conteos reproducibles.

Invariantes:

- staging es mutable durante el workflow y no equivale a Snapshot finalizado;
- Snapshot V2 se construye después de materializar clasificación, revisión,
  abstención o `NOT_EVALUATED`, y se congela exactamente una vez;
- ningún campo incluido en sus manifests se modifica después de congelarlo;
- no hay backfill automático;
- replays usan valores materializados y el mismo snapshot;
- suspender una regla no altera imports históricos;
- contrato incompatible produce abstención/revisión;
- campos de clasificación o Snapshot no recalculan artifact hash, raw record
  hash, source record fingerprint ni occurrence identity ya materializados bajo
  su versión contractual;
- una nueva versión nunca reinterpreta silenciosamente V1;
- cambios explícitos de clasificación no deciden identidad histórica.

`0032` crea el envelope y hash de Snapshot V2 para el contrato universal, sin
motor de reglas. Su submanifest de clasificación existe y materializa
explícitamente `NOT_EVALUATED` antes de finalizar el snapshot. La migración
posterior amplía ese submanifest para imports nuevos y materializa antes de la
finalización el resultado contractual, regla, revisión o abstención aplicable.
`NO_MATCH`, `INCOMPATIBLE`, `REVIEW_REQUIRED` y otras abstenciones son estados
evaluados distintos de `NOT_EVALUATED`. Ninguna migración reabre o muta un
Snapshot V2 ya confirmado.

Flujo normativo:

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

## 16. Secuencia de implementación congelada

### `20260829_0032` — fundamento universal

Incluye representación canónica, cinco estados de presencia,
`SourceTimestampV1`, múltiples CVE y la relación Observation–referencia,
campos tipados mínimos, separación definición/evidencia, Snapshot V2,
manifests/compatibilidad, trazabilidad, inmutabilidad, identidades sin
clasificación o severidad y downgrade seguro. No incluye reglas globales,
resolver, drift ni IAM adicional.

### Migración posterior, conceptualmente `0033` — reglas exactas

Usará la siguiente revisión disponible según la convención Alembic. Incluye
lifecycle, semantic fingerprints, resolver, receipts, eventos, IAM
ya disponible mediante `imports.classification_rules.manage`, materialización
tenant, drift, locks,
concurrencia y supersedencia. No existe evidencia técnica que obligue a mezclar
ambas fronteras en `0032`; separarlas permite validar identidades, timestamps,
multi-CVE y Snapshot V2 antes de hacerlos consumidores de reglas.

### Downgrade

El downgrade de `0032` se rechaza salvo que existan cero staging records
materializados con el contrato universal, cero Snapshot V2, cero relaciones
Observation–referencia, cero Observations con campos temporales nuevos, cero
manifests/adapters que dependan de la nueva versión y ninguna otra FK o
dependencia. Debe adquirir locks, verificar todas las precondiciones antes del
primer DDL, eliminar solo objetos vacíos propios, restaurar constraints y
versiones admitidas previas, usar `RESTRICT` y nunca `CASCADE` ni borrar
historial. Snapshot V1 y filas históricas permanecen intactos.

La migración posterior de reglas añade sus propias precondiciones: cero reglas
en cualquier estado, eventos, receipts, aplicaciones tenant y submanifests de
resolución. No puede usar la ausencia de reglas activas como sustituto de cero
historial.

## 17. Matriz de aceptación futura

| Caso | Resultado obligatorio |
| --- | --- |
| Tenable, Qualys, Greenbone y pentesting | Mismo envelope canónico, manifests contractuales distintos |
| Campos ausentes | Estado `ABSENT`, sin defaults |
| Campo presente vacío | `EMPTY`, distinto de `ABSENT` |
| Campo inválido | `INVALID`, raw bajo evidencia, sin invención |
| Campo opcional de clasificación inválido | Observación conservada; proyección `NOT_EVALUABLE`, issue y abstención |
| Proyección Qualys con evidencia o identificador de ocurrencia no saneable | `NOT_EVALUABLE`; sin semantic fingerprint ni consulta al resolver |
| Campo no aplicable autorizado | `NOT_APPLICABLE`, distinto de `ABSENT` |
| Host-level sin puerto/protocolo | Procesable con ambos `ABSENT` |
| CVE único | Una observación, una relación CVE |
| Múltiples CVE | Una observación, N relaciones, evidencia única |
| Sin CVE | Conserva definición fuente; no merge textual cross-scanner |
| Varios identificadores de asset | Todos preservados y normalizados |
| Ningún identificador válido | `NOT_PROCESSABLE`/cuarentena |
| Fecha sin zona | Local preservada; `instant_utc=ABSENT` |
| CSV multilinea | Conteo por registros lógicos |
| Qualys: puerto/protocolo en blanco | Ambos `EMPTY`; procesable sin exposición inventada |
| Qualys: indicador SSL no booleano | Token preservado; `tls_enabled=ABSENT`; sin coerción |
| Qualys: Date Last Fixed en blanco | `EMPTY`; no fecha ni cierre artificial |
| Manifest ausente/desconocido | `UNSUPPORTED_SOURCE_CONTRACT` y abstención |
| `0032` sin motor de reglas | Submanifest `NOT_EVALUATED` antes de finalizar Snapshot V2 |
| Resolver posterior sin regla exacta | `NO_MATCH`; orquestación decide `REVIEW_REQUIRED` |
| Resolver posterior con compatibilidad distinta | `INCOMPATIBLE`; orquestación decide `REVIEW_REQUIRED` |
| Replay | Sin nueva observación/finding |
| Reobservación | Nueva observación sobre finding exacto existente |
| Qualys: mismo `Last Detected` y misma replay identity | Replay; devuelve Observation existente |
| Qualys: otro `Last Detected`, mismo finding identity | Nueva Observation y `REOBSERVED` |
| Qualys: replay identity con evidencia incompatible | Conflicto, sin sobrescritura |
| `Results` o `Exploitability` > 4096 | Evidencia por referencia privada; observación no rechazada solo por tamaño inline |
| Nuevo | Finding identity exacta no existente |
| Informativo | Conservado; severidad técnica ausente; sin riesgo/SLA |
| Revisión requerida | No publicación sin decisión explícita |
| Evidencia | Separada de semántica e identidad |
| Enriquecimiento | Independiente del scanner |
| Mismo ID en authorities distintas | Identidades distintas, sin colisión textual |
| Misma authority + ID por transports autorizados | Misma definition identity; procedencias separadas |
| Mismo CVE en tools distintas | Converge en Knowledge; observaciones preservadas |
| Regla exacta | No cambia deduplicación, identidad o enriquecimiento |
| Cambio solo de clasificación/severidad | No cambia ninguna identidad ni source record fingerprint |
| Suspensión de regla | No cambia snapshot/import histórico |
| Cliente distinto | Sin branch ni valor de cliente en contrato global |
| Campo no promovido | Permanece en evidencia; no desaparece |
| Valor no aportado | Ningún valor inventado |
| Snapshot V1 | Permanece byte-for-byte bajo su contrato histórico |
| Snapshot V2 replay | Reproduce canonical manifest y submanifest de clasificación materializado |

## 18. Decisiones aprobadas

- un registro lógico fuente produce como máximo una observación canónica;
- contrato universal único, adapters contractuales múltiples;
- al menos un identificador de asset válido;
- múltiples identidades de asset se preservan separadamente;
- exposición opcional sin inferencias desde texto;
- descripción, impacto y recomendación separados de evidencia;
- cinco estados exactos de presencia;
- fechas sin zona conservan hora local y no inventan UTC;
- múltiples CVE en una observación, sin clonar evidencia;
- relación Observation–referencia como atribución y `finding_references` como
  agregado Finding–Knowledge;
- CVE converge en Knowledge, no demuestra equivalencia completa de finding;
- CVE es asociación many-to-many ortogonal y nunca identidad de definición o
  finding;
- no-CVE conserva identidad de definición fuente;
- authority registry global valida tools/contratos sin fragmentar una
  definición con ID estable por transporte;
- identidad de finding no contiene clasificación ni artifact/batch/fila;
- Observation usa UUIDv7 opaco; occurrence y replay son identidades funcionales
  separadas;
- evidencia no entra automáticamente en reglas, identidad o ML;
- enriquecimiento y riesgo pertenecen a TIVM;
- reglas después del contrato canónico y sin lógica cliente;
- equivalencia cross-scanner requiere aprobación humana o ML asistido con
  abstención;
- Snapshot V1 intacto; Snapshot V2 se finaliza una vez después de materializar
  clasificación o `NOT_EVALUATED`;
- fundamento universal en `0032` y reglas exactas en migración posterior;
- cero backfill o reevaluación automática.

## 19. Pendientes y criterio de avance

Pendientes físicos, no arquitectónicos:

1. aprobar formalmente este documento 0.3;
2. traducir el contrato conceptual a tipos Python y validadores versionados;
3. ampliar tipos persistibles de asset y exposición;
4. incorporar representación física de timestamps sin zona;
5. implementar el manifest Qualys cerrado y cerrar con evidencia independiente
   los manifests Tenable, Greenbone y Persistent Pentest universal;
6. alinear identidad histórica para excluir clasificación;
7. implementar Snapshot V2 y golden vectors;
8. probar múltiples CVE end-to-end y relaciones Knowledge;
9. resolver de forma explícita cualquier parser que mezcle definición y
   evidencia.

Veredictos separados:

- **GO** para aprobación del contrato universal 0.3: las decisiones
  arquitectónicas están cerradas y la evidencia Qualys está confirmada;
- **GO CONDICIONADO** para implementar el fundamento `20260829_0032`: exige
  revisión física de la relación Observation–referencia, columnas de tiempo,
  nueva versión de identidades/fingerprints, Snapshot V2, ACL/RLS y downgrade;
- **NO-GO** para implementar reglas universales hasta confirmar `0032` y sus
  golden vectors; después se diseña la migración siguiente;
- **NO-GO** para Machine Learning: faltan datasets, manifests multi-scanner,
  política de promoción y benchmark.

No se implementa ni activa `0032` desde este documento.
