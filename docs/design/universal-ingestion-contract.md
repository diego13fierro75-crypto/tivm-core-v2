# Contrato de diseño — Contrato universal de Ingestion

| Campo | Valor |
| --- | --- |
| Versión | `0.7` |
| Fecha | `2026-09-16` |
| Estado | `BORRADOR MULTIESCÁNER PARA REVISIÓN EXTERNA FINAL` |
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

Esta sección es únicamente una introducción conceptual. La especificación
serializable única y autoritativa de `CanonicalSecurityObservationV1` está en
§21; §20 define exclusivamente cómo serializar ese objeto. No existe otro
schema V1. Ante cualquier discrepancia descriptiva, prevalece §21 y la entrada
se rechaza si contiene una clave o ruta que §21 no permita.

El envelope contiene exactamente los trece miembros top-level de §21 —once
objetos, el array `issues` y el enum `assessment_type`—, sin claves adicionales:

```text
CanonicalSecurityObservationV1
├── assessment_type
├── asset
├── classification
├── definition
├── evidence
├── exposure
├── integrity
├── issues
├── occurrence
├── processability
├── provenance
├── schema
└── tenant_scope
```

Es inmutable una vez validado. El objeto tipado de §21 y sus bytes
`TIVM_CANONICAL_JSON_V1` se producen juntos; ninguna frontera acepta payload y
fingerprint independientes.

### 3.1 Mapa conceptual no alternativo

Esta tabla repite únicamente los miembros top-level de §21 y no define rutas
internas, aliases ni cardinalidades distintas:

| Miembro top-level exacto | Tipo/cardinalidad conceptual | Regla autoritativa |
| --- | --- | --- |
| `assessment_type` | exactamente un enum | §21 y allowlist siguiente |
| `asset` | exactamente un objeto cerrado | §21; `identifiers` y `source_asset_selectors` están anidados aquí |
| `classification` | exactamente un objeto cerrado | §21; `NOT_EVALUATED` en `0032` |
| `definition` | exactamente un objeto cerrado | §21 y §§7/11.3 |
| `evidence` | exactamente un objeto cerrado | §21 y §21.3 |
| `exposure` | exactamente un objeto cerrado | §21 y §6 |
| `integrity` | exactamente un objeto cerrado | §21; artifact/raw hash, secuencia y locator viven aquí |
| `issues` | exactamente un array ordenado, 0..64 | §21.3; conjunto completo, nunca truncado |
| `occurrence` | exactamente un objeto cerrado | §21 y §§8/11.6–11.7 |
| `processability` | exactamente un objeto cerrado | §21.1 y §21.3 |
| `provenance` | exactamente un objeto cerrado | §21 y §4 |
| `schema` | exactamente un objeto cerrado | §21; no existe `schema_version` top-level |
| `tenant_scope` | exactamente un objeto cerrado | §21 |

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
modo, `occurrence.source_occurrence_id` es la única ruta serializada y
autoritativa de ocurrencia; cualquier vista derivada de provenance queda fuera
del envelope. La serialización rechaza cualquier alias o copia.
`definition.reported_severity` se normaliza siempre a
texto mediante la allowlist del manifest (`3` y `"3"` producen el mismo valor
canónico permitido); el token fuente exacto se conserva en evidencia privada y,
si es seguro, en la evidencia sanitizada inline.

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

El artifact SHA-256 cubre el archivo recibido. Para todo binding creado después
de la enmienda multiescáner de §22, `raw_record_sha256` cubre exclusivamente el
slice exacto de bytes de la unidad fuente dentro del artifact original, según
§22.5; nunca cubre un objeto reconstruido, parseado o reserializado. En CSV, una
fila lógica multilínea conserva dentro del slice los saltos quoted y excluye
solo su terminador externo. En XML, el slice es el elemento fuente exacto,
incluidos tags, atributos, prefixes, comentarios, CDATA, entidades, whitespace
y bytes originales. No se presupone que una fila lógica sea una línea física.
Los hashes y golden vectors congelados de `0032` conservan su significado
histórico y no autorizan una segunda definición para contratos nuevos. El
`source_occurrence_fingerprint` sirve para replay cuando no existe occurrence
ID fuerte. `source_record_fingerprint` queda reservado, separado y `NULL` en
`0032`; ninguno sustituye identidad semántica de definición o finding.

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
| Sin CVE | En `0032`: Asset válido, título `PRESENT` y source definition ID estable; la rama semantic queda diferida | No fusionar cross-scanner por texto |
| Informativo | Asset válido y definición identificable; clasificación informativa | Severidad técnica `ABSENT`; sin riesgo/SLA |
| Host-level | Igual que su clase; exposición puede estar ausente | No inventar puerto/protocolo |
| Incompleto | Procedencia e integridad suficientes para conservarlo | `NOT_PROCESSABLE`, issue o cuarentena |
| Pentesting | Asset válido; título; definición de origen cuando exista; occurrence ID cuando exista | Revisión si la clasificación no es definitiva |

Un registro publicable necesita una definición identificable. En `0032` esto
significa exclusivamente un source definition ID estable y válido bajo
`definition_authority_key`. Una definición sin ID estable se conserva como
`NOT_PROCESSABLE`, con título, descripción, evidencia e issues, y no recibe un
semantic fingerprint inventado. La rama semantic queda reservada para la
migración futura que la implemente y apruebe. Fuera de `0032`, una revisión
posterior podrá habilitar una de estas bases:

- source definition ID válido bajo `definition_authority_key`; o
- con o sin CVE, título y semantic fingerprint de definición seguros y
  contractualmente canonicalizados.

`source_description`, `source_impact` y `source_recommendation` solo se llenan
si el contrato prueba que son texto de definición, no output de la ocurrencia.
Si la fuente mezcla semántica y evidencia, el campo queda `INVALID` o fuera de
la proyección semántica; no se extrae un fragmento silenciosamente.

Cuando la migración futura apruebe la rama semantic, el semantic fingerprint no
será un input independiente del envelope: el helper versionado proyectará esos
campos a `CanonicalizedSourceDefinition` y producirá en un solo objeto payload,
bytes y fingerprint; el caller no podrá sustituir manualmente el hash. En
`0032`, staging y Snapshot V2 conservan la definición fuente, dejan las columnas
semantic en `NULL` y registran el issue/basis correspondiente.

### 7.2 Múltiples CVE

Decisión cerrada:

- `cve_ids` es una colección normalizada, ordenada ascendentemente por los
  bytes UTF-8 de cada valor uppercase y sin duplicados;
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

Fuente publicada autoritativa para `0032`: los timestamps permanecen en la
canonical row inmutable. `Observation` V2 mantiene lineage obligatorio hacia
esa canonical row mediante Snapshot V2 y staging record; API y UI obtienen
`local_datetime`, `zone_basis`, offset/zona e `instant_utc` por esa relación.
No es obligatorio duplicar todas las fechas en `detection.observations`. Sus
columnas `timestamptz` vigentes solo pueden recibir `instant_utc`; nunca reciben
el valor local fingiendo UTC. La canonical row y sus timestamps usan FK
`RESTRICT` y no pueden eliminarse mientras una Observation los referencie. Si
la cadena de lineage física no permite demostrar de forma inequívoca
Observation → canonical row, el cambio físico mínimo obligatorio es añadir una
FK tenant-aware directa al staging record canónico; no se permite publicar
hasta que esa FK exista.

Fechas sin instante comparable no se usan para ordenar globalmente. Solo una
representación local explícitamente seleccionada y versionada por un manifest
puede actuar como ancla de occurrence/replay dentro de su source instance; no
se convierte por ello en instante UTC ni participa en finding identity. Las
inconsistencias cronológicas producen el issue exacto
`SOURCE_TIMESTAMP_INCONSISTENT`, no corrección automática. Si afectan el ancla
de occurrence o un orden obligatorio, la fila queda
`OBSERVATION_NOT_PROCESSABLE`; si solo afectan una fecha opcional, la fila se
conserva, la proyección queda `NOT_EVALUABLE` y la clasificación se abstiene.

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
protocolo, servicio, URL y la semántica normalizada de transport security:
`tls_enabled`, `protocol_name` y `protocol_version`. `source_indicator` se
conserva como evidencia de origen y no participa. `INVALID` nunca participa.
`EMPTY` y `ABSENT` son distintos por defecto; un manifest puede declarar por
campo una equivalencia de transporte `EMPTY_EQ_ABSENT` solo para identidad.
Esa proyección no altera raw, envelope ni estado de presencia. Qualys CSV V1
declara `EMPTY_EQ_ABSENT` para `port`, `transport_protocol`,
`application_service`, `url`, `tls_enabled`, `protocol_name` y
`protocol_version`. El algoritmo y normalizador son versionados.

### 11.3 Identidad de definición

La identidad se calcula con un helper puro y versionado. Usa bytes canónicos,
campos length-prefixed y un domain separator propio; no concatena textos de
forma ambigua.

La preimagen y su codificación binaria normativa única son las de D3 §6.1 bajo
`TIVM_IDENTITY_BINARY_V1` de D3 §25.6. Las fórmulas de esta sección son solo la
vista lógica de sus componentes y no definen otra serialización.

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

La fórmula reservada para una migración futura, y no habilitada por `0032`, es:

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

Si esa rama se aprueba, el semantic fingerprint será la proyección semántica
transport-neutral autorizada por la authority, no un fingerprint de validación
ni el fingerprint del resolver de clasificación cuando este incluye
compatibilidad contractual. Definiciones de authorities diferentes nunca se
fusionan. En `0032`, una definición sin ID estable no ejecuta esta fórmula:
queda `NOT_PROCESSABLE`, con identity hash `NULL`.

CVE es una relación many-to-many ortogonal. No reemplaza
`definition_identity_v1`, no constituye finding identity y no fusiona
definiciones o findings. Knowledge se enriquece por cada CVE asociado sin
borrar la definición fuente.

### 11.4 Identidad de finding

La preimagen lógica, cuya codificación exacta está en D3 §6.4/§27.2, es:

```text
domain "TIVM/FINDING_IDENTITY"
+ identity version 2
+ tenant UUID
+ asset UUID resuelto
+ definition identity V1
+ exposure identity V1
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
reutiliza como identidad de replay o finding. En `0032`,
`source_record_fingerprint` queda bloqueado en `NULL`; una finalidad
source-record futura deberá definir su propio contrato. `0032` sí introduce la
nueva versión de identidad/índice de Finding sin `finding_type`, preservando
intactas las versiones históricas.

### 11.5 Identidad de Observation

`Observation` recibe al publicar un UUIDv7 opaco, inmutable y no derivado de
QID, CVE, fechas, archivo, locator o hashes. Cada nueva reobservación recibe una
nueva Observation. Un replay idempotente devuelve la Observation existente y
no asigna otro UUID. El UUID identifica la entidad publicada; no decide por sí
solo replay, reobservación o finding identity.

### 11.6 Source occurrence identity

La source occurrence identity es la clave funcional usada para determinar si
dos registros representan la misma ocurrencia declarada por la fuente. Para
todo contrato creado después de §22, cuando existe `source_occurrence_id`
fuerte, su preimagen domain-separated incluye:

```text
source instance UUID y namespace
+ occurrence_semantics_key y occurrence_semantics_version
+ source occurrence ID normalizado
```

`manifest_key`, `manifest_version`, parser version, mapping version y
`contract_version` técnico se excluyen de esta preimagen: una corrección técnica
no puede crear otra ocurrencia. Solo un cambio real de ancla, scope o semántica
de replay cambia `occurrence_semantics_key/version`, con transición explícita y
pruebas contra falsos replay y falsos `REOBSERVED`. No se fabrica un occurrence
ID. Esta clave funcional no es el UUID de Observation ni finding identity.

La fórmula con `manifest key/version` de D3 §§6.5 y 27.1 queda limitada a los
bytes y hashes históricos congelados de `0032`/V1. No gobierna contratos ni
bindings posteriores a §22 y no puede copiarse a una versión futura.

### 11.7 Replay identity, duplicado, reobservación y nuevo

La replay identity usa la source occurrence identity fuerte cuando existe. En
su ausencia usa un occurrence/replay fingerprint contractual versionado,
acotado por tenant y source instance/namespace. El raw record hash, el
fingerprint de validación, el semantic fingerprint y el occurrence/replay
fingerprint son finalidades distintas y nunca se reutiliza uno como otro.

| Resultado | Condición conceptual |
| --- | --- |
| Replay/`DUPLICATE` | Misma identidad fuerte/fallback y mismo hash de evidencia, o ambas filas sin evidencia |
| Conflicto | Misma identidad fuerte/fallback con metadata de custodia incompatible o evidencia que no puede asociarse de forma segura |
| `REOBSERVED` | Nueva ocurrencia que resuelve al mismo finding identity |
| `NEW` | No existe finding con esa identidad exacta |
| `EVIDENCE_VARIANT` | Misma identidad fuerte/fallback y hash de evidencia distinto, con asociación append-only de evidencia adicional verificable |

Archivo, hash completo del artifact, batch, fila, secuencia y locator nunca
deciden `NEW` o `REOBSERVED`; solo participan en integridad y trazabilidad.

## 12. Frontera de enriquecimiento

| Capa | Contenido |
| --- | --- |
| Importado | Asset identifiers, exposición explícita, CVE, definición fuente, severidad reportada, fechas, IDs, procedencia y evidencia |
| Derivado determinísticamente | Normalización de IP/DNS/protocolo/puerto/URL/CVE/fechas, technical severity contractual e identidades/fingerprints permitidos por la fase; en `0032`, clasificación exclusivamente `NOT_EVALUATED` |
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

## 13. Evidencia física y descriptor histórico Qualys V1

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

### 13.2 Descriptor candidato histórico no implementable

Esta tabla preserva el descriptor candidato anterior únicamente para explicar
los golden vectors congelados de `0032`. La medición posterior demostró que sus
33 columnas combinan dos perfiles Qualys mutuamente excluyentes. No constituye
un manifest sembrado o efectivo y **no debe implementarse**. Los contratos
futuros se definen por formato y perfil bajo §22, con descriptor, mapping,
normalizadores, occurrence, golden vectors y suite de conformidad propios.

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

Los únicos límites normativos son los de la tabla única D3 §24. Para este
descriptor histórico no implementable, la configuración que se había propuesto
era: artifact ≤ 64 MiB,
≤ 1.000.000 registros lógicos, 33 columnas, celda no-evidencia ≤ 65.536
caracteres, título ≤ 500 caracteres, cada texto semántico ≤ 16.384 bytes UTF-8
y ≤ 64 CVE normalizados. Rebasar un límite
estructural que impida parsear/verificar la unidad o un límite semántico
requerido produce `NOT_PROCESSABLE`; no se trunca semántica para fabricar un
fingerprint. Una celda declarada exclusivamente como evidencia no se somete al
límite semántico y usa los límites de seguridad del artifact/registro definidos
por el parser contractual.

El límite independiente de evidencia inline sanitizada es 4.096 bytes UTF-8 y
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

El candidato histórico Qualys V1 no dispone de un `source_occurrence_id`
fuerte confirmado. Por ello,
`Last Detected` es obligatorio como ancla local de ocurrencia: conserva raw,
`local_datetime` y `zone_basis=UNSPECIFIED`; su representación local canónica
participa en el occurrence/replay fingerprint sin inventar UTC. Si falta o es
inválido, el adapter no fabrica una ocurrencia fuerte y el registro se conserva
con issue/abstención según la frontera de publicación.

La fórmula siguiente reproduce únicamente la semántica histórica congelada de
`0032`; para contratos posteriores manda §22.7 y se excluye la versión técnica
del manifest. En resumen:

```text
qualys_source_occurrence_fingerprint_v1 =
SHA-256(
  domain + version + manifest key/version
  + source instance/namespace
  + definition identity + source asset identity + exposure identity
  + last_detected.local_datetime + zone_basis efectivo
)
```

En esta fórmula, `fingerprint_version` corresponde a
`occurrence_fingerprint_version` del manifest.

Su resultado se materializa exclusivamente como
`source_occurrence_fingerprint_version/sha256`. El par
`source_record_fingerprint_version/sha256` permanece `NULL` y bloqueado en
`0032`.

El scope tenant/source instance puede imponerse externamente en el modelo
físico, pero queda siempre cubierto por la unicidad funcional. Repetir el mismo
archivo o unidad con la misma fecha y los mismos componentes de replay produce
replay; otra `Last Detected` para el mismo finding
identity produce una nueva ocurrencia y `REOBSERVED`; la misma replay identity
con evidencia incompatible produce conflicto. `First Detected` no es el único
diferenciador porque puede permanecer constante y `Times Detected` nunca forma
identidad.

En los contratos futuros, `raw_record_sha256` cubre el slice exacto de bytes de
la fila lógica según §22.5. Los hashes del candidato histórico permanecen solo
como evidencia congelada de `0032`. El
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

El supuesto `QUALYS_SCAN_REPORT_CSV_V1` de 33 columnas de la sección 13 es
únicamente una reconstrucción histórica: **HISTÓRICO NO IMPLEMENTABLE — NO
CONSTITUYE MANIFEST OPERATIVO**. No constituye un manifest cerrado, válido u
operativo y no es implementable con la evidencia disponible. No puede crearse,
sembrarse, registrarse, activarse, vincularse ni utilizarse para publicación;
no es un entregable pendiente de `0032` ni puede emplearse posteriormente para
«completar» `0032`. `0032` puede conservar o sembrar exclusivamente
`QUALYS_QID_CATALOG` cuando corresponda y no crea ningún binding para el
descriptor histórico imposible.

Cada formato y perfil Qualys real requiere un contrato separado. Antes de
habilitarlo, ese contrato futuro debe aportar un artifact real o corpus
representativo, estructura comprobada, mapping, normalizadores, estrategia
temporal, estrategia de occurrence, golden vectors y suite de conformidad. Una
revisión futura de un adapter Qualys no revive ni convierte en operativo el
descriptor histórico de 33 columnas.

Los adapters Qualys, Tenable, Greenbone y pentesting deben producir exactamente
el mismo envelope universal; ninguno puede crear un modelo canónico alterno.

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

### Migración posterior — reglas exactas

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

## 18. Decisiones conceptuales congeladas para revisión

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

1. someter este documento 0.7 a nueva auditoría externa read-only;
2. traducir el contrato conceptual a tipos Python y validadores versionados;
3. ampliar tipos persistibles de asset y exposición;
4. incorporar representación física de timestamps sin zona;
5. diseñar y validar contratos separados por formato/perfil para Qualys,
   Tenable, Greenbone y Persistent Pentest; el descriptor histórico imposible
   `QUALYS_SCAN_REPORT_CSV_V1` de 33 columnas no se implementa;
6. alinear identidad histórica para excluir clasificación;
7. implementar Snapshot V2 y golden vectors;
8. probar múltiples CVE end-to-end y relaciones Knowledge;
9. resolver de forma explícita cualquier parser que mezcle definición y
   evidencia.

Veredictos separados:

- **PENDIENTE DE REVISIÓN EXTERNA** para el contrato universal 0.7;
- **NO AUTORIZADO** reanudar la implementación de `20260829_0032` desde este
  documento;
- **NO-GO** para reglas universales hasta aprobar el fundamento y sus gates;
- **NO-GO** para Machine Learning: faltan datasets, manifests multi-scanner,
  política de promoción y benchmark.

No se implementa ni activa `0032` desde este documento.

## 20. Anexo normativo `TIVM_CANONICAL_JSON_V1`

Este anexo define la única serialización utilizada por el envelope, los
miembros y los headers de Snapshot V2. Se basa en RFC 8785, JSON
Canonicalization Scheme (JCS), y añade restricciones TIVM más estrictas. La
etiqueta y versión exactas son `TIVM_CANONICAL_JSON_V1`; cualquier cambio crea
otro nombre/versionado y no reinterpreta bytes históricos.

### 20.1 Entrada y Unicode

La entrada lógica es un valor ya validado contra un schema cerrado. Si se
recibe JSON textual, antes de construir el objeto se exige UTF-8 estricto, sin
BOM, sin secuencias overlong, sin bytes inválidos y sin claves duplicadas. Solo
se admiten Unicode scalar values; un surrogate aislado se rechaza. El
canonicalizer nunca aplica normalización Unicode. NFKC, casefold, trim o
normalización de whitespace solo ocurren antes, en el normalizador semántico
versionado que el manifest autorice para ese campo.

Los bytes originales del artifact y del raw record no se reserializan ni se
normalizan. Permanecen en custodia privada, ligados por `artifact_sha256`,
`raw_record_sha256`, locator y política de retención. La evidencia sanitizada
inline es otra representación declarada; nunca reemplaza la evidencia privada.

### 20.2 Tipos y serialización

| Construcción | Regla cerrada |
| --- | --- |
| Objeto | Claves únicas; schema cerrado; claves ordenadas por unidades UTF-16 como exige JCS |
| Array ordenado | Conserva el orden semántico declarado; no se reordena |
| Colección-set | Canonicalizar cada elemento, ordenar ascendentemente por sus bytes completos y rechazar duplicados byte a byte |
| String | Comillas dobles; escaping JCS: `\b`, `\t`, `\n`, `\f`, `\r`, `\"`, `\\`; controles restantes como `\u00xx` lowercase; `/` y Unicode no ASCII no se escapan |
| Whitespace JSON | Ningún byte fuera de strings: sin espacios, tabs ni saltos de línea entre tokens |
| Boolean | Únicamente `true` o `false` ASCII lowercase |
| Entero | Decimal mínimo, sin `+`, sin ceros iniciales; cero es `0`; rango `-9007199254740991..9007199254740991` y además límite específico del campo |
| Float/decimal | Prohibido, incluidos `NaN`, infinitos, exponentes y `-0`; una magnitud decimal se representa como string bajo un normalizador aprobado o se rechaza |
| `null` | Prohibido en todo documento TIVM V1 |
| Campo opcional | La clave existe como `FieldValueV1`; ausencia semántica usa `ABSENT`, no omisión ni `null` |
| Clave condicional del schema | Se omite únicamente cuando la tabla de schema lo dice expresamente; nunca se emite con `null` |

`FieldValueV1<T>` tiene exactamente una de estas cinco formas:

```json
{"state":"ABSENT"}
{"state":"EMPTY"}
{"state":"PRESENT","value":0}
{"state":"INVALID"}
{"state":"NOT_APPLICABLE"}
```

`PRESENT` exige `value`; los otros cuatro estados lo prohíben. El ejemplo con
cero demuestra que cero no equivale a ausencia. Raw inválido se conserva fuera
del `FieldValueV1`, en evidencia privada/sanitizada. Un set vacío se representa
según el campo: para CVE es `ABSENT`; nunca como `PRESENT` con array vacío.

### 20.3 Tipos de dominio

- UUID: string ASCII lowercase en forma canónica
  `8-4-4-4-12`; en preimágenes binarias `uuid_bytes` son exactamente los 16
  bytes RFC 9562 en network order.
- SHA-256 dentro de JSON: 64 caracteres hex lowercase. En preimágenes binarias
  se usan los 32 bytes del digest, nunca el texto hex.
- timestamps locales: `YYYY-MM-DDTHH:MM:SS` o fracción de 1 a 6 dígitos solo
  si `precision=MICROSECOND`; sin sufijo `Z` ni offset.
- `zone_basis`: exactamente `EXPLICIT_OFFSET`, `EXPLICIT_ZONE`,
  `CONTRACT_DECLARED` o `UNSPECIFIED`.
- offset: string `+HH:MM` o `-HH:MM`; no existe con `UNSPECIFIED`.
- enums: token ASCII uppercase de la allowlist del campo; no hay aliases ni
  comparación case-insensitive durante serialización.
- `lp_utf8(x)`: `uint32` big-endian de la cantidad de bytes UTF-8, seguido por
  esos bytes. `uint16`, `uint32` y `uint64` son unsigned big-endian.

El resultado es la concatenación exacta de los tokens JSON JCS y se codifica
una sola vez como UTF-8. La longitud se mide en bytes del resultado. SHA-256 se
calcula sobre esos bytes, no sobre una relectura `jsonb`.

### 20.4 Separación de representaciones

| Representación | Contenido y mutabilidad | Hash |
| --- | --- | --- |
| Artifact original | Bytes recibidos, privados e inmutables | `artifact_sha256` |
| Raw record | Slice exacto de bytes del artifact original definido por §22.5; puede atravesar líneas físicas y nunca se reserializa | `raw_record_sha256` |
| Evidencia privada | Raw/evidencia completa bajo custodia, no inline por defecto | `evidence_sha256` solo si existe |
| Evidencia inline | Extracto sanitizado completo hasta su límite; nunca truncado silenciosamente | incluida en envelope |
| Valores normalizados | Salida tipada de normalizadores versionados; no reemplazan raw | incluida en envelope |
| Envelope | Schema cerrado serializado con `TIVM_CANONICAL_JSON_V1` | `canonical_envelope_sha256` |
| Bytes de identidad | Preimágenes domain-separated definidas en D3; no JSON salvo referencia expresa | hash de identidad correspondiente |
| Bytes de Snapshot | Miembros y cuatro headers serializados con `TIVM_CANONICAL_JSON_V1`; cadena binaria V1 | roots y `snapshot_sha256` |

### 20.5 Límites del canonicalizer

Antes de reservar memoria se verifican profundidad máxima 16, máximo 256
claves por objeto, máximo 64 elementos en cualquier colección salvo una regla
más estricta o las colecciones de miembros que se transmiten en streaming, y
máximo 16.384 bytes UTF-8 por string semántico. Los límites físicos completos
están en la tabla única de D3 §24. Excederlos falla cerrado; no se trunca ni se
divide un valor para alterar sus bytes.

## 21. Schema cerrado `CanonicalSecurityObservationV1`

El envelope contiene exactamente once objetos, un array y un enum top-level,
trece miembros en total, en el siguiente schema. No admite claves adicionales. Las
identidades, fingerprints y hashes
derivados de la canonical row no se serializan dentro del envelope para evitar
ciclos y dobles autoridades; se proyectan desde estos mismos datos y aparecen
en `canonical_member_bytes`.

| Objeto | Claves exactas |
| --- | --- |
| `assessment_type` | enum top-level cerrado del §3.1 |
| `schema` | `name="CanonicalSecurityObservationV1"`, `version=1`, `canonicalization="TIVM_CANONICAL_JSON_V1"` |
| `tenant_scope` | `tenant_id` técnico; participa en scope y auditoría, no crea semántica global |
| `provenance` | `source_tool_key`, `source_tool_version`, `source_contract`, `source_instance_id`, `source_namespace`, `parser`, `mapping`, `normalized_schema_version`, `definition_authority_registry_version` |
| `integrity` | `artifact_sha256`, `raw_record_sha256`, `record_sequence`, `locator` |
| `definition` | `definition_authority_key`, `authority_registry_version`, `definition_kind`, `source_definition_id`, `title`, `source_description`, `source_impact`, `source_recommendation`, `source_category`, `source_subcategory`, `source_type`, `reported_severity`, `normalized_technical_severity`, `cve_ids` |
| `asset` | `identifiers`, `source_asset_selectors` |
| `exposure` | `port`, `transport_protocol`, `application_service`, `url`, `transport_security` |
| `occurrence` | `source_occurrence_id`, `observed_at`, `first_seen_at`, `last_seen_at`, `last_fixed_at`, `times_detected`, `source_status` |
| `evidence` | `summary_sanitized`, `payload_sanitized`, `private_reference`, `size_bytes`, `evidence_sha256`, `sensitivity_flags` como set cerrado de §21.3.2 |
| `processability` | `state`, `basis_codes` como set cerrado de §21.3.1 |
| `classification` | `projection_state`, `evaluation_result="NOT_EVALUATED"`, `result_contract_version=1` |
| `issues` | array completo de issues de la observación, secuenciado según §21.3.3 |

Tipos compuestos cerrados:

- `source_contract` contiene `family`, `version` y `descriptor_sha256`;
- `parser` contiene `key` y `version`; `mapping` contiene `key`, `version` y
  `descriptor_sha256`;
- `locator` contiene `kind` y `value`, ambos strings acotados, y nunca es
  identidad;
- cada identifier contiene `identifier_type`, `identifier_namespace` como
  `FieldValueV1<string>`, `presence_state`, `normalized_value` solo cuando
  `PRESENT`, `normalizer_key`, `normalizer_version` e `identity_strength`;
- cada source asset selector contiene `selector_key`, `selector_sequence`,
  `identifier_type`, `identity_presence_state` y `selected_values`; el array
  usa `selector_sequence` del manifest y cada `selected_values` es set por
  bytes canónicos; hay como máximo 64 selectors y, en total, 64 valores
  seleccionados, cada uno referenciando un identifier canónico sin duplicar su
  raw privado;
- `transport_security` contiene exactamente `source_indicator`,
  `tls_enabled`, `protocol_name` y `protocol_version`, todos `FieldValueV1`;
- cada timestamp es `FieldValueV1<SourceTimestampV1>`; su value contiene
  `local_datetime`, `precision`, `zone_basis`, `offset`, `zone_name`,
  `instant_utc` y `source_text_sha256`, donde los cuatro últimos son
  `FieldValueV1` y deben concordar con `zone_basis`;
- `payload_sanitized` es `FieldValueV1<object>` con schema declarado por el
  manifest; no admite claves libres fuera de ese descriptor;
- cada issue contiene `issue_sequence`, `phase`, `severity`, `code`,
  `field_path` como `FieldValueV1<string>` y `disposition_effect`.

`cve_ids` es `ABSENT` para cero CVE o `PRESENT` con 1..64 strings normalizados,
deduplicados y ordenados por bytes UTF-8. `identifiers` contiene 1..64 items en
orden `(identifier_type, namespace state/value, normalizer key/version,
normalized value)` por bytes canónicos; `identifier_sequence` físico refleja
exactamente ese orden. `issues` sigue exclusivamente §21.3.3.

`times_detected` y `source_status` permanecen únicamente en el envelope y no
tienen proyección tipada propia en `0032`. Los timestamps sí tienen proyección
tipada hija. Si no existe evidencia, `private_reference`, `size_bytes` y
`evidence_sha256` son `ABSENT`; no se calcula SHA-256 de contenido vacío. Si
existe evidencia, los tres son `PRESENT` y concordantes, aunque summary/payload
inline sean `ABSENT`.

### 21.1 Processability cerrada

Existe exactamente una canonical row y un envelope por cada staging row que
optó a V2. `PROCESSABLE` exige definition identity, exposure identity, source
asset identity y exactamente una estrategia occurrence construibles según el
manifest. `NOT_PROCESSABLE` conserva envelope, raw, evidencia, issues, member y
conteo, no se publica y admite una o varias identidades derivadas ausentes con
basis/issue explícito. `INVALID` nunca entra en una preimagen y nunca se
reemplaza por un token de identidad.

Casos mínimos: `Last Detected` ausente/inválido, puerto inválido, protocolo
inválido, definición sin ID estable y source asset no identificable producen
`NOT_PROCESSABLE`. Un issue no bloqueante —por ejemplo evidencia externalizada
o zona no especificada— conserva `PROCESSABLE`. Un batch con 89 staging rows
produce 89 canonical rows, 89 record members, una o más filas
`NOT_PROCESSABLE`, cero filas desaparecidas y puede finalizar Snapshot.

### 21.2 Evidencia y replay

`evidence_sha256` cubre los bytes completos bajo custodia indicados por el
manifest; `canonical_envelope_sha256` cubre solo el envelope. Para la misma
identidad occurrence: ambos sin evidencia o mismo `evidence_sha256` es
`DUPLICATE`; hashes distintos y custodia compatible producen
`EVIDENCE_VARIANT` y una asociación append-only de evidencia adicional; una
referencia/hash/size contradictoria o no verificable produce conflicto. Ninguna
variante sobrescribe evidencia anterior ni crea otra Finding identity.

### 21.3 Colecciones cerradas del envelope

#### 21.3.1 `basis_codes`

`processability.basis_codes` es un array con semántica de set: valores únicos,
orden ascendente por sus bytes UTF-8 completos y rechazo de cualquier token no
incluido en esta allowlist. `PROCESSABLE` exige el array vacío;
`NOT_PROCESSABLE` exige al menos un código. Cada código exige al menos un issue
de la misma observación con `issue.code` idéntico; un solo issue no satisface
dos códigos distintos.

| `basis_code` permitido | Condición productora | Resultado | Issue obligatorio | Identidad que puede quedar `NULL` |
| --- | --- | --- | --- | --- |
| `DEFINITION_IDENTITY_UNAVAILABLE` | ID estable de definición ausente, vacío o inválido en `0032` | `NOT_PROCESSABLE` | mismo código | definition identity |
| `IDENTITY_VERSION_UNSUPPORTED` | versión requerida de cualquier identidad no soportada | `NOT_PROCESSABLE` | mismo código | la identidad afectada y sus dependientes |
| `OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE` | no puede construirse la estrategia strong/fallback obligatoria | `NOT_PROCESSABLE` | mismo código | occurrence identity/fingerprint |
| `REQUIRED_FIELD_INVALID` | un campo contractual obligatorio es `INVALID` | `NOT_PROCESSABLE` | mismo código por campo causal | cualquier identidad que dependa del campo |
| `SOURCE_ASSET_IDENTITY_UNAVAILABLE` | selectores de asset no satisfacen cardinalidad/validez contractual | `NOT_PROCESSABLE` | mismo código | source asset identity y occurrence fallback dependiente |
| `SOURCE_TIMESTAMP_INCONSISTENT` | inconsistencia que afecta ancla de occurrence u orden obligatorio | `NOT_PROCESSABLE` | mismo código | occurrence fingerprint dependiente |

`SOURCE_TIMESTAMP_INCONSISTENT` sobre una fecha opcional no añade basis code:
conserva la observación, emite el issue y vuelve `NOT_EVALUABLE` solo la
proyección correspondiente. Los errores previos que impiden optar a V2
(`UNSUPPORTED_SOURCE_CONTRACT`, `SOURCE_CONTRACT_VERSION_INCOMPATIBLE` y
`AUTHORITY_NOT_AUTHORIZED`) no producen envelope y, por tanto, nunca son
`basis_codes`.

#### 21.3.2 `sensitivity_flags`

`evidence.sensitivity_flags` es un array con semántica de set: valores únicos,
orden ascendente por bytes UTF-8 y rechazo de tokens desconocidos. La allowlist
cerrada de `0032` contiene únicamente `NETWORK_DATA`. El productor es el
sanitizer contractual cuando evidencia o metadata conservada contiene
identificadores o contexto técnico de red; los consumidores son custodia,
autorización y presentación segura. El flag no entra en identidades,
clasificación ni ML. Si no aplica, el array es `[]`.

#### 21.3.3 `issues`

`issues` contiene exactamente todos los `staging_issues` asociados por tenant,
batch y staging record a la observación después de cerrar su conjunto; no es
una selección ni un resumen. Cada elemento copia el `issue_sequence` batch-wide
asignado por D3 §25.3, se serializa en orden ascendente por esa secuencia y no
se renumera localmente. Dos issues no pueden compartir `issue_sequence` dentro
del batch; la asignación usa el orden total reproducible de D3 y el envelope se
verifica contra las filas fuente antes del sellado.

La transacción controlada escribe todos los issues de la observación y su
canonical row como una unidad; después de existir la canonical row se rechaza
un issue nuevo, modificado o eliminado para ese staging record. La finalización
verifica igualdad 1:1 entre el array y el subconjunto cerrado de
`staging_issues`.

No se trunca, selecciona, descarta ni divide el array para satisfacer un
presupuesto. Si la colección excede el máximo de 64 elementos de §20.5 o sus
bytes hacen que el envelope exceda el hard ceiling de D3 §24, la operación
falla cerrada con `SNAPSHOT_V2_LIMIT_EXCEEDED`: no crea envelope parcial ni
finaliza Snapshot. Staging, raw y evidencia privada permanecen conservados para
corrección/reintento. Esta violación física de límite no es una observación
ordinaria `NOT_PROCESSABLE` y no inventa un `basis_code`.

## 22. Enmienda normativa multiescáner basada en artifacts reales

Esta sección incorpora las decisiones del propietario del 2026-09-12 después
de inspeccionar cuatro artifacts reales: Qualys CSV sin trending, Qualys CSV
con trending, Greenbone/OpenVAS XML filtrado y Tenable CSV. Para cualquier
binding creado después de esta enmienda, esta sección prevalece sobre una
lectura incompatible de §§4, 11.6, 13.2 y 13.3. El descriptor histórico
`QUALYS_SCAN_REPORT_CSV_V1` de 33 columnas combina perfiles físicamente
incompatibles y no puede implementarse ni usarse como contrato futuro. No
modifica los bytes de
`CanonicalSecurityObservationV1`, los golden vectors de `0032` ni snapshots ya
finalizados.

### 22.1 Base factual sellada

| Fuente | Artifact medido | Hecho contractual decisivo |
| --- | --- | --- |
| Qualys CSV sin trending | 28 columnas, 992 registros | no contiene fecha de detección por resultado; completitud `UNKNOWN` |
| Qualys CSV con trending | 36 columnas, 196 registros | `Last Detected` presente en 196/196; es una consulta distinta; completitud `UNKNOWN` |
| Greenbone/OpenVAS XML | 216 de 2 127 resultados | declara vista `PARTIAL`; XML no tiene header tabular; estabilidad longitudinal de `result/@id` desconocida |
| Tenable CSV | 30 columnas, 1 019 registros | tres secuencias UTF-8 truncadas; `Port = 0` en 758; sin ancla temporal de observación; completitud `UNKNOWN` |

Los cuatro expedientes comparten como entrada D2 `29e1a9b2…`, D3
`b17aa3eb…` y D4 `f9fceb5c…`. Los informes principales tienen SHA-256
`2836eafd…b18e`, `328c1b33…9377`, `3e6e5bfd…dcab0` y
`cda46aab…c6c`, respectivamente. La evidencia y las cifras completas están
indexadas en `docs/FINDINGS.md`; esta sección no las sustituye.

### 22.2 Unidad de soporte y niveles acumulativos

La unidad mínima versionada de soporte es:

```text
SourceContractKey =
  scanner_family
  + artifact_format
  + export_profile
  + contract_version
```

Dos perfiles del mismo scanner son contratos distintos cuando responden a
consultas distintas o cambian los campos disponibles, aunque procedan del mismo
scan. CSV y XML son contratos distintos hasta demostrar equivalencia mediante
un corpus cross-format.

| Nivel | Requisitos mínimos | Resultado autorizado |
| --- | --- | --- |
| `CUSTODIABLE` | formato reconocido, límites físicos, hash y bytes originales privados | custodiar artifact y diagnóstico; no interpretar registros |
| `CANONICALIZABLE` | frontera reproducible por registro, locator, digest, definición identificable, selector de activo y mapping sin pérdida silenciosa | producir una canonical row por registro, incluso `NOT_PROCESSABLE` |
| `PUBLISHABLE` | todo lo anterior más occurrence confiable, resolución segura del activo y checks de processability | crear o enlazar Definition, Finding y Observation |

Los niveles son acumulativos. Un contrato puede quedar en
`CANONICALIZABLE` sin ser `PUBLISHABLE`; no se inventan datos para elevarlo.

### 22.3 Completitud como eje independiente

Cada batch V2 futuro registra exactamente un estado:

| Estado | Significado |
| --- | --- |
| `COMPLETE` | la fuente declara un universo y alcance completos, identificados y comparables |
| `PARTIAL` | la fuente declara filtros, límites o una vista parcial |
| `UNKNOWN` | el artifact no permite demostrar si faltan resultados |

`UNKNOWN` es el estado mayoritario en el corpus real: tres de cuatro artifacts.
Una observación positiva puede publicarse desde `PARTIAL` o `UNKNOWN` si el
contrato es `PUBLISHABLE`. Cierre automático, remediación por desaparición y
otras inferencias negativas solo se permiten entre batches `COMPLETE` cuyos
descriptores de alcance sean comparables. Un `source_status=FIXED` explícito es
evidencia positiva y requiere su propia regla; no equivale a desaparición.

La completitud pertenece al batch/artifact, no se repite dentro de cada
envelope V1. Su representación física futura se define en D3 §33.

### 22.4 Reconocimiento determinista del contrato

Antes de interpretar registros se ejecuta este algoritmo:

1. determinar la familia física por gramática de bytes, no por extensión ni
   nombre de archivo;
2. evaluar todos los contratos habilitados mediante marcadores requeridos,
   opcionales y prohibidos, reglas de dialecto, namespace, versión y
   discriminadores de perfil;
3. seleccionar solo cuando existe exactamente un candidato compatible;
4. cero candidatos produce `UNSUPPORTED_SOURCE_CONTRACT`;
5. más de un candidato produce `AMBIGUOUS_SOURCE_CONTRACT`;
6. ambos resultados se abstienen antes del mapping fila por fila.

No se usa puntuación, coincidencia aproximada ni «el contrato más parecido».
Una firma física completa puede ser evidencia de conformidad, pero no es la
única regla de reconocimiento. Un campo desconocido se conserva mediante un
schema de extensión o bloquea el contrato si el descriptor lo declara crítico;
nunca se ignora silenciosamente.

Si dos perfiles son físicamente indistinguibles pero semánticamente distintos,
se exige metadata de adquisición autenticada y ligada al hash del artifact. Sin
ella, el resultado es abstención.

### 22.5 Frontera exacta de registros raw

Para todo formato:

```text
raw_record_sha256 = SHA-256(exact_record_byte_slice)
```

El slice procede del artifact original y nunca de una reserialización.

Para CSV, el contrato declara delimitador, quoting, escape y terminadores. El
locator `CSV_LOGICAL_RECORD_V1` contiene `byte_start`, `byte_length` y
`logical_record_ordinal`. El slice empieza en el primer byte del registro y
termina antes del terminador externo; los saltos dentro de campos quoted sí
forman parte del slice. El ordinal es diagnóstico, no identidad.

Para XML, el contrato declara un selector cerrado. El locator
`XML_ELEMENT_SLICE_V1` contiene `byte_start`, `byte_length`,
`record_selector`, `logical_record_ordinal` y, si existe,
`source_element_id` solo como trace. El slice preserva tags, atributos,
prefixes, comentarios, CDATA, entidades, whitespace y bytes originales. DTD y
entidades externas se prohíben por defecto. Si no puede demostrarse el slice
exacto, el artifact puede ser `CUSTODIABLE`, pero no `CANONICALIZABLE`.

### 22.6 Decodificación y daño localizado

La política de encoding pertenece al contrato y se versiona. El framing ASCII
se inspecciona como bytes y cada campo CSV se decodifica de forma independiente.
No existe fallback global UTF-8→cp1252. Un campo no decodificable queda
`INVALID`, con referencia a sus bytes raw y el issue
`SOURCE_TEXT_DECODING_INVALID`.

Si el campo daña definición, selector de activo, exposición u occurrence, la
fila es `NOT_PROCESSABLE`. Si solo afecta descripción o evidencia opcional,
puede permanecer `PROCESSABLE` con issue; el adapter no adivina ni sustituye el
carácter. El estado `INVALID` permanece en el envelope.

### 22.7 Versiones semánticas separadas

| Versión | Cambia cuando | Consecuencia |
| --- | --- | --- |
| `contract_version` | cambia gramática, mapping, schema o representación canónica | puede cambiar envelope/hash; no reinterpreta snapshots históricos |
| `*_identity_version` | cambia la preimagen o participación de un campo en Definition, source asset, Exposure o Finding | exige transición explícita del dominio afectado |
| `occurrence_semantics_key/version` | cambia ancla, scope o preimagen de occurrence/replay | exige plan contra falsos replay o `REOBSERVED` |

Una actualización técnica del parser no puede fragmentar occurrence si la
semántica no cambió. Dos formatos pueden compartir
`occurrence_semantics_key/version` solo tras una suite cross-format que pruebe
igualdad. Convertir un campo opcional en identitario u obligatorio es cambio
semántico aunque los bytes físicos sean iguales.

Para contratos posteriores a esta enmienda, la preimagen fuerte es exactamente
el domain y versión de la identidad, `source_instance_id`,
`source_namespace`, `occurrence_semantics_key`,
`occurrence_semantics_version` y el ID fuente normalizado. La preimagen
fallback sustituye el ID por los bytes semánticos de occurrence cerrados por el
contrato, pero conserva el mismo scope y versión semántica. Se excluyen
`manifest_key/version`, parser, mapping y `contract_version` técnico. Un cambio
en cualquiera de estos últimos conserva la occurrence; un cambio de
`occurrence_semantics_key/version` exige transición explícita. Las fórmulas de
D3 §§6.5 y 27.1 con manifest son exclusivamente el contrato histórico
congelado de `0032`. Las preimágenes binarias futuras se fijan byte por byte en
D3 §33.2; no existe una tercera fórmula implícita.

### 22.8 Núcleo semántico y selectores de activo

Para `CANONICALIZABLE` son obligatorios provenance, integridad, Definition con
ID estable, al menos un selector de activo aprobado, evidencia/raw y
processability explícita. `source_type`, categoría, severidad, CVE, exposición,
TLS, QoD y scoring son capacidades condicionales del contrato. Si la fuente los
aporta, se mapean o conservan mediante extensión tipada.

El manifest declara una precedencia determinista de selectores; no se escoge el
primer valor presente. Exactamente un selector forma el basis de
`source_asset_identity`; los demás son evidencia de resolución. Un hostname con
underscore no se convierte en FQDN: se conserva como `SOURCE_HOSTNAME`
source-scoped y no produce equivalencia cross-scanner automática.

### 22.9 Presencia y sentinelas de exposición

Los cinco estados del envelope se conservan. Antes de formar
`exposure_identity`, cada manifest traduce únicamente tokens que tenga medidos y
versionados:

| Forma física medida | Puerto canónico | Protocolo canónico |
| --- | --- | --- |
| Qualys, celdas vacías | `EMPTY` | `EMPTY` |
| Greenbone, `general/tcp` o `general/icmp` | `NOT_APPLICABLE` | `PRESENT(tcp\|icmp)` |
| Tenable, `Port = 0` | `PRESENT(0)` | `PRESENT(protocol)` |
| entero `0..65535` | `PRESENT(n)` | según fuente |
| token no declarado | `INVALID` | independiente |

`Port=0` conserva literalmente el valor reportado. No significa ausencia,
`NOT_APPLICABLE` ni puerto de red abierto, y por sí solo no bloquea la fila.
Esta corrección es preproductiva: no existen bindings ni imports realizados con
los cuatro contratos CSV y no requiere crear un contrato V2.

### 22.10 Estrategias de occurrence y cardinalidad

Cada contrato declara exactamente una estrategia:

| Estrategia | Basis | Resultado |
| --- | --- | --- |
| `STRONG_ID` | instancia, namespace, contrato e ID normalizado con estabilidad longitudinal probada | canonical row con strong identity |
| `CONTRACT_TIMESTAMP` | identidades de Definition, source asset y Exposure más timestamp contractual y zone basis | canonical row con fingerprint |
| `SOURCE_RUN_ID` | las mismas identidades funcionales más run ID explícito real | canonical row con fingerprint |
| `SOURCE_OBSERVED_AT` | las mismas identidades funcionales más timestamp explícito real y zone basis | canonical row con fingerprint |
| `NONE` | no hay ID ni ancla temporal confiable | canonical row `NOT_PROCESSABLE`; no publicación |

Nunca se usa tiempo de importación, custodia ni publicación/modificación del
plugin como ancla. `SCAN_EVENT_FINGERPRINT` queda diferido hasta medir una
fuente con scan ID estable, tiempo confiable, pertenencia inequívoca y
estabilidad de reexportación.

Una canonical row y un canonical member siguen siendo obligatorios por cada
registro fuente. No se presume cardinalidad 1:1 entre fila, Finding y
occurrence. Tenable demuestra la necesidad: 1 019 filas producen 544 tuplas
candidatas `(host, Plugin ID, port, protocol)`; 475 filas adicionales se
explican principalmente por CVE desnormalizado o evidencia variante. CVE y
evidencia permanecen fuera de identidad. Esta enmienda no introduce una entidad
muchos-a-uno; su diseño físico queda bajo el gate de D3 §33.6.

El CSV Tenable inspeccionado no contiene base de occurrence: las dos fechas
disponibles son propiedades estables del catálogo del plugin, no de la
observación. Puede usar `SOURCE_RUN_ID` o `SOURCE_OBSERVED_AT` solo si el caller
aporta contexto real explícito. Sin contexto, sus 1 019 filas se conservan
`NOT_PROCESSABLE` y no reciben tiempos inventados.

El CSV Qualys sin trending inspeccionado tampoco contiene ID ni fecha de
detección por resultado. El `Launch Date` medido no es un timestamp
interpretable y no se usa. Puede usar `SOURCE_RUN_ID` o `SOURCE_OBSERVED_AT`
solo con contexto real explícito; sin él, sus 992 filas se conservan
`NOT_PROCESSABLE`. 4C no autoriza publicación.

### 22.11 Extensiones de fuente sin objeto libre

Los campos sin receptor canónico se declaran en un schema cerrado de
`source_extensions` por contrato. La porción inline tipada forma parte del
envelope y de `canonical_envelope_sha256`, pero nunca participa en identidades.
El manifest fija límites por campo y un límite agregado compatible con el hard
ceiling de D3 §24. Un valor mayor se conserva completo en custodia privada y se
representa por referencia, tamaño y SHA-256. No hay truncamiento silencioso; si
tampoco puede custodiarse, la fila es `NOT_PROCESSABLE` con issue explícito.

Como `CanonicalSecurityObservationV1` tiene schema top-level cerrado,
`source_extensions` no se añade retroactivamente a sus bytes. Su incorporación
requiere una versión posterior del envelope, golden vectors nuevos y una
migración posterior sin número reservado.

### 22.12 Matriz de soporte y gates

| Scanner | Formato/perfil | Nivel demostrado hoy | Completitud | Bloqueo principal |
| --- | --- | --- | --- | --- |
| Qualys | CSV sin trending | `CANONICALIZABLE`; publicación fuera de 4C | `UNKNOWN` | requiere run ID u observed-at explícito real |
| Qualys | CSV con trending | `CANONICALIZABLE`; publicación fuera de 4C | `UNKNOWN` | `Last Detected` local contractual; zona no inventada |
| Qualys | XML | `DISCOVERY_REQUIRED` | desconocida | artifact representativo |
| Greenbone | XML GMP filtrado | `CUSTODIABLE`; publicación bajo gate | `PARTIAL` | raw slice, `creation_time` y estabilidad de `result/@id` |
| Greenbone | CSV | `CANONICALIZABLE`; publicación fuera de 4C | `UNKNOWN` | `Result ID` UUID strong medido |
| Tenable | CSV inspeccionado | `CANONICALIZABLE`; publicación fuera de 4C | `UNKNOWN` | requiere run ID u observed-at explícito real |
| Tenable | XML/.nessus | `DISCOVERY_REQUIRED` | desconocida | existencia, scan ID, tiempos y semántica |

Antes del primer binding de cada contrato se exigen descriptor canónico,
mapping, normalizadores, encoding, reconocimiento no ambiguo, límites,
estrategia occurrence, golden vectors y suite de conformidad. Además deben
medirse: segundo export por perfil, equivalencia cross-format del mismo evento,
replay del mismo artifact, reexport del mismo scan y scan posterior. Ningún
estado de esta tabla declara que el adapter ya esté programado.

### 22.13 Decisiones congeladas y compatibilidad

Quedan aprobadas conceptualmente las decisiones `D1` a `D12` registradas en la
propuesta consolidada v0.2: unidad scanner×formato×perfil×versión; tres niveles;
completitud independiente; reconocimiento determinista; raw slice exacto;
decodificación por campo; prioridad cerrada de estrategias occurrence; versiones semánticas
separadas; conservación 1:1 sin asumir cardinalidad; meta CSV/XML; Tenable
`Port=0`→`PRESENT(0)`; y `SOURCE_HOSTNAME` source-scoped.

Esta aprobación documental no crea manifests, bindings, parsers, adapters,
migraciones ni equivalencias cross-scanner. `0032` continúa sin reglas,
resolver, drift o ML y conserva exclusivamente `NOT_EVALUATED`.

### 22.14 Aclaración preproductiva 4C: occurrence, replay y processability

Esta aclaración del 2026-09-20 prevalece, para los cuatro contratos CSV aquí
enumerados, sobre textos anteriores incompatibles de §§11.6, 21 y 22.7–22.13.
No cambia la versión global del documento ni crea bindings productivos.

Las claves tienen una única definición pura compartida por detector, adapters y
dispatcher: `TENABLE_CSV_V1`, `OPENVAS_CSV_V1`,
`QUALYS_TECHNICAL_REPORT_CSV_V1` y `QUALYS_SCAN_RESULTS_CSV_V1`. La occurrence
selecciona exactamente una base, en este orden: strong ID contenido en la fila,
timestamp contractual contenido en la fila, `source_run_id` explícito y
`source_observed_at` explícito. Si ninguna base autorizada es válida, la fila es
`NOT_PROCESSABLE`; filename, ruta, orden, número de fila, hash de artifact,
batch/import ID, reloj de TIVM y UUID aleatorio nunca sustituyen la base.

`source_run_id` y `source_observed_at` son procedencia opcional entregada por el
caller. No tienen default ni se derivan. Un timestamp sin zona conserva
`local_datetime`, `zone_basis=UNSPECIFIED` e `instant_utc` ausente. Si ambos
valores externos existen, `source_run_id` gana por prioridad y el otro solo se
conserva como procedencia.

| Contrato | Base 4C | Resultado sin base válida |
| --- | --- | --- |
| `OPENVAS_CSV_V1` | `Result ID` UUID canónico lowercase con guiones; strong ID | `MISSING_OCCURRENCE_BASIS` o `INVALID_SOURCE_OCCURRENCE_ID` |
| `QUALYS_TECHNICAL_REPORT_CSV_V1` | `Last Detected.local_datetime` y `zone_basis`; timestamp contractual | `MISSING_OCCURRENCE_BASIS` o `SOURCE_TIMESTAMP_INCONSISTENT`; no fallback externo silencioso |
| `TENABLE_CSV_V1` | `source_run_id`; si no existe, `source_observed_at` | `MISSING_OCCURRENCE_BASIS`, `INVALID_SOURCE_RUN_ID` o `INVALID_SOURCE_OBSERVED_AT` |
| `QUALYS_SCAN_RESULTS_CSV_V1` | `source_run_id`; si no existe, `source_observed_at` | los mismos códigos externos de Tenable |

El corpus medido no contiene metadata de ejecución utilizable para Tenable. En
Qualys Scan Results existe la etiqueta `Launch Date`, pero el valor medido no es
un timestamp interpretable y no se usa. Ningún contexto sintético se aplica al
corpus privado. OpenVAS sí contiene `Result ID` UUID estable en todas sus filas
medidas.

La identidad strong incluye domain/version, contract key/version, source
instance, namespace e ID normalizado. Los fingerprints por timestamp o
ejecución incluyen además definition identity, source asset identity y exposure
identity, seguidos exclusivamente por la base seleccionada. Para estos cuatro
contratos preproductivos, contract key/version forman parte expresa de la
preimagen 4C; esta regla puntual sustituye la exclusión general de
`contract_version` descrita antes en §22.7. Las fórmulas byte a byte están en D3
§33.2.1.

El comparador puro conserva una decisión por canonical row y no deduplica
físicamente:

| Condición | Decisión |
| --- | --- |
| source finding identity ausente del baseline | `NEW` |
| mismo source finding y occurrence nueva | `REOBSERVED` |
| misma occurrence, evidencia y material canónico | `DUPLICATE` |
| misma occurrence con evidencia o material canónico diferente | `EVIDENCE_VARIANT` con issue verificable |
| identidad segura no construible | `NOT_PROCESSABLE` |

La decisión es ortogonal a `ACTIONABLE`, `INFORMATIONAL`, `REVIEW_REQUIRED` y
`NOT_EVALUATED`. `REVIEW_REQUIRED` bloqueará publicación futura; 4C no publica.

El evidence fingerprint tiene domain propio y se separa de raw-record hash,
source-record fingerprint y occurrence. Dos ausencias son equivalentes; ausencia
frente a presencia o hashes distintos producen `EVIDENCE_VARIANT`; la fila
nueva y la evidencia previa se conservan. Una referencia privada usa únicamente
su SHA-256 verificado y tamaño, nunca el hash de contenido vacío.

`PROCESSABLE` exige contrato reconocido y aceptado, source instance y namespace
reales, definition/source asset identities, exposure identity cuando corresponda,
exactamente una occurrence y ausencia de issues bloqueantes. `INVALID` jamás
participa en identidades. `NOT_PROCESSABLE` conserva raw, evidencia, orden,
cardinalidad, issues, conteos y digest, y no autoriza publicación. La allowlist
4C añade como bloqueantes `MISSING_OCCURRENCE_BASIS`,
`INVALID_SOURCE_OCCURRENCE_ID`, `INVALID_SOURCE_RUN_ID`,
`INVALID_SOURCE_OBSERVED_AT` y `AMBIGUOUS_OCCURRENCE_BASIS`; añade
`EVIDENCE_VARIANT` como issue de replay no bloqueante. El código histórico
`OCCURRENCE_REPLAY_IDENTITY_UNAVAILABLE` permanece para contratos anteriores,
pero estos cuatro adapters emiten los códigos precisos 4C.

## 23. Historial de cambios

| Versión | Fecha | Cambio |
| --- | --- | --- |
| `0.7` | `2026-09-16` | Alineación de D2 §14.1 con D3; retiro del descriptor Qualys histórico imposible como manifest operativo; resolución documental de `AUD-MS-005` pendiente de reauditoría independiente final. |
