# FINDINGS — Registro de hallazgos

Registro único de hallazgos del fundamento universal de Ingestion `20260829_0032`
y de sus herramientas asociadas.

**Este archivo es la fuente autoritativa de los identificadores y sus familias.**
Auditores e implementadores usan la clave cualificada de §0 cuando un legacy ID
colisiona. Nadie reasigna, renumera ni reordena identificadores en un informe.

| Campo | Valor |
|---|---|
| Fundamento | `20260829_0032`, congelado en `a44bc84a9d8ce975882f1269bffba8394f086649` |
| Documentos normativos vigentes | D1 `2c08291ddff84b7dcc93f94fd34a362f1f3b04f2c77222365bc4fd27c2f1f2fa`; D2 `1460cf2e3d6266a3eae58667ef6f98544660fec51317649d63f9e90345c20bab`; D3 `fe27d01da0e63ed4a55bcdb9cd6a486ac3dd05165e7471933c26d75de2d02904`; D4 `96595934f5829010c3f59221791788ef818243c24165da5cf5f138689c0c32c9` |
| Última actualización | 2026-09-24 |
| Abiertos | 25 (`V1-003`, `NOTE-1`…`NOTE-3`, `OBS-1`, `OBS-2`, `D-7 (0904)`, `CORPUS-001`, `CORPUS-003`, `CORPUS-004`, `CORPUS-005`, `CORPUS-008`, `QUALYS-002`, `QUALYS-003`, `QUALYS-005`, `GB-001`, `TENABLE-001`, `4EA-005`, `4EA-006`, `4E-DEV-001`…`4E-DEV-006`) |
| Parcheados | 6 (`QUALYS-001`, `GB-002`, `GB-004`, `TENABLE-003`, `TENABLE-004`, `TENABLE-005`) |
| Parked | 2 (`TIMESTAMP-CALENDAR-001`; `CORPUS-009` — perímetro del control diferencial) |
| Cerrados en revisiones independientes | 14 (`CORPUS-002`, `CORPUS-006`, `CORPUS-007`, `AUD-MS-001`…`AUD-MS-007`, `4EA-001`, `4EA-002`, `4EA-003`, `4EA-004`) |
| Cerrados por validación técnica controlada | 1 (`D-8`) |
| Bloqueantes | 3 — `QUALYS-001` y `GB-004` permanecen bloqueantes hasta reauditar su parche documental; `TENABLE-001` bloquea la publicación del CSV Tenable inspeccionado |
| Gates | 27 (`M-17`, `REAUDIT-002`, `REAUDIT-003`, `GATE-PG-FASE-B`, `GATE-D3-29-01`…`-10`, `F-1`…`F-9`, `GB-003`, `TENABLE-002`, `GATE-4F`, `GATE-ASSET-RECONCILIATION`) |
| Ciclo documental multiescáner | **CERRADO** — `AUD-MS-005 FINAL RE-AUDIT PASSED`; no queda otra ronda documental requerida antes de evidencia operativa |
| Importaciones v2 — vertical OpenVAS | **CERRADA TEMPORALMENTE** (Opción A) — fases 4A–4E comprometidas, HEAD `89ee1d7`; `4EA-001`…`4EA-004` cerrados; `GATE-4F` diferido. Ver §3.5 |
| Expediente auditoría 4E-A | `/home/dfierro/audits/tivm-core-v2/2026-09-23-4e-a-final-audit/` — veredicto `NEEDS 4E PATCH` |
| Expediente parche 4E-P2 | `/home/dfierro/audits/tivm-core-v2/2026-09-24-4e-p2-implementation/` — sello 28/28 OK |
| Expediente verificación 4E-P2 | `/home/dfierro/audits/tivm-core-v2/2026-09-25-4e-p2-verification/` — sello 15/15 OK, veredicto `READY TO COMMIT 4E` |
| Expediente | `/home/dfierro/audits/tivm-core-v2/2026-09-02-ingestion-0032-verifier/` |
| Expediente reauditoría Corpus V2 Fase A | `/home/dfierro/audits/tivm-core-v2/2026-09-06-corpus-v2-fase-a-reaudit/` |
| Expediente registro de hallazgos Corpus | `/home/dfierro/audits/tivm-core-v2/2026-09-07-corpus-findings-registration/` |
| Expediente parche dirigido `CORPUS-002` | `/home/dfierro/audits/tivm-core-v2/2026-09-07-corpus-002-directed-patch/` |
| Expediente reauditoría limitada `CORPUS-002` | `/home/dfierro/audits/tivm-core-v2/2026-09-07-corpus-002-limited-reaudit/` — 37/37 OK |
| Expediente repatch bloqueado | `/home/dfierro/audits/tivm-core-v2/2026-09-09-corpus-sealed-json-repatch/` — veredicto `BLOCKED`, sin editar código |
| Expediente reauditoría independiente JSON sellados | `/home/dfierro/audits/tivm-core-v2/2026-09-09-corpus-sealed-json-independent-reaudit/` — 22 archivos, `DELIVERY.sha256` 21/21 OK; informe SHA-256 `ecbaa73ced021b66284c6089a5927cfef24e6c9a947e2031197becbfb104f36f` |
| Artifact real Qualys — perfil **sin trending** | `~/audits/tivm-core-v2/qualys-artifact/` — CSV, **28 columnas, 992 registros**, 506 QID, 6 hosts, SHA-256 `c21b7ebd011df3d7957a324f92c8cbb99a050426ccdabd34396715f7433f1c7a`. Inspeccionado 2026-09-10 |
| Artifact real Qualys — perfil **con trending** | `~/audits/tivm-core-v2/qualys-artifact-trending/` — CSV, **36 columnas, 196 registros**, 76 QID, SHA-256 `c5428e1fd1249079541ead0f438249fc02049586bda89c618696483d9b9b5041`. Mismo escaneo del 2026-09-03, plantilla `Technical Report - TIVM trending`. Inspeccionado 2026-09-10 |
| Expediente inspección Qualys sin trending | `/home/dfierro/audits/tivm-core-v2/2026-09-10-qualys-artifact-inspection/` |
| Expediente inspección Qualys con trending | `/home/dfierro/audits/tivm-core-v2/2026-09-10-qualys-trending-inspection/` |
| Artifact real Tenable | `/home/dfierro/audits/tivm-core-v2/tenable-artifact/` — CSV, **1 019 registros**, 353 plugins, 3 hosts del laboratorio propio de Tenable, SHA-256 `d5e2b94d0b52efccffdd3587532509f42f08839aeed00220e192394e3c9d54a6`. Inspeccionado 2026-09-11 |
| Expediente inspección Tenable | `/home/dfierro/audits/tivm-core-v2/2026-09-11-tenable-artifact-inspection/` — sello final 10/10 OK; informe SHA-256 `cda46aab01a4677ee91686e382bade044624779df2f18eb8368dd775f1664c6c` |
| Expediente inspección Greenbone | `/home/dfierro/audits/tivm-core-v2/2026-09-10-greenbone-artifact-inspection/` — 11 archivos, sello `FINAL-GREENBONE-INSPECTION.sha256` 9/9 OK; informe SHA-256 `3e6e5bfd30de74e557d9339dd79c57f37c07c6508b5b4f0527005d299dd7cab0` |
| Artifact real Greenbone | `/home/dfierro/audits/tivm-core-v2/greenbone-artifact/` — GVM 22.7, XML, 216 resultados, SHA-256 `22d7325b…2209cf`. Inspeccionado 2026-09-10. **Vista filtrada: 216 de 2 127** — ver `GB-002` |

---

## 0. Convenciones

**Estados**

| Estado | Significado |
|---|---|
| `ABIERTO` | Defecto confirmado, sin corregir |
| `PROPUESTO` | Defecto candidato, señalado por quien lo encontró pero **no reproducido por un auditor independiente**. No cuenta como abierto ni como descartado hasta que una revisión lo confirme o lo desestime |
| `PARCHEADO` | Defecto `ABIERTO` con corrección aplicada, **pendiente de verificación independiente**. No es `CERRADO`: quien parchea no cierra |
| `PARKED` | Divergencia conservada; requiere decisión normativa antes de actuar |
| `CERRADO` | Corregido y verificado por reauditoría independiente |
| `GATE` | Diferido deliberadamente, con criterio de avance explícito |
| `DESCARTADO` | Analizado y desestimado, con justificación registrada |
| `SIN CONFIRMAR` | Sin informe que permita declarar estado. Nunca equivale a cerrado |

**Severidades:** `CRÍTICO`, `MAJOR`, `MINOR`, `OBSERVACIÓN`.

**Reglas del registro**

1. Los legacy IDs son **inmutables**. Nunca se reutilizan ni se reasignan.
   `IMP-016` no existe y no debe crearse. La referencia autoritativa universal
   es `<familia>:<legacy-id>`; el ID sin familia solo es válido dentro de la
   fuente histórica que lo definió o cuando no existe colisión conocida.
2. Un hallazgo solo pasa a `CERRADO` cuando una **reauditoría independiente** lo
   confirma. Un parche autoevaluado no cierra nada.
3. Al cerrar un hallazgo se registra **dónde más se buscó el mismo patrón**. Cerrar
   la instancia no cierra la clase.
4. Un hallazgo cuya base normativa sea ambigua va a `PARKED`, nunca a `CERRADO` por
   conveniencia.
5. Cada fila apunta al informe sellado que contiene la evidencia. Este archivo es un
   índice, no un sustituto de los informes.
6. **El solapamiento de área nunca cierra un identificador.** Dos series que describen
   el mismo terreno técnico exigen un mapeo explícito, elemento a elemento, citado en
   un informe. Sin mapeo no hay cierre.

**Alias obligatorios para colisiones heredadas**

| Clave cualificada autoritativa | Legacy ID preservado | Fuente/familia |
| --- | --- | --- |
| `DOC-ARCH:B-1` | `B-1` | revisión arquitectónica documental, D3 §31.1 |
| `VERIFIER-V1:B-1` | `B-1 (V1)` | reauditoría del verificador, §3.4 |
| `DOC-ARCH:M-1` | `M-1` | revisión arquitectónica documental, D3 §31.1 |
| `VERIFIER-V1:M-1` | `M-1 (V1)` | reauditoría del verificador, §3.4 |
| `IMPLEMENTATION-REAUDIT-20260904:D-7` | `D-7 (0904)` | suite de integración no idempotente, §1 |
| `POSTGRESQL-PATCH-20260905:D-7` | `D-7` | trigger/helper protegido, §3.3 |

Las etiquetas entre paréntesis existentes se conservan como display histórico,
pero no sustituyen la clave cualificada. Toda referencia nueva a una de estas
seis entradas debe usar la clave cualificada; no se crean aliases implícitos.

---

## 1. Abiertos y parked — lista de trabajo

| ID | Sev. | Estado | Componente | Descripción | Evidencia |
|---|---|---|---|---|---|
| `V1-003` | MINOR | ABIERTO | Verificador V1 | Anclaje a un identificador mutable: `verifier.py:1472-1475` exige `HEAD == 0560026…` y el asunto del commit; el freeze a `a44bc84` lo rompió. La suite original da 22 PASS y 15 métodos en `HEAD_PRECONDITION_FAILURE`. Mismo patrón que `MAJOR-1` | `tools/tivm_conformance_corpus_v2/REPORT.md` §«V1-003»; `phase_a/evidence/v1-unittest-head.json`; `tools/tivm_conformance_corpus_v2/FINAL-REPORT.md` §14.2 y el vector `V1-003` de `phase_a/corpus/manifest.json` |
| `NOTE-1` | OBSERVACIÓN | ABIERTO | Verificador V1 | La prueba de invariancia de locale no ejercita una colación realmente divergente: `test_tree_manifest_uses_exact_binary_order_without_locale_dependency` no invoca `setlocale`, luego no cubriría una regresión futura basada en `locale.strxfrm`. Sin impacto sobre el árbol congelado (cero API de locale en los tres `.py`) | `Pegado text(20260902-152755).txt` §20.28; `test_verifier.py:224-238` |
| `NOTE-2` | OBSERVACIÓN | ABIERTO | Verificador V1 | Seis de las 34 entradas de `expected.json` (`raw_record.record_2` y los cinco `safe_message.issue_N`) no declaran `length`, de modo que solo se comparan por SHA-256; las otras 28 sí llevan aserción de longitud | Ídem; `verifier.py:1409-1412`. La limitación **se propaga al corpus** mediante `_compare_gold()`, que solo compara las claves declaradas en la expectativa, de modo que esas seis entradas también allí se comparan solo por SHA-256 |
| `NOTE-3` | OBSERVACIÓN | ABIERTO | Verificador V1 | `--document-root` permite disociar los bytes de documento comprobados del árbol de trabajo real. Superficie documentada y explícita para probes negativos, no alcanzable por la invocación documentada | Ídem; `verify.py:59-63`, `verifier.py:1478-1483` |
| `OBS-1` | OBSERVACIÓN | ABIERTO | Informe de parche PostgreSQL | Imprecisión en el informe de Codex sobre el límite inline: atribuye a un conteo de caracteres el rechazo de un payload de 4096 caracteres, cuando la causa real es que el JSON canónico mide 4107 bytes frente al límite agregado de 4096 B UTF-8. La implementación es conforme; la redacción induce a error | `claude-postgresql-execution-rereview-20260905.md` §14 |
| `OBS-2` | OBSERVACIÓN | ABIERTO | Informe de parche PostgreSQL | Cobertura incompleta del informe de Codex sobre `D-4`: describe dos `array_agg(DISTINCT …)` inválidos, pero la corrección se aplica en **tres** sitios (`cve_ids`, `selected_values` y `basis_codes`). Los tres se verificaron correctos; sin impacto en la implementación | Ídem |
| `D-7 (0904)` | OBSERVACIÓN | ABIERTO | Suite de integración | La suite de integración no es idempotente: ejecutada dos veces sobre la misma base migrada los resultados cambian (`3 failed, 5 passed` → `1 failed, 4 passed, 3 errors`). Requiere base recién migrada por ejecución. **Colisión de identificador documentada:** este `D-7` no es el `D-7` de §3.3 — ver §6 | `claude-implementation-rereview-20260904.md` §D-7 |
| `D-8` | **MAJOR** | **CERRADO** | Compatibilidad aplicación ↔ PostgreSQL / readiness | **`PIPELINE_VERSION_MISMATCH`.** La causa original queda preservada: PostgreSQL `20260824_0029` no contenía columnas que los modelos `0032` proyectaban; el resumen reducido funcionaba y los listados completos fallaban antes de serializar. Se adopta modo no preparado con guard global y dos contratos físicos inequívocos. `main` exige `TIVM_SCHEMA_CONTRACT_0032_V1`; la línea `stabilize/0029-operational-baseline` exige `TIVM_SCHEMA_CONTRACT_0029_V1`. El cierre técnico no aplica `0032`, no equipara el contrato físico con Alembic y no declara persistente la instancia temporal de validación | Cierre técnico controlado 2026-09-16, detalle bajo esta tabla; `main` `4b791803caaa9615fb4c87961e0a3ca67880fba4`; línea `0029` `954fc1a6b9826e54c753c10850823bfa7c5c9e96`; confirmación manual de los ocho resultados; preflight Alembic de operador `0029 → PASS`, `main/0032 → BLOCK` |
| `CORPUS-001` | MINOR | ABIERTO | Corpus V2 Fase A | Once vectores estructuralmente vacuos: su comprobación no alcanza el oracle ni ningún valor derivado de `scene.derive()`, de modo que no pueden fallar ante un defecto del oracle, de la implementación o de los documentos normativos — `CLS-002`, `ISSUE-011`, `ISSUE-012`, `LIM-011`…`LIM-015`, `ORD-005`, `REPATCH-001-D` y `SCHEMA-005`. Las cuatro corrupciones del dato base (allowlist con un código inventado, allowlist sin un código real de D2 §21.3.1, `NEVER_BASIS` fabricada y literales de `ORD-005` sustituidos) conservaron `CORPUS COMPLETE` con cero fallos | Informe de reauditoría `REAUDIT-CORPUS-V2-FASE-A.md` (SHA-256 `f3255cc235b565b5cbfc97a170d9826579ad407030d941cb0770bfda7fc20dd2`) §4 «`CORPUS-001`» y §20.1; evidencias `area-03-matrix/02`…`05` |
| `CORPUS-002` | MINOR | **CERRADO** | Corpus V2 Fase A / `run_corpus.py` | La denylist de seis cadenas fue sustituida por tipado en el productor (`framework.PathField`), gramática léxica portable de 15 reglas (`corpus/portable_path.py`) y contención contra raíz autorizada. Verificado de forma independiente: gramática **49/49** contra un oracle propio, contención **13/13** reconstruida con `realpath`+`commonpath`, NFC y NFD como cadenas distintas sin reescritura, los 15 bypasses rechazados. Su cierre estaba condicionado a `CORPUS-007`, ahora resuelto. **Decisión del propietario 2026-09-09** | Reauditoría limitada `2026-09-07-corpus-002-limited-reaudit/` 37/37 OK; reauditoría independiente 2026-09-09 §9 regresión dirigida |
| `CORPUS-003` | MINOR | ABIERTO | Corpus V2 Fase A / `cases_meta.py` | La búsqueda negativa de la cláusula calendárica en el vector `TIMESTAMP-CALENDAR-001` registra evidencia byte-idéntica (digest `5e93df00…`) haya leído D2 y D3 (264 KB) o ningún documento: `_normative_documents()` filtra con `if path.is_file()` y devuelve `{}`, con lo que el vector pasa afirmando la negativa sin haber abierto los documentos. El otro `REQUIRES_FROZEN_TREE`, `V1-003`, sí registra `PRODUCT_TREE_UNAVAILABLE`. **No cambia ni resuelve la ambigüedad normativa**, que permanece `PARKED`; el hecho de fondo se reprodujo de forma independiente con cero coincidencias | Informe de reauditoría `REAUDIT-CORPUS-V2-FASE-A.md` (SHA-256 `f3255cc235b565b5cbfc97a170d9826579ad407030d941cb0770bfda7fc20dd2`) §4 «`CORPUS-003`» y §20.1; evidencias `area-10-timestamp-calendar/03`, `04` |
| `CORPUS-004` | MINOR | ABIERTO | Corpus V2 Fase A / `limits_and_boundaries` | Ningún vector ejercita `MAX_UTF8_BYTES` de `oracle/identity_binary.py`: `LIM-001`…`LIM-004` pasan íntegramente por el canonicalizador JSON, que tiene su propio tope. Medir por caracteres en la capa de identidad —la clase exacta de `IMP-017`— sobrevive a los 291 vectores con `CORPUS COMPLETE` y cero fallos, mientras la mutación equivalente en la capa JSON sí se detecta. **No reabre `IMP-017`**, que sigue `CERRADO`: el defecto está en la cobertura del corpus | Informe de reauditoría `REAUDIT-CORPUS-V2-FASE-A.md` (SHA-256 `f3255cc235b565b5cbfc97a170d9826579ad407030d941cb0770bfda7fc20dd2`) §4 «`CORPUS-004`» y §20.1; evidencias `area-14-mutations/02`, `03`, `04` |
| `CORPUS-005` | OBSERVACIÓN | ABIERTO | Corpus V2 Fase A / `golden_values`, `issues` | No se ejercita la rama de rechazo de `REQ-D2-21.3.1-SET`, que el propio corpus enuncia como «valores únicos, orden ascendente por bytes UTF-8 completos y rechazo de cualquier token fuera de la allowlist»: orden invertido, códigos duplicados, conjunto vacío con `NOT_PROCESSABLE`, códigos desconocidos, minúsculas y un entero dentro del set fueron todos aceptados por la ruta probada. `REPATCH-001-B/C` demuestran que el orden y la duplicación cambian los bytes, no que se rechacen. **No reabre `REPATCH-001`**, que sigue `CERRADO` | Informe de reauditoría `REAUDIT-CORPUS-V2-FASE-A.md` (SHA-256 `f3255cc235b565b5cbfc97a170d9826579ad407030d941cb0770bfda7fc20dd2`) §4 «`CORPUS-005`» y §20.1; evidencias `area-09-repatch001/01`, `02`, `03` |
| `CORPUS-006` | MINOR | **CERRADO** | Corpus V2 Fase A / `run_portability.py`, `run_conformance.py` | Diagnósticos portables saneados **en origen**: `stderr_tail`, `str(error)`, `repr(error)` y los mensajes de excepción conservan tipo y etapa y no filtran rutas. Ninguna de las 22 mutaciones logró filtrar una ruta a un JSON sellado ni a un diagnóstico. Verificado por reauditoría independiente 2026-09-09 | `2026-09-09-corpus-sealed-json-independent-reaudit/CORPUS-SEALED-JSON-INDEPENDENT-REAUDIT.md` (SHA-256 `ecbaa73ced021b66284c6089a5927cfef24e6c9a947e2031197becbfb104f36f`) §11 «Lo que sí queda resuelto» |
| `CORPUS-007` | MINOR | **CERRADO** | Corpus V2 Fase A / `run_corpus.py`, `sealed_json.py` | Verificación estructural del manifest serializado: **resuelto en su enunciado literal**. Cobertura del **0,201 %** (21 de 10 426 cadenas) al **100 %** — 15 665 claves y cadenas en 10 JSON, reconstruidas de forma independiente como 9 182 claves + 6 483 strings, cero infractores. Las cuatro mutaciones que lo definían —declaración eliminada, campo conocido no tipado, ruta embebida en lista/excepción/`repr`, productor nuevo— son ahora **todas detectadas**. **Decisión del propietario:** se cierra con esta constancia. El auditor lo dejó a criterio del propietario, señalando que su cierre estaba condicionado a la resolución de la clase; la clase permanece abierta bajo `CORPUS-009`, que es donde corresponde. Mantener `CORPUS-007` abierto confundiría dos cosas distintas | Reauditoría independiente 2026-09-09, §4 y §11 |
| `CORPUS-008` | OBSERVACIÓN | ABIERTO | Corpus V2 Fase A / `portable_path.py` | `PATH_NOT_CANONICAL` es inalcanzable: la condición `"/".join(value.split("/")) != value` es la identidad para toda `str`. El código se publica en el manifest vía `path_rejection_codes` pero no puede dispararse. **No es prueba vacua**: ninguna de las 50 clases de `DET-011` lo declara como esperado. Cierre de clase ejecutado: de los quince códigos, es el único inalcanzable (502 801 cadenas, cero contraejemplos). Instancia única, sin familia. NONBLOCKING | Reauditoría limitada, §7 y cierre de clase |
| `CORPUS-009` | MINOR | **PARKED** | Corpus V2 Fase A / `sealed_json.py`, `verify_differential()` | `SEALED_JSON_ABSOLUTE_PATH_BYPASS`. **Refutado por reauditoría independiente 2026-09-09; no se cierra.** Ver el perímetro exacto del control diferencial en la nota debajo de esta tabla. Tres hallazgos convergentes, todos atribuidos a este ID sin crear identificadores nuevos. **Matiz declarado por el auditor:** el enunciado literal de este ID habla de *rutas absolutas*, y los tres hallazgos son cadenas dependientes del entorno **sin** forma de ruta; se atribuyen aquí porque la clase se definió como «una cadena dependiente del entorno alcanza un artefacto sellado». **Cuarta y última ronda de parche sobre esta clase**: por decisión del propietario no se abre otra iteración | Reauditoría independiente 2026-09-09 §11, hallazgos 1 a 3; expediente `DELIVERY.sha256` 21/21 OK |
| `QUALYS-001` | **CRÍTICO** | **PARCHEADO** | Contrato universal / descriptor de manifest Qualys | **El descriptor candidato de 33 columnas de D2 §13.2 no es generable por ninguna configuración de Qualys.** Confirmado por conteo y por inspección de la consola: `33 = 28 − 2 + 7`, es decir, las 28 del perfil sin trending, **menos** `Result Errors` y `Result Debug`, **más** las siete de trending. Pero los siete campos de trending solo existen con `Include trending` activo, y con trending activo `Result Errors` y `Result Debug` **desaparecen**. Los dos conjuntos son **mutuamente excluyentes**: el descriptor es una unión conceptual de dos perfiles que la herramienta nunca produce juntos. Consecuencia medida: **ambos artifacts reales producen `UNSUPPORTED_SOURCE_CONTRACT` y abstención del lote completo** — el de 28 columnas por siete faltantes, el de 36 por tres sobrantes (`First/Last/Times Reopened`). **Ningún export real de Qualys es procesable hoy.** La firma exacta no discrimina entre un export incompleto y uno completo: rechaza los dos. Origen: `Include trending` está desmarcado por defecto en `Technical Report`, plantilla de sistema, y no existe casilla por columna en `Display → Detailed Results` | Inspecciones `2026-09-10-qualys-artifact-inspection/` y `2026-09-10-qualys-trending-inspection/`; artifacts `c21b7ebd…` y `c5428e1f…` |
| `QUALYS-002` | MAJOR | ABIERTO | Contrato universal / modelo de importación | **Los dos perfiles de exportación del mismo escaneo son consultas distintas, no el mismo conjunto con más columnas.** Sin trending: **992 registros, 506 QID**, `Type` = 602 `Practice` + 254 `Ig` + 136 `Vuln`. Con trending: **196 registros, 76 QID**, `Type` = 196 `Vuln`. **Refutada la hipótesis de pérdida de vulnerabilidades:** los 136 `Vuln` del escaneo están **íntegros** en el perfil con trending, que además aporta 60 claves de escaneos anteriores. Lo que se pierde son las 856 filas `Practice` e `Ig`. Sin trending Qualys responde «qué detectó este escaneo»; con trending, «cuál es el estado actual de vulnerabilidades confirmadas del host». **No existe un perfil que dé todos los hallazgos y el ancla temporal a la vez.** Requiere decisión normativa sobre el perfil canónico o sobre si el modelo de importación debe admitir más de uno | Inspección 2026-09-10 trending, `Q11`–`Q16`; comparación de claves `(IP, QID, Port, Protocol)` |
| `QUALYS-003` | OBSERVACIÓN | ABIERTO | Identidad de exposición | **Consecuencia real y medida de una decisión deliberada.** D3 §27.2 excluye `source_indicator` de `exposure_identity_v1`. En el artifact de 992 registros existen **cinco grupos** que difieren **únicamente** en la columna `SSL`; su identidad de exposición colapsa por diseño y las tuplas distintas bajan de **992 a 987**. No es un defecto: es el comportamiento que el contrato especifica. Se registra porque el artifact de 89 filas usado para diseñar el manifest **no contenía ningún caso así**, de modo que la decisión se tomó sin evidencia de su efecto. Material para revisar si el colapso es aceptable | Inspección 2026-09-10, `Q25` y `Q53`; recuento de claves únicas confirmado de forma independiente |
| `QUALYS-004` | — | **DESCARTADO** | Contrato universal / envelope | **Hallazgo descartado: su premisa es falsa.** La fila afirmaba que la columna `Type` de Qualys «no tiene destino en el envelope», sobre dos fundamentos —«ningún campo de D2 §21 los recibe» y «la escena congelada de D3 §30 no contiene `source_type`»—, **ambos refutados por medición directa sobre las fuentes normativas**: (1) D2 §21 incluye `source_type` entre las claves exactas del objeto `definition`; (2) D2 §13.3 mapea `Type` → `definition.source_type`; (3) D3 §30.2 contiene en **ambos** envelopes congelados `"source_type":{"state":"PRESENT","value":"Vulnerability"}`; (4) el expediente **sellado** `2026-09-10-qualys-trending-inspection/COLUMN-MAP-TRENDING.md` —la evidencia que esta misma fila invocaba— clasifica `Type` como `DESTINO_NORMATIVO_EXPLÍCITO`. **`Practice`, `Ig` y `Vuln` no se pierden en la ingesta: tienen receptor declarado.** **Origen del error: redacción del registro a partir de un resumen de sesión y no del informe sellado.** Ver el patrón correspondiente en §4. Lo que sí permanece abierto se registra en `GB-001` | Inspección `2026-09-10-greenbone-artifact-inspection/`, §4.0 y §4.0.1; cuatro citas literales verificadas |
| `QUALYS-005` | **MAJOR** | ABIERTO | Occurrence fingerprint / migración de perfil | **Cambiar de perfil de exportación duplica el historial de ocurrencias.** Medido: al pasar del perfil sin trending al de trending, **el 100 % de los registros `Vuln` reaparece como ocurrencia nueva**. Ninguna identidad de definición, activo ni exposición cambia —esas son estables entre perfiles— pero el `source_occurrence_fingerprint` sí, porque `last_seen_at` procede de fuentes distintas en cada perfil. Escenario real y no hipotético: es exactamente lo que ocurre cuando un cliente corrige su plantilla para incluir el ancla que el contrato exige. **Corregir la configuración según se le indique produce, hoy, duplicación de su historial** | Inspección 2026-09-10 trending, `Q36`, ambas direcciones |
| `QUALYS-006` | — | **CERRADO** | Occurrence fingerprint / ancla temporal | **El ancla temporal funciona: hecho positivo verificado.** `Last Detected` poblada en **196/196** registros, formato `MM/DD/YYYY HH:MM:SS` inequívoco —demostrado con ejemplos donde el primer componente supera 12 y no admite lectura `DD/MM`—. `First Detected` poblada en 196/196 y **siempre ≤ `Last Detected`**: cero inconsistencias cronológicas, luego no se dispara `SOURCE_TIMESTAMP_INCONSISTENT`. Los **ocho componentes** de `qualys_source_occurrence_fingerprint_v1` (D3 §27.1) son derivables de este artifact **sin inventar información**. Se registra cerrado porque la pregunta que motivó la inspección quedó respondida afirmativamente; su consecuencia operativa vive en `QUALYS-005` | Inspección 2026-09-10 trending, `Q1`–`Q10` |
| `GB-001` | OBSERVACIÓN | ABIERTO | Contrato universal / representación física de `0032` | **Ningún campo semántico del envelope tiene proyección tipada ni participa en identidad materializada.** Medido sobre D3 §5.1: `ingestion.staging_canonical_observations` no tiene columna para `source_type`, `title`, `source_description`, `source_category` ni `reported_severity`; todos viven dentro de `canonical_envelope_bytes`, cubiertos por `canonical_envelope_sha256`. Y ninguno participa en identidad: D3 §6.1 fija la rama con ID estable como `authority_key` + `normalized_source_definition_id`, **dos componentes**, y `0032` materializa basis `UNAVAILABLE` para la rama semántica. **Es el diseño de D3 §3.1, no un defecto.** Se registra porque es el único sentido en que la lectura estrecha de `QUALYS-004` era cierta — y en ese sentido no es un hallazgo sobre `Type`, sino sobre **todos** los campos semánticos por igual. Material para decidir si la consulta y el filtrado por campo semántico exigirán proyección tipada en una migración posterior **Precisión del propietario 2026-09-11: no se considera defecto demostrado.** Es una característica declarada del diseño de D3 §3.1 —el envelope es la representación autoritativa y las proyecciones tipadas son deliberadamente mínimas—, y se registra únicamente como material para una decisión futura sobre consulta y filtrado, no como algo a corregir | Inspección Greenbone 2026-09-10, §4.0.1 (b) y (c) |
| `GB-002` | **MAJOR** | **PARCHEADO** | Contrato universal / modelo de importación | **Un artifact puede declarar su propio alcance y el contrato no tiene dónde registrarlo.** Medido: el artifact real de Greenbone declara `result_count/full` = **2 127** frente a `filtered` = **216**, con filtro embebido `apply_overrides=0 levels=chml rows=1000 min_qod=70` — 1 911 resultados del escaneo no están en el fichero, y **el fichero lo dice de forma legible por máquina**. Ningún campo del envelope de D2 §21, del batch ni de `staging_issues` recibe ese dato, y ninguno de los 12 códigos de issue de D3 §12 lo cubre. **Precisión del propietario 2026-09-11:** el hallazgo es la **ausencia de un lugar donde registrar el alcance declarado**, no que un artifact filtrado sea una importación inválida. Una vista filtrada puede ser perfectamente legítima —un informe de severidad alta es un caso de uso normal—; lo que hoy no existe es la forma de que el sistema **sepa** que lo es. **La asimetría con Qualys es el hecho relevante para D4:** ninguno de sus dos exports declara nada, de modo que la bifurcación de `QUALYS-002` solo se descubrió comparando dos artifacts entre sí, mientras que en Greenbone un adapter puede detectarlo antes de procesar. Abre decisión normativa D7: si el contrato debe **registrar** el alcance declarado cuando la fuente lo ofrece, si debe **exigirlo**, y qué hacer cuando la fuente no permite determinarlo. **Consecuencia colateral: todas las cifras de la inspección de Greenbone son sobre una vista filtrada**, incluida la ausencia total de resultados `threat=Log` | Inspección Greenbone 2026-09-10, §1.1 y §7.1; artifact `22d7325b…2209cf` |
| `GB-003` | — | **GATE** | Occurrence fingerprint / identidad de ocurrencia | **Hecho positivo verificado, pero no cerrado: su propiedad decisiva está `DESCONOCIDA`.** Medido: `result/@id` presente y no vacío en **216/216**, 216 valores distintos, todos UUID v4, opaco y no derivable del contenido. `creation_time` en 216/216 con forma `YYYY-MM-DDTHH:MM:SSZ`, **zona explícita** —no `UNSPECIFIED` como Qualys—, 88 valores distintos, todos dentro de `[scan_start, scan_end]`. Los ocho componentes del fingerprint fallback de D3 §27.1 y los de la rama `STRONG_ID` de D2 §11.6 son derivables sin inventar información. **Corrección del propietario 2026-09-11:** esta fila se registró inicialmente como `CERRADO`, lo cual fue un error. La inspección solo confirmó que `result/@id` es **único dentro de un artifact**; su **estabilidad longitudinal es desconocida** y no puede llamarse identificador fuerte mientras lo sea. Un UUID aleatorio que cambiara al reexportar o al reescanear sería inutilizable como `source_occurrence_id` y **no reconstruible**. **Segunda reserva medida:** las tripletas `(host, port, nvt/@oid)` distintas son **208 para 216 resultados** —cuatro agrupan más de uno, una de ellas cinco—, de modo que un fingerprint que no las separe por el ancla las colapsaría; análogo estructural de `QUALYS-003`. **Criterio de avance:** obtener un segundo export del mismo escaneo y un export de un reescaneo del mismo objetivo, y comprobar si `result/@id` se conserva. Hasta entonces, ni `CERRADO` ni «identificador fuerte» | Inspección Greenbone 2026-09-10, §6, preguntas 27–36, con sus dos `DESCONOCIDO` |
| `GB-004` | **MAJOR** | **PARCHEADO** | Contrato universal / descriptor y firma de contrato fuente | **El mecanismo de firma exacta de D2 §13.2 no tiene forma aplicable a un artifact que no sea CSV.** Es una lista ordenada de columnas con encoding, delimitador, preámbulo y header exacto en un registro lógico concreto. Un artifact XML no tiene columnas, ni header, ni orden fijo de campos. Medido: el conjunto de elementos presentes **varía por resultado** —`nvt/refs` en 203/216, `detection` en 39/216, los otros 16 hijos en 216/216—, de modo que una firma exacta de elementos rechazaría 13 y 177 resultados respectivamente, o tendría que declarar campos opcionales, que es justo la flexibilidad que hoy se le niega a Qualys y que produjo `QUALYS-001`. Además, **dos campos de `integrity` que D2 §21 declara sin estado de presencia —luego obligatorios— no tienen origen inequívoco en XML**: `raw_record_sha256`, porque un `<result>` es un subárbol sin frontera de bytes normativa, e `integrity.locator`, cuyo único `kind` ejercitado en D3 §30.2 es `CSV_RECORD`. **Consecuencia para D1: el mínimo común de campos no falla por falta de datos —el envelope es construible desde ambas fuentes— sino por el mecanismo de reconocimiento del contrato fuente** | Inspección Greenbone 2026-09-10, `ENVELOPE-ORIGIN-MATRIX.md` §11.43 |
| `TENABLE-001` | **CRÍTICO** | ABIERTO | Occurrence fingerprint / ancla temporal | **El CSV Tenable inspeccionado no contiene ancla temporal de observación ni identificador de ocurrencia; sus 1 019 registros no son publicables.** Las únicas fechas son publicación y modificación del plugin, estables por `Plugin ID`, sin hora ni zona. Usar tiempo de importación distinguiría importaciones, no observaciones, y haría crecer un replay. D2 §22.10 fija `occurrence_strategy=NONE`: se conservan canonical rows `NOT_PROCESSABLE`, sin inventar tiempo. El hallazgo solo puede cerrarse con otro formato/perfil medido que aporte occurrence confiable, o declarando definitivamente este CSV como no publicable | Inspección sellada `2026-09-11-tenable-artifact-inspection/TENABLE-INSPECTION-REPORT.md` §8; SHA-256 `cda46aab…c6c` |
| `TENABLE-002` | **MAJOR** | **GATE** | Identidad / cardinalidad | **Tenable desnormaliza CVE y evidencia por fila: 1 019 registros producen 544 tuplas `(host, Plugin ID, puerto, protocolo)`; 475 filas colapsan.** En 124 grupos múltiples, 98 difieren solo en CVE, 23 solo en `Plugin Output`, 3 en ambos y ninguno en nada más; el máximo es 46 CVE para una tupla. CVE y evidencia permanecen fuera de identidad. D2 §22.10 y D3 §33.6 conservan 1:1 las rows y difieren cualquier relación muchos-a-uno hasta medir una fuente publicable y cerrar preimagen, membresía, roots, lifecycle, concurrencia y downgrade | Inspección Tenable §6.3 |
| `TENABLE-003` | **MAJOR** | **PARCHEADO** | Contrato universal / reconocimiento y encoding | **La firma exacta falla también en CSV.** El artifact Tenable tiene tres secuencias UTF-8 truncadas y 44 code points no ASCII correctos; UTF-8 estricto rechaza todo y fallback global cp1252 corrompe texto válido. Además, el preámbulo medido es 0 frente a 7 y 10 en los dos Qualys. D2 §§22.4–22.6 sustituye la firma única por reconocimiento determinista required/optional/forbidden, raw bytes y decodificación por campo con `INVALID`. Pendiente de reauditoría y de implementación; no está cerrado | Inspección Tenable §§2.2 y 12.2 |
| `TENABLE-004` | **MAJOR** | **PARCHEADO** | Contrato universal / núcleo común | **No existe un mínimo universal de columnas ni de un único tipo de asset.** Tenable no aporta occurrence ni IP; Qualys y Greenbone no aportan el FQDN que sí trae Tenable; `source_type` es particionante, constante o ausente según la fuente. D2 §§22.2, 22.8 y 22.10 reemplaza el mínimo físico por capacidades condicionales y estrategias alternativas, manteniendo Definition, selector de activo y processability como núcleo. Pendiente de reauditoría e implementación | Inspección Tenable §12.3 y `THREE-SCANNER-COMPARISON.md` |
| `TENABLE-005` | **MAJOR** | **PARCHEADO** | Exposición / semántica de ausencia | **`Port = 0` es un centinela, no un puerto.** Aparece en 758/1 019 registros; 282 plugins usan siempre cero, 71 siempre puerto real y ninguno ambos. Cero de 758 outputs con cero menciona puerto; 57/261 con puerto real lo mencionan y coinciden sin discrepancias. D2 §22.9 y D3 §33.8 fijan para este contrato `0 → NOT_APPLICABLE`, conservando protocolo. Pendiente de golden vectors, adapter y reauditoría; no está cerrado | Inspección Tenable §7 |
| `AUD-MS-001` | **CRÍTICO** | **CERRADO** | D2 / integridad raw | Había dos definiciones incompatibles de `raw_record_sha256`. D2 0.6 fija una sola regla futura sobre el slice original y limita el legado a `0032`; cierre confirmado externamente | Reauditoría sustantiva independiente 2026-09-12, `/home/dfierro/audits/tivm-core-v2/external-multiscanner-document-reaudit-20260912/tivm-multiscanner-document-reaudit-substantive-20260912.md`, SHA-256 `2f2612c97cd93a5477d4e478b2de06229983e37b97a3bafdde97efa2611cbdc0`, §6.1 |
| `AUD-MS-002` | **CRÍTICO** | **CERRADO** | D2/D3 / occurrence | Claude confirmó la separación entre versiones técnicas y semántica de occurrence, la invariancia ante cambios técnicos compatibles, la transición explícita mediante `occurrence_semantics_version`, el congelamiento inequívoco de las fórmulas `0032/V1`, la coherencia entre D3 §§21 y 33.2 y la reproducción independiente de las preimágenes V2 | Reauditoría final independiente de Claude, 2026-09-16, `/home/dfierro/audits/tivm-core-v2/external-multiscanner-final-document-reaudit-20260916/claude-final-multiscanner-document-reaudit-20260916.md`, SHA-256 `bcdeaffdb626bf2c6ff29838e9ee74db1c5e86142faa98d985d8fb3f7ea6b5dd`, §5 |
| `AUD-MS-003` | **MAJOR** | **CERRADO** | Registro de hallazgos | Claude confirmó que `CORPUS-002`, `CORPUS-006` y `CORPUS-007` tienen estado actual `CERRADO`; los estados anteriores permanecen en cortes históricos marcados `CORTE HISTÓRICO SUPERADO` y no queda una frase no calificada que los presente como abiertos actualmente | Reauditoría final independiente de Claude, 2026-09-16, `/home/dfierro/audits/tivm-core-v2/external-multiscanner-final-document-reaudit-20260916/claude-final-multiscanner-document-reaudit-20260916.md`, SHA-256 `bcdeaffdb626bf2c6ff29838e9ee74db1c5e86142faa98d985d8fb3f7ea6b5dd`, §6 |
| `AUD-MS-004` | **MAJOR** | **CERRADO** | Registro de hallazgos / IDs | Los legacy IDs `B-1`, `M-1` y `D-7` permanecen preservados y la referencia universal usa seis aliases cualificados; cierre confirmado externamente | Reauditoría sustantiva independiente 2026-09-12, `/home/dfierro/audits/tivm-core-v2/external-multiscanner-document-reaudit-20260912/tivm-multiscanner-document-reaudit-substantive-20260912.md`, SHA-256 `2f2612c97cd93a5477d4e478b2de06229983e37b97a3bafdde97efa2611cbdc0`, §6.4 |
| `AUD-MS-005` | **MAJOR** | **CERRADO** | D2/D3/D4 / Qualys | D2 §14.1 elimina la última reserva sobre el descriptor imposible: es una reconstrucción histórica no implementable, no constituye manifest cerrado, válido u operativo, no puede crearse, sembrarse, registrarse, activarse, vincularse ni usarse para publicación, no completa `0032`, no recibe binding y no revive mediante un adapter futuro. D2 y D3 son coherentes; cada perfil Qualys real requiere contrato separado. El cierre es exclusivamente documental y no aprueba implementación | Reauditoría externa final reducida de Claude, 2026-09-16, `/home/dfierro/audits/tivm-core-v2/external-multiscanner-final-document-reaudit-20260916/claude-aud-ms-005-final-reaudit-20260916.md`, SHA-256 `efef1c04a2fa142466337cf6c6f808f756acadf6160a78d16275acfe9716b48d`, veredicto `AUD-MS-005 FINAL RE-AUDIT PASSED`, §§1, 3, 4, 6, 7 y 10 |
| `AUD-MS-006` | **MAJOR** | **CERRADO** | D2/D3 / Qualys sin trending | El perfil sin trending fija `occurrence_strategy=NONE`, no usa `Launch Date` ni fecha de reporte y no publica sus 992 rows; cierre confirmado externamente | Reauditoría sustantiva independiente 2026-09-12, `/home/dfierro/audits/tivm-core-v2/external-multiscanner-document-reaudit-20260912/tivm-multiscanner-document-reaudit-substantive-20260912.md`, SHA-256 `2f2612c97cd93a5477d4e478b2de06229983e37b97a3bafdde97efa2611cbdc0`, §6.6 |
| `AUD-MS-007` | MINOR | **CERRADO** | `tools/` / evidencia histórica | El árbol untracked queda fuera de Git y se clasifica como evidencia histórica de `0032`, no como prueba multiescáner actual; cierre confirmado externamente | Reauditoría sustantiva independiente 2026-09-12, `/home/dfierro/audits/tivm-core-v2/external-multiscanner-document-reaudit-20260912/tivm-multiscanner-document-reaudit-substantive-20260912.md`, SHA-256 `2f2612c97cd93a5477d4e478b2de06229983e37b97a3bafdde97efa2611cbdc0`, §6.7 |
| `TIMESTAMP-CALENDAR-001` | — | PARKED | Corpus V2 / D2 | Python acepta `2026-02-30T23:59:58` como `PRESENT`. D2 §20.3 define solo el patrón léxico; §5 y §13.3 sugieren validez calendárica. Dos lecturas conformes | `phase_a/evidence/timestamp-calendar-001.json`; `tools/tivm_conformance_corpus_v2/FINAL-REPORT.md` §14.1. **Límite de esa evidencia:** ver `CORPUS-003` — la búsqueda negativa del vector homónimo registra el mismo resultado aunque no haya leído D2 ni D3 |
| `4EA-005` | MINOR | ABIERTO | Publicación OpenVAS / concurrencia | Deadlock entre publicaciones concurrentes de archivos distintos que crean definiciones nuevas. No corrompe datos: la publicación afectada falla con `409`. Severidad original en 4E-A: LOW. **Diferido a dev** por decisión del propietario, fuera del alcance de 4E-P2 | Auditoría 4E-A |
| `4EA-006` | MINOR | ABIERTO | Arquitectura / routers | SQL directo en routers: **16 violaciones** del guardrail «routers sin SQL directo». 4E-P2 no las aumentó: 16 antes y 16 después. Severidad original en 4E-A: LOW. **Diferido a dev** | Auditoría 4E-A; informe 4E-P2 |
| `4E-DEV-001` | MINOR | ABIERTO | Publicación OpenVAS | Un Result ID que **pierde** un CVE entre importaciones rechaza el archivo completo con `409 OPENVAS_PUBLICATION_FAILED`. Es el caso inverso de `4EA-004` y quedó fuera de la decisión cerrada. **Verificado fail-closed limpio:** nunca `503`, recuentos y digest de 81 tablas idénticos, sin escritura parcial. Falta decidir su semántica. Severidad asignada por el propietario del registro | Informe 4E-P2, pendientes; verificación 4E-P2, punto C |
| `4E-DEV-002` | OBSERVACIÓN | ABIERTO | Timestamps | Posible desfase entre el reloj de Python y el de PostgreSQL | Auditoría 4E-A, observación diferida |
| `4E-DEV-003` | OBSERVACIÓN | ABIERTO | Storage | Posible archivo huérfano en storage si el almacenamiento termina y el commit posterior falla | Auditoría 4E-A, observación diferida |
| `4E-DEV-004` | OBSERVACIÓN | ABIERTO | Datos de prueba | IP sintética preexistente en los datos de prueba que coincide con una IP del artifact | Auditoría 4E-A, observación diferida |
| `4E-DEV-005` | OBSERVACIÓN | ABIERTO | Pruebas / autenticación | `test_auth_session_catalog_security` contiene una aserción ambigua: agrupa dos sobrecargas de `touch_auth_session` solo por nombre. Falla en el orden de la suite completa **tanto en `HEAD` como con el parche**, con los mismos identificadores; los permisos son idénticos en ambas bases. No es regresión de 4E-P2 | Verificación 4E-P2, punto A |
| `4E-DEV-006` | OBSERVACIÓN | ABIERTO | Pruebas / ingesta JSON | Un test HTTP de ingesta JSON espera un estado anterior del flujo | Verificación 4E-P2 |

### `D-8` — cierre técnico controlado de compatibilidad

**Política adoptada.** TIVM usa modo no preparado. `/health` conserva liveness y
responde 200. En cada arranque se ejecuta un probe de metadatos de solo lectura; cada
`/ready` fuerza un probe nuevo. El último resultado queda cacheado para que las rutas de
negocio no ejecuten reflexión en cada petición. Solo `/health` y `/ready` integran la
allowlist durante una incompatibilidad; autenticación, rutas tenant, negocio, OpenAPI y
documentación quedan bloqueadas antes de ejecutar dependencias o consultas del dominio.
Una recuperación de PostgreSQL o una transición de incompatible a compatible exige un
nuevo probe mediante `/ready` o un nuevo arranque; el valor cacheado por sí solo nunca
habilita el servicio.

El probe usa únicamente `information_schema.columns` y `pg_catalog`, con relaciones
completamente cualificadas, parámetros enlazados, transacción `READ ONLY`,
`statement_timeout = 2s` y `lock_timeout = 1s`. Distingue
`DATABASE_UNAVAILABLE`, `SCHEMA_METADATA_UNAVAILABLE` —incluidos timeout y permisos—,
`SCHEMA_CONTRACT_INCOMPATIBLE` y `COMPATIBLE`. Sus respuestas contienen solo códigos
estables, el identificador del contrato y nombres contractuales conocidos; no incluyen
DSN, credenciales ni trazas.

**Alcance físico.** Ambos contratos cubren todos los campos mapeados de las entidades
que alimentan Accionables, Informativos, Cuarentena y Activos:
`finding.findings`, `finding.finding_references`, `detection.observations`,
`asset.assets`, `asset.asset_identifiers`, `source.source_instances`,
`source.source_systems`, `ingestion.import_batches`,
`ingestion.ingestion_artifacts` e `ingestion.staging_records`. El contrato `0032`
requiere 240 columnas mapeadas y `ingestion.technical_snapshots_v2`. El contrato `0029`
requiere sus 211 columnas mapeadas y rechaza 29 columnas marcadoras posteriores, además
de `source.intelligence_source_configs`, `iam.principal_platform_capabilities` e
`ingestion.technical_snapshots_v2`. Las pruebas anclan schema, tabla, columna, tipo y
nullabilidad de modelos y marcadores críticos mediante manifests programáticos; fallan
ante drift no acompañado por revisión explícita del contrato.

**Separación de Alembic.** El backend no consulta `public.alembic_version`, no recibe
credenciales migradoras y no afirma conocer la revisión Alembic. Antes de activar una
línea, un operador o migrator autorizado debe comparar en una transacción de solo lectura
la revisión exacta esperada con la observada y bloquear la activación si difieren. Este
preflight y el contrato runtime son controles complementarios y no equivalentes. El
2026-09-17T02:28:42Z se observaron estos resultados:

| Línea | Commit | Alembic esperado | Alembic observado | Resultado |
| --- | --- | --- | --- | --- |
| `main` | `4b791803caaa9615fb4c87961e0a3ca67880fba4` | `20260829_0032` | `20260824_0029` | `BLOCK` |
| `stabilize/0029-operational-baseline` | `954fc1a6b9826e54c753c10850823bfa7c5c9e96` | `20260824_0029` | `20260824_0029` | `PASS` |

**Implementación y pruebas.** `main` contiene los commits `2268afc`, `34636e0` y
`4b79180`; la línea 0029 deriva exactamente de `689c4acb8fdb9e80b7def087e1e1d877a4f124fb`
y contiene `c88a570`, `ab70a38` y `954fc1a`. En `main`, 28 pruebas enfocadas pasaron;
en la línea 0029, 54 pruebas enfocadas pasaron. Ruff check y format check pasaron sobre
los archivos modificados. Las pruebas cubren contrato compatible, tabla y columna
ausentes, tipo y nullabilidad incompatibles, marcador prohibido, metadatos invisibles,
timeout, permiso denegado, base no disponible, saneamiento, probe de arranque,
revalidación de readiness, liveness, guard previo al handler, ausencia de bypass en
routers representativos y ausencia de acceso a `public.alembic_version`.

Contra PostgreSQL real `0029`, `main` devolvió `/health=200`, `/ready=503` con
`TIVM_SCHEMA_CONTRACT_0032_V1 = SCHEMA_CONTRACT_INCOMPATIBLE` y 30 diferencias
sanitizadas —29 columnas y una tabla ausentes—. `/auth/me`, Findings y `/api/docs`
devolvieron el mismo 503 antes de ejecutar negocio. La línea 0029 devolvió
`TIVM_SCHEMA_CONTRACT_0029_V1 = COMPATIBLE`, `/health=200`, `/ready=200` y
`/auth/me=401` sin sesión. Este resultado confirma y conserva la evidencia histórica
`0029_COMPATIBLE_BACKEND_CONFIRMED`.

**Regresión read-only y validación manual.** Las consultas de servicios se ejecutaron
con el rol real de aplicación, RLS tenant, `BEGIN READ ONLY`, timeout y rollback. Tenable
Final produjo 596 accionables, primera y segunda página de 50 con
`sort=last_observed_desc`, 291 informativos, 0 en cuarentena y 3 activos. Greenbone Final
produjo 194 accionables, primera y segunda página de 50, 0 informativos, 0 en cuarentena
y 2 activos. También completaron identificadores, métricas, referencias, fuentes,
exposiciones, plugins y serialización, sin HTTP 503. El usuario confirmó visualmente el
2026-09-16 los ocho resultados en Accionables, Informativos, Cuarentena y Activos para
ambos tenants.

**Proceso observado.** Durante la validación, el backend temporal ejecutó el commit
`954fc1a` en `127.0.0.1:8100`, PID `111794`, con CWD
`/home/dfierro/projects/tivm-core-v2-worktrees/0029-operational`, mediante el entorno
virtual existente y el comando reproducible
`/home/dfierro/projects/tivm-core-v2/.venv/bin/python -m uvicorn tivm_d8_readonly_app:app --app-dir /tmp --host 127.0.0.1 --port 8100`.
El launcher privado `/tmp/tivm_d8_readonly_app.py`, SHA-256
`c967f2c6f737e08c1b14474a5355ec947f29dbea81eaf0789cabacf221fb166f`, sustituye solo
el touch deslizante de sesión por un no-op para que la validación GET no escriba en
PostgreSQL. El log privado `/tmp/tivm-d8-0029-readonly-8100.log` quedó en modo 600,
sin errores ni HTTP 503. El frontend respondió 200 en 5174. Esta es una validación
temporal dependiente de la sesión interactiva; no se declara un servicio persistente ni
se crea un mecanismo de despliegue.

**Rollback reproducible.** Detener únicamente el PID del backend temporal; desde el
worktree 0029 limpio, cargar la configuración por el mecanismo normal sin mostrarla y
arrancar `tivm_core.main:app` con el mismo entorno virtual, host y puerto. Después se
verifican `/health=200`, `/ready=200`, `/auth/me=401` sin sesión y el frontend 5174.
La copia privada `/tmp/tivm-core-v2-0029.iQQK15` y los logs se conservan. No se ejecutó
el rollback porque la validación pasó.

El cierre de `D-8` no cierra la validación operativa Tenable, no aprueba ni aplica
`0032`, no declara producción lista y no inicia la prueba vertical. Quedan como
operaciones controladas independientes: revisar y hacer push de los commits locales,
retirar la instancia temporal, autorizar la limpieza de copias y logs, y decidir la
disposición final de `tools/`.

### `CORPUS-009` — perímetro exacto del control diferencial

La reauditoría independiente del 2026-09-09 refutó el criterio congelado. Este es el
límite conocido, escrito para que nadie vuelva a suponerlo completo.

**Causa estructural.** `verify_differential()` parte de `dict(os.environ)` y sobrescribe
**únicamente** `TMPDIR`, `TMP` y `TEMP`. Por construcción varía tres ejes y deja idénticos
todos los demás:

| Eje | ¿Varía entre A y B? | ¿Protegido? |
|---|---|---|
| Raíz de ejecución | Sí | **Sí** |
| `TMPDIR` / `TMP` / `TEMP` | Sí | **Sí** |
| `cwd` | Sí | **Sí** |
| Usuario | No | **No** |
| Host | No | **No** |
| `HOME` | No | **No** |
| Locale | No | **No** |
| Zona horaria | No | **No** |

**Prueba que lo demuestra.** Dos inyecciones sobre copia temporal, ninguna con forma de
ruta absoluta:

| Caso | Gramatical | Diferencial | Sello |
|---|---|---|---|
| `tmpz5w3y7y0/x` — segmento temporal aleatorio en ruta relativa | acepta | **rechaza**, `rc=2` | no emitido |
| `probe generated by user dfierro on host AcerTravelmateX` | acepta | **acepta**, `rc=0` | **emitido, 41 líneas** |

El sello emitido contiene `10d1e566…  corpus/schema.json`: el hash del archivo que lleva
dentro el nombre de usuario y de host. **Una cadena dependiente del entorno alcanzó un
artefacto sellado.**

**Los tres hallazgos, todos bajo este ID:**

1. **Ejes no variados.** Usuario, host, `HOME`, locale y zona horaria son idénticos en A y
   B, de modo que cualquier dependencia de esos valores pasa ambos controles.
2. **Productor nuevo.** Queda cubierto por el control gramatical vía `os.walk`, pero **no**
   por el diferencial: `_run_producers` ejecuta tres runners codificados a mano. El mismo
   valor aleatorio que el diferencial rechaza cuando lo escribe `run_corpus.py` es aceptado
   y sellado cuando lo escribe un productor nuevo.
3. **Comparación degradada.** Cuatro de los diez JSON —`corpus/manifest.json`,
   `results/conformance.json`, `results/corpus-result.json` y `results/portability.json`—
   se comparan en una forma que **nunca se sella**, porque las copias del diferencial viven
   siempre fuera del checkout. Sus bytes sellados no se comparan nunca entre dos entornos.

**Prueba vacua asociada.** `test_user_or_host_name_requires_differential_control` **no
ejecuta ningún productor**: escribe a mano dos valores ya distintos y comprueba que el
comparador los distingue. Demostraba que el comparador compara, no que el control detecte.
Séptima instancia del patrón de §4.

**Criterio de cierre del `PARKED`.** Cualquiera de estas dos vías, no ambas:

* hacer que las dos ejecuciones difieran también en usuario, host, `HOME`, locale y zona
  horaria, y derivar la lista de productores del inventario en vez de codificarla; o
* declarar formalmente qué clase de dependencias queda fuera del control, con su
  justificación, y aceptar el perímetro como límite conocido.

**Lo que este límite no afecta.** El defecto vive en el instrumento de medida, no en el
producto: no toca `20260829_0032`, ni los 34 valores normativos, ni el fundamento
congelado, ni ningún dato de cliente. Su consecuencia es que el digest del corpus puede
diferir entre máquinas con distinto usuario o host.

### Parche dirigido de `CORPUS-002` — aplicado, pendiente de verificación

> **CORTE HISTÓRICO SUPERADO (2026-09-07).** Esta subsección conserva lo que se
> sabía al aplicar el parche; no expresa el estado vigente. La reauditoría
> independiente posterior cerró `CORPUS-002`, `CORPUS-006` y `CORPUS-007`. El
> estado autoritativo actual está en la tabla de §1 y el cierre en §7.11.

Aplicado el 2026-09-07 por disposición del propietario del registro. **`CORPUS-002` no pasa
a `CERRADO` con esta entrada**: quien parchea no cierra.

Corrección declarada por el implementador:

* se elimina la denylist; la decisión sobre qué es una ruta pasa **del consumidor al
  productor**, mediante `framework.PathField` con esquema cerrado;
* dos controles separados: gramática léxica portable (`corpus/portable_path.py`, 15 reglas
  en orden fijo con código estable, sin consultar sistema de archivos, entorno, locale ni
  SO) y contención contra una raíz autorizada resuelta una sola vez;
* corpus de 291 → **293 vectores** (`DET-011` gramática table-driven de 50 clases, `DET-012`
  contención y symlink); sello de 38 → **39 entradas**, `39/39 OK`;
* los 15 bypasses rechazados 15/15 (13 léxicos, 2 por contención); `/tmp` y `/dev/shm` con el
  mismo código y el mismo puntero; los 291 casos anteriores byte a byte idénticos;
* búsqueda de clase declarada: cuatro sitios afectados y corregidos, nueve legítimos no
  serializados, tres fuera de alcance.

**Estado en este corte histórico:** `PARCHEADO`. La verificación independiente estaba encargada y no ejecutada.
Hasta que un auditor que no haya implementado el parche confirme su criterio, `CORPUS-002`
no puede moverse a §3 ni declararse sellada la Fase A.

**Desviaciones declaradas por el propio implementador**, ambas registradas para que el
auditor las separe del hallazgo: ejecutó `git add -An tools/` —dry-run, índice no alterado,
staging verificado vacío después—, innecesario y en el límite de la prohibición literal; y
`ruff format --check` marca 17 archivos, condición **heredada** comprobada sobre la copia
prepatch, no introducida por el parche.

**`MAJOR-1`, `MAJOR-2`, `MINOR-1` y `MINOR-2` ya no figuran aquí.** Los cuatro pasaron a
`CERRADO` en §3.4 con la reauditoría posparche `Pegado text(20260902-152755).txt`
(`1eba416c…a1803c`), veredicto `VERIFIER APTO PARA CONGELACIÓN`. `MINOR-1` cierra con
residuo declarado, registrado arriba como `NOTE-1`.

**Lecturas alternativas de `TIMESTAMP-CALENDAR-001`** (requisito de `PARKED`):

* **Lectura A — solo léxica.** D2 §20.3 define `source_timestamp` por su patrón; una fecha
  con patrón válido es conforme aunque no exista en el calendario. La implementación Python
  es correcta y no hay defecto.
* **Lectura B — calendárica.** D2 §5 y §13.3 tratan el timestamp como instante ordenable y
  comparable, lo que presupone existencia calendárica. `2026-02-30` sería
  `REQUIRED_FIELD_INVALID`.

Ambas son conformes con el texto congelado. La decisión es normativa y corresponde a D2, no
a la implementación. No se actúa hasta que D2 resuelva.

---

## 2. Gates — diferidos con criterio de avance

| ID | Componente | Qué difiere | Criterio de avance | Bloquea 1.er binding |
|---|---|---|---|---|
| `M-17` | Migración `0032` | División de la migración en revisiones separadas | D3 §29: medir locks y duración del recambio de índices de `asset_identifiers`, y el efecto del ledger sobre el downgrade. «Cantidad de líneas/tablas no es criterio y no se reservan números de revisiones». Decidir por beneficio demostrado | No (se cruza con `GATE-D3-29-06`) |
| `REAUDIT-002` | Snapshot V2 | `parser_descriptor_sha256` y `normalizer_manifest_sha256` reciben valores sin la semántica declarada. `NULL` no es compatible: ambas son `NOT NULL` | D3 debe definir una fuente autoritativa inequívoca o redefinir formalmente las columnas. Solo entonces se autoriza cambio de schema | Sí |
| `REAUDIT-003` | Orden de colecciones | Tres criterios de orden conviviendo; sin contraejemplo dentro del dominio contractual actual | Property-based testing obligatorio antes de ampliar allowlists, namespaces, tipos de selector o alfabetos | Sí (se cruza con `GATE-D3-29-03`) |
| `GATE-PG-FASE-B` | Corpus V2 | La Fase A no alcanza PostgreSQL. `REAUDIT-001`, `REPATCH-001` y `D-1`–`D-5` fueron exclusivos de SQL | Reejecutar el corpus completo contra PostgreSQL disposable con comparación oracle↔Python↔PostgreSQL | Sí |
| `GATE-4F` | Importaciones OpenVAS | La vertical está validada con **un solo escaneo real** y replays del mismo artifact. No se ha probado el comportamiento longitudinal con un segundo escaneo distinto | Importar un segundo escaneo real sobre los mismos hosts, con IP fijas salvo un host que cambie de IP a propósito, y demostrar `NEW`, `REOBSERVED` y `DUPLICATE` con datos reales. `EVIDENCE_VARIANT` queda cubierto por las pruebas de 4E-P2 y solo se exige con datos reales si aparece de forma natural | No para demostración; **sí antes de uso productivo** |
| `GATE-ASSET-RECONCILIATION` | Identidad de activos | La identidad OpenVAS es contextual por IP en todas las capas desde `0034`. En redes con DHCP, la misma máquina con otra IP produce Assets distintos, hallazgos `NEW` duplicados y hallazgos del activo anterior que no se cierran, porque la ausencia no prueba remediación | Módulo de reconciliación en v2: un activo lógico que agrupe activos contextuales por reglas explícitas y auditables o por confirmación del operador. **El hostname nunca como identidad automática.** Con el CSV actual —solo IP y hostname— la primera versión solo puede ser por confirmación del operador | **Sí antes de uso productivo con estaciones DHCP** |

### 2.1 Los diez gates de D3 §29

Fuente: `docs/design/universal-ingestion-physical-design.md` §29, tabla
«Antes del primer binding productivo son obligatorios».
D3 los encabeza con: «**Antes del primer binding productivo son obligatorios**». Los diez
bloquean el primer binding productivo. Criterio de avance transcrito literalmente.

| ID | Gate (nombre D3) | Qué difiere (evidencia requerida, D3) | Criterio de avance literal (D3 §29) | Bloquea 1.er binding |
|---|---|---|---|---|
| `GATE-D3-29-01` | Verificador offline | «herramienta independiente que rederive envelope, identities, members, headers, roots y Snapshot» | «100 % de golden/corpus coincide byte a byte» | Sí |
| `GATE-D3-29-02` | Corpus multi-scanner | «muestras privadas anonimizadas Qualys, Tenable y Greenbone/OpenVAS» | «manifests revisados sin fuga tenant ni mapping aproximado» | Sí |
| `GATE-D3-29-03` | Property-based canonicalization | «Unicode, claves, estados, sets, límites y rechazo inválido» | «cero variante semántica con bytes distintos aceptada» | Sí |
| `GATE-D3-29-04` | Paridad ORM/DDL | «comparación explícita de `pg_get_constraintdef` y metadata para cada constraint nuevo; `alembic check` no basta para expresiones CHECK» | «cero diferencia literal/normalizada no justificada» | Sí |
| `GATE-D3-29-05` | Rendimiento | «presupuesto publicado para parse/canonicalización/finalización» | «p95 y memoria dentro del presupuesto aprobado» | Sí |
| `GATE-D3-29-06` | Locks legacy | «medición con volumen representativo de `asset_identifiers` y batches» | «ventana/rollback aceptados; decisión documentada sobre división» | Sí |
| `GATE-D3-29-07` | Retención | «política para artifacts, evidencia, members, receipts y events» | «owner, plazos y legal hold aprobados» | Sí |
| `GATE-D3-29-08` | Métricas tenant | «conteos/latencia/issues sin telemetría cross-tenant» | «aislamiento y cardinalidad validados» | Sí |
| `GATE-D3-29-09` | Runbook de issues | «owner, severidad, triage, retry y escalamiento» | «simulacro completo sin pérdida de fila» | Sí |
| `GATE-D3-29-10` | Cadena de custodia externa | «decisión explícita sobre firma/KMS/HSM y paquete exportable» | «aceptar riesgo TCB o aprobar mecanismo externo antes de afirmarlo» | Sí |

**Cruces registrados, sin fusionar filas:** `GATE-D3-29-04` con el punto de contraste `1.9`
(«Drift ORM/migración», D3 §31.2) y con `F-9`; `GATE-D3-29-06` con `M-17`;
`GATE-D3-29-03` con `REAUDIT-003`; `GATE-D3-29-01` con `GATE-PG-FASE-B`.

### 2.2 `F-1` … `F-9` — defectos físicos diferidos (D3 §31.3)

D3 §31.3 encabeza la tabla con: «Estos renglones **no declaran reparado el código**. La
disposición documental fija la especificación; toda corrección física queda **DIFERIDA CON
GATE EXPLÍCITO** hasta una tarea autorizada posterior y nueva auditoría.»

La columna «Posible solapamiento» es una **inferencia de área, no evidencia**. Ningún informe
del expediente cierra un `F-n` por identificador. Ninguno pasa a `CERRADO` por solapamiento.

| ID | Estado | Defecto reproducido (D3 §31.3) | Criterio de avance | Posible solapamiento `IMP-*` | Verificado |
|---|---|---|---|---|---|
| `F-1` | GATE | Envelope parcial | `D3 §31.3 — DIFERIDA CON GATE EXPLÍCITO`; «implementar D2 §21 y vector §30.1/30.2» | `IMP-002` | **No** |
| `F-2` | GATE | Bytes no canónicos aceptados | `D3 §31.3 — DIFERIDA CON GATE EXPLÍCITO`; «criterio `NONCANONICAL...=False` de §26.1» | `IMP-001` | **No** |
| `F-3` | GATE | Headers divergentes | `D3 §31.3 — DIFERIDA CON GATE EXPLÍCITO`; «cuatro hashes integrales de §30.8 byte a byte» | `IMP-005` | **No** |
| `F-4` | GATE | `NOT_PROCESSABLE` rechazado | `D3 §31.3 — DIFERIDA CON GATE EXPLÍCITO`; «caso 89=89 de §26.2» | `IMP-002`, `IMP-010` | **No** |
| `F-5` | GATE | Snapshot desde `VALIDATING` | `D3 §31.3 — DIFERIDA CON GATE EXPLÍCITO`; «cero filas del criterio §26.3» | `IMP-008`, `IMP-009` | **No** |
| `F-6` | GATE | Fingerprint `abab...` del caller | `D3 §31.3 — DIFERIDA CON GATE EXPLÍCITO`; «firma sin parámetro y fórmula §27.4» | `IMP-006` | **No** |
| `F-7` | GATE | bool/int/string y normalizer 999 | `D3 §31.3 — DIFERIDA CON GATE EXPLÍCITO`; «negativos estrictos §26.1» | `IMP-001`, `IMP-012` | **No** |
| `F-8` | GATE | CVE desordenados aceptados | `D3 §31.3 — DIFERIDA CON GATE EXPLÍCITO`; «orden por bytes y rechazo/normalización contractual» | `IMP-001` | **No** |
| `F-9` | GATE | Drift ORM/DDL | `D3 §31.3 — DIFERIDA CON GATE EXPLÍCITO`; «gate de catálogo §29» | ninguno; el gate vivo es `GATE-D3-29-04` | **No** |

Confirmaciones de que siguieron diferidos a lo largo del expediente:
`reauditoria-final-congelacion-0032.md:493,522`; `segunda-reauditoria-cierre-0032.md:437,476`;
`reauditoria-externa-parche-0032.md:224`; `Pegado text(20260902-122640).txt:308`
(«F‑1 a F‑9 siguen pendientes»); `Pegado text(20260902-022939).txt:30`.

---

## 3. Cerrados — histórico por familia

El detalle está en los informes sellados. Aquí solo la contabilidad y el puntero.

### 3.1 Revisión documental

| Familia | Total | Estado | Informe |
|---|---:|---|---|
| `C-1` … `C-3` | 3 | CERRADOS | `revision-arquitectonica-0032.md`, cierre en `reauditoria-final-congelacion-0032.md` |
| `A-1` … `A-8` | 8 | CERRADOS | Ídem |
| `M-1` … `M-16` | 16 | CERRADOS | Ídem |
| `M-17` | 1 | GATE | Ver §2 |
| `B-1` … `B-9` | 9 | CERRADOS | Ídem |
| Contraste `1.1` … `1.10` | 10 | CERRADOS | `contraste-diseno-vs-auditoria-0032.md` |
| `N-1` … `N-10` | 10 | CERRADOS | `reauditoria-externa-parche-0032.md` |
| `R-1`, `R-2`, `R-3` | 3 | CERRADOS | `segunda-reauditoria-cierre-0032.md` |
| | **60** | | |

Contabilidad verificada fila a fila contra `docs/design/universal-ingestion-physical-design.md`
§31.1 (C/A/M/B), §31.2 (contraste), §31.5 (N) y §31.6 (R). D3 §31.5 y §31.6 llaman «los 47
hallazgos anteriores» a `C`+`A`+`M`+`B`+contraste = 3+8+17+9+10 = 47; con `N-1`…`N-10` y
`R-1`…`R-3` suman 60. **Los totales cuadran; no se ha cambiado ninguna cifra.**

Veredicto final documental: **`DISEÑO APTO PARA CONGELACIÓN`**, con los 34 valores
normativos reproducidos de forma independiente.

#### 3.1.1 `NP-1` … `NP-13` — alias explícitos (D3 §31.4)

D3 §31.4 los introduce con: «Se mantienen explícitos aunque **dupliquen IDs anteriores**.»
No son hallazgos independientes: cada uno es el mismo defecto que su principal, conservado
bajo un identificador propio. **No alteran el total de 60** — D3 §31.5 dice expresamente que
«no se altera la contabilidad ni la disposición de los 47 hallazgos anteriores».

| Alias | Principal | Hallazgo original (D3 §31.4) | Estado |
|---|---|---|---|
| `NP-1` | `A-1` | Límites contradictorios | CERRADO con `A-1` |
| `NP-2` | `A-2` | Timestamp local publicado | CERRADO con `A-2` |
| `NP-3` | `A-3` | Issues fuera de barrera | CERRADO con `A-3` |
| `NP-4` | `A-4` | `EMPTY`/`ABSENT` fragmenta exposición | CERRADO con `A-4`. Fue `PARCIAL` en `reauditoria-externa-parche-0032.md:218,227`; cerró con el token `0x06` de D3 §25.6.2 (`segunda-reauditoria-cierre-0032.md:435`) |
| `NP-5` | `A-5` | Strong occurrence sin manifest | CERRADO con `A-5` |
| `NP-6` | `A-7` | `NOT_EVALUATED` irreversible | CERRADO con `A-7` |
| `NP-7` | `A-8` | Gobernanza de estados | CERRADO con `A-8` |
| `NP-8` | `M-1` | Finding sin asset en bytes | CERRADO con `M-1` (familia documental) |
| `NP-9` | `M-3` | Checks laxos de conteos | CERRADO con `M-3` |
| `NP-10` | `M-4` | Origen del principal | CERRADO con `M-4` |
| `NP-11` | `M-6` | Evidencia variante sin dato verificable | CERRADO con `M-6` |
| `NP-12` | `M-7` | Seed con descriptores inexistentes | CERRADO con `M-7` |
| `NP-13` | `M-8` | Issue cronológico ausente | CERRADO con `M-8` |

### 3.2 Implementación

Numeración **de la auditoría**: `Pegado text(20260902-160559).txt`
(`06b5bcb4…bd4f77cd`), veredicto `NEEDS IMPLEMENTATION PATCH`, sección `HALLAZGOS`.
Cierre confirmado por `claude-implementation-reaudit-20260904.md` (`20bb8139…74405486`) §4,
«Matriz de cierre `IMP-001` … `IMP-015`, `IMP-017`».

| ID | Descripción del defecto | Estado |
|---|---|---|
| `IMP-001` | El canonicalizador aplica NFKC a claves y strings, ordena claves por code point en vez de por unidades UTF-16 (JCS), admite `null` y no verifica los topes de profundidad 16 / 256 claves / 64 elementos / 16.384 B | CERRADO |
| `IMP-002` | El envelope tiene diez miembros top-level en vez de trece: faltan `schema`, `tenant_scope`, `integrity`, `asset` e `issues`; `integrity` va aplanado dentro de `provenance`; `locator` y `sensitivity_flags` usan la forma inventada `{"entries":[{"key","value"}]}` | CERRADO |
| `IMP-003` | La identidad codifica el estado como `lp_utf8("PRESENT")` en vez del octeto `presence_token`; `field()` omite `lp_utf8(field_name)` y `uint32(len)`; el puerto va como `"I"+uint64` en vez de `UINT16`; falta la proyección `EMPTY_EQ_ABSENT` (`0x06`) | CERRADO (dependía de `REAUDIT-001`) |
| `IMP-004` | La preimagen de `finding_identity_sha256` omite `uuid_bytes(tenant_id)` y `uuid_bytes(resolved_asset_id)`: dos tenants o dos assets con la misma definición y exposición producen el mismo hash | CERRADO |
| `IMP-005` | Los tres tipos de member son concatenaciones binarias domain-separated en vez de objetos `TIVM_CANONICAL_JSON_V1`; los subheaders llevan domain plural y solo seis claves; el Snapshot header omite nueve campos e incorpora `compatibility_sha256`, que no le pertenece | CERRADO |
| `IMP-006` | El fingerprint de materialización de clasificación no existe en tabla, función, member ni ORM; el de resolución se acepta del caller (`p_materialization_hash`) y se escribe verbatim, sin rederivación server-side | CERRADO |
| `IMP-007` | `0032` siembra el manifest `QUALYS_SCAN_REPORT_CSV_V1` en estado `APPROVED` y el downgrade lo consagra exigiendo exactamente un manifest; solo puede sembrarse la authority `QUALYS_QID_CATALOG` | CERRADO |
| `IMP-008` | Ninguna escritura de issue toma la barrera `TIVM/CANONICAL_BATCH_BARRIER/V1` ni verifica el conjunto `OPEN`; el orden omite `record_sequence NULLS FIRST` y no hay verificación 1:1 entre el array `issues` del envelope y `staging_issues` | CERRADO |
| `IMP-009` | Las raíces se calculan al vuelo desde `staging_records`/`staging_issues` en vez de recalcularse desde los members ya persistidos, de modo que la comparación triple de D3 §11.3(6) nunca ocurre; el estado se lee antes del lock y el `UPDATE` de sellado no comprueba filas afectadas | CERRADO |
| `IMP-010` | No existe allowlist de códigos de issue, ni la relación obligatoria 1:1 entre `basis_codes` e issues del mismo código, ni la distinción entre `SOURCE_TIMESTAMP_INCONSISTENT` bloqueante y no bloqueante | CERRADO (tras `REPATCH-001`) |
| `IMP-011` | El cuarto token de `zone_basis` es `CONTRACT_ZONE` en vez de `CONTRACT_DECLARED`, en el modelo Python, en el check `ck_canonical_timestamp_zone` y en el validador SQL | CERRADO |
| `IMP-012` | `reported_severity` se exige entero 1–5 y un `"3"` textual se rechaza, en vez de normalizarse siempre a texto por la allowlist del manifest | CERRADO |
| `IMP-013` | El downgrade no comprueba la existencia de filas en `ingestion.import_batch_universal_contracts`: un opt-in V2 sin canonical rows no bloquea el downgrade | CERRADO |
| `IMP-014` | El lineage `provenance_version=2` es derivable pero no está impuesto por FK RESTRICT tenant-aware a la canonical row —solo lo protege el trigger append-only—; faltan además `candidate_staging_record_id` y `matched_observation_id` | CERRADO |
| `IMP-015` | La suite se autoaprueba: `test_normative_golden_vectors_v1` fija valores derivados por la propia implementación sobre entradas sintéticas distintas de la escena §30, y otras aserciones comprueban presencia de cadenas en funciones ya sustituidas por stubs | CERRADO con residuo declarado |
| `IMP-016` | **No existe.** No crear | — |
| `IMP-017` | Los topes de 16.384 y 4.096 se miden en caracteres/code points en vez de bytes UTF-8; faltan el tope agregado de definición semántica (196.608 B) y el techo de evidencia privada (67.108.864 B) | CERRADO |

> **Nota al pie — identificadores cruzados.** Los cruces están en el **informe de parche del
> implementador** `Pegado text(20260904-124153).txt` (`219e373a…a2946073`), no en la auditoría
> que originó la numeración. `codex-implementation-repatch-20260904.md` (`45994689…573db6a6`)
> sí usa la numeración correcta. Se preservan ambos informes sin corregir; aquí rige la
> numeración de la auditoría.
>
> | En `124153` figura como | Describe en realidad el hallazgo que la auditoría numeró | Origen |
> |---|---|---|
> | `IMP-008` «Allowlist completa, timestamp inconsistente y relación issues/basis» | `IMP-010` | cruce ya documentado |
> | `IMP-009` «Barrera compartida, cierre, secuencia batch-wide y orden total» | `IMP-008` | cruce ya documentado |
> | `IMP-010` «Finalización exclusiva, triple comparación y checks de filas afectadas» | `IMP-009` | cruce ya documentado |
> | `IMP-017` «Candidate/matched lineage y resultados V2 con datos suficientes» | mitad de `IMP-014` | cruce ya documentado |
> | `IMP-014` «Lineage tenant-aware directo con FK RESTRICT» | la otra mitad de `IMP-014` | **cruce detectado en esta revisión** |
> | `IMP-012` «Severidad textual, **límites UTF-8/agregados** y separación raw/normalizado» | absorbe `IMP-017` | **cruce detectado en esta revisión** |
>
> Consecuencia neta en `124153`: la auditoría `IMP-014` queda partida en dos filas y la
> auditoría `IMP-017` no tiene fila propia. `IMP-016` no se creó allí tampoco: el propio
> informe lo declara («IMP-016 no fue inventado ni añadido»).

### 3.3 Ejecución PostgreSQL

| ID | Descripción | Estado |
|---|---|---|
| `D-1` | Paréntesis sin cerrar en `staging_universal_resolutions` (`SQLSTATE 42601`) | CERRADO |
| `D-2` | Tres `CREATE OR REPLACE` renombraban parámetros (`SQLSTATE 42P13`) | CERRADO |
| `D-3` | `CASE … THEN` sin delimitar dentro de un `IF` (`SQLSTATE 42601`) | CERRADO |
| `D-4` | `array_agg(DISTINCT … ORDER BY …)` inválido en tres sitios (`SQLSTATE 42P10`) | CERRADO |
| `D-5` | Variable `item` ambigua frente a alias (`SQLSTATE 42702`) | CERRADO |
| `D-6` | Test materializaba `None` prohibidos | CERRADO — clasificado `TEST FIX` |
| `D-7` | Trigger sin permiso sobre el helper protegido | CERRADO (introdujo `RRV-001`) |
| `REAUDIT-001` | SQL ordenaba selectores por bytes crudos del valor en lugar de por `value_entry` completo | CERRADO |
| `REPATCH-001` | `basis_codes` sin orden ni unicidad en la frontera SQL | CERRADO |
| `RRV-001` | `SECURITY DEFINER` sin guarda de tenant: oráculo de un bit cross-tenant | CERRADO |

Origen de `D-1`…`D-7`: `claude-implementation-rereview-20260904.md` (`52c931f7…e84da6de`).
Parche: `codex-postgresql-execution-patch-20260905.md` (`ed7f25e7…d48d86a8`). Cierre de
`D-1`…`D-6` y revisión de `D-7`: `claude-postgresql-execution-rereview-20260905.md`
(`4930d486…a580c5f7909`) §6. Cierre de `RRV-001`:
`claude-rrv001-final-reaudit-20260905.md` (`4b7df74f…8ebbbfa`), veredicto
`READY FOR IMPLEMENTATION FREEZE` / `RRV-001 CLOSED` / `D-7 PRESERVED`.

> **Colisión de identificador `D-7`.** El identificador designa **dos hallazgos distintos**
> en el expediente. En `claude-implementation-rereview-20260904.md` §D-7 es «la suite de
> integración no es idempotente» (observación, nunca cerrada — ver §1, fila `D-7 (0904)`).
> En `codex-postgresql-execution-patch-20260905.md` §«D-7 — defecto adicional reproducido»
> y en la reauditoría posterior es el trigger sin permiso sobre el helper protegido, que es
> el que figura arriba. **No se renumera ninguno de los dos.** Ver §6.

Veredicto final de implementación: **`READY FOR IMPLEMENTATION FREEZE`**, congelada en
`a44bc84`.

### 3.4 Verificador V1

Cadena: auditoría `Pegado text(20260902-122640).txt` (`0dc44329…c497bd2b`, veredicto
`VERIFIER REQUIERE PARCHE`) → parche `Pegado text(20260902-134256).txt`
(`a6ea1b9e…f07f50f9`) → reauditoría `Pegado text(20260902-152755).txt`
(`1eba416c…a1803c`, veredicto **`VERIFIER APTO PARA CONGELACIÓN`**).

| ID | Descripción del defecto | Estado |
|---|---|---|
| `B-1` (V1) | Schema de issue no cerrado; `issue_sequence` preinyectable y aceptado con exit 0 | CERRADO — `122640` §6: 8 variantes preinyectadas, todas exit 2 por CLI real |
| `M-1` (V1) | Creación de bytecode durante la ejecución documentada, contra la propiedad read-only | CERRADO — `122640` §6: `BYTECODE_FILES_CREATED = 0`; `sys.dont_write_bytecode = True` antes de importar |
| `m-2b` | Cascada de contador no propagada a headers y Snapshot | CERRADO — `122640` §6: cascada completa contador → header → `snapshot_sha256`, base D3 §30.8 |
| `MAJOR-1` | Rutas absolutas codificadas en `verifier.py:1289-1297`; el comando primario del README falla fuera de la máquina original y la suite no pasa (26 pruebas: 21 ok, 4 FAIL, 1 ERROR) | **CERRADO** — `152755` §9: barrido `rg` de literales de ruta = 0; raíz derivada de `Path(__file__).resolve().parents[1]`; matriz de 8 casos de resolución × 3 directorios de trabajo con salida byte-idéntica; el caso 8 demuestra que el SHA-256 normativo del informe se sigue exigiendo. **Alcance del cierre:** hace la ruta *portable*; **no elimina la dependencia**. El informe externo sigue siendo obligatorio: `default_audit_report()` ya no contiene ninguna ruta codificada y lanza si falta `TIVM_0032_AUDIT_REPORT`, y `validate_frozen_sources()` exige archivo regular legible, `sha256 == AUDIT_SHA256` y la cadena de veredicto dentro de los bytes. Eso es exactamente el criterio de cierre declarado en `122640`, que admite «**parámetro obligatorio**» como una de las tres formas válidas junto a variable de entorno y ruta relativa. La cláusula «suite 26/26 en un entorno limpio» del mismo criterio se cumplió en `152755` (37/37 con HEAD `0560026`); hoy no se cumple, pero por `V1-003` (anclaje a HEAD), no por rutas. **Consecuencia operativa:** mientras `V1-003` siga `ABIERTO`, ese segundo tramo del criterio no es reverificable; el cierre se sostiene sobre la evidencia de `152755`, no sobre una ejecución actual. **Ancla residual:** el cierre fija `AUDIT_SHA256` y `AUDIT_VERDICT` en código contra un documento externo concreto. Es criptográficamente más fuerte que una ruta, pero pertenece a la misma familia que `V1-003` —el verificador queda atado a algo que cambiará por razones ajenas a lo que verifica— y se romperá cuando una auditoría posterior supere a esa. No es hallazgo propio; debe resolverse junto con `V1-003` en el mismo parche del verificador |
| `MAJOR-2` / `m-2a` | `test_wrong_document_hash_is_rejected` pasa de forma vacua: corre sin `--audit-report`, de modo que copia alterada y copia limpia dan el mismo exit 2 sin recorrer nunca `validate_frozen_sources()` | **CERRADO** — `152755` §10: escenario positivo+negativo reconstruido de cero en `mktemp -d` (rc 0 con 34/34 vs. rc 2 citando la ruta lógica de D2 y su SHA esperado); la prueba es ahora pareada (`test_verifier.py:319-357`): exige primero la variante limpia con rc 0 y 34/34, luego cuatro condiciones específicas y `assertNotIn(b"GOLDEN SCENE VERIFIED")` |
| `MINOR-1` / `m-1` | El manifiesto del árbol solo se reproduce forzando `LC_ALL=C`; el README no fija la colación (documentado → `5662361f…`; con `LC_ALL=C` → `a861dfb4…`) | **CERRADO con residuo declarado** (→ `NOTE-1`) — `152755` §11: manifiesto de 650 bytes reconstruido independientemente e idéntico en tres vías (`cmp`), invariante bajo 6 condiciones adversas de locale, con contraste que demuestra que el `sort` del shell **sí** varía bajo las mismas presiones |
| `MINOR-2` | Schema cerrado solo en `issues`; siete claves derivadas inyectadas en el nivel superior y en `records[0]` dan exit 0 y `GOLDEN SCENE VERIFIED` | **CERRADO** — `152755` §12: 46 pruebas negativas independientes sobre copias temporales ejercitando la CLI real; 46/46 rc 2 con ruta lógica precisa; ninguna alcanzó `GOLDEN SCENE VERIFIED`. **Alcance del cierre:** cerrado en **todos** los niveles, no solo en `issues`. `_require_exact_object()` se aplica en la raíz (`verifier.py:1042`), en los once objetos anidados (`:1044-1081`: `synthetic_literals`, `source`, `published_manifests`, `parser_descriptor`, `normalizer_manifest`, `normalizers[i]`, `classification_result_manifest`, `definition`, `asset`, `evidence`, `timestamps`), en `records[i]` (`:1096`), en `records[i].raw_record_source` según variante (`:1103`) y en `issues[i]` (`:1119`). Reverificado empíricamente en esta revisión: control positivo acepta la fixture congelada, y una clave desconocida inyectada en cada uno de esos niveles se rechaza con ruta lógica precisa |

**Búsqueda de clase asociada a estos cuatro cierres** (regla 3): `152755` §20.28 barrió el
árbol completo y reportó tres hallazgos nuevos, todos `NOTE`, ninguno `CRITICAL` ni `MAJOR`,
y ninguna regresión → `NOTE-1`, `NOTE-2`, `NOTE-3` en §1. El mismo patrón de acoplamiento al
entorno de `MAJOR-1` reapareció después en `V1-003`, que sigue `ABIERTO`.

**Estado físico del árbol del verificador.** Del parche salieron **cuatro** archivos
modificados —`README.md`, `test_verifier.py`, `verifier.py`, `verify.py`—; `expected.json`
(`a44f764f…`) y `scene.json` (`93d698c7…`) son byte-idénticos entre
`BASELINE-VERIFIER-PREPATCH.sha256` y `BASELINE-VERIFIER-POSTPATCH.sha256`. Los seis archivos
actuales de `tools/ingestion_0032_verifier/` coinciden exactamente con
`BASELINE-VERIFIER-POSTPATCH.sha256` (`8ba8efcf…74d4bdd7`).

### 3.5 Importaciones v2 — vertical OpenVAS (4E)

**Correspondencia de severidades.** La auditoría 4E-A usa `HIGH`/`MEDIUM`/`LOW`. En este
registro: `HIGH` → `MAJOR`; `MEDIUM` y `LOW` → `MINOR`. La severidad original se conserva en
la descripción.

| ID | Descripción del defecto | Estado |
|---|---|---|
| `4EA-001` | `HIGH`. Cancelar un batch OpenVAS ya publicado era aceptado: modificaba batch y staging y dejaba publicación, lineage y dominio intactos, en estado contradictorio | CERRADO — `cancel` devuelve `409 OPENVAS_IMPORT_ALREADY_PUBLISHED`; guard en `transition_batch` y `cancel_import`, con trigger de respaldo en `0034` sobre `import_batches` y `staging_records` |
| `4EA-002` | `HIGH`. Una fila OpenVAS sin IP y con hostname se marcaba `PROCESSABLE`; la publicación la descartaba y **Reportes respondía `503` para todo el tenant, de forma permanente**. Causa raíz: la identidad de staging de `0033` usaba el hostname como respaldo, mientras la publicación de 4E exige IP | CERRADO — `NOT_PROCESSABLE` con `SOURCE_ASSET_IDENTITY_UNAVAILABLE`, dentro del Snapshot; `0034` redefine `ingestion.openvas_source_asset_identity_v1` solo con IP, con guard fail-closed en upgrade y downgrade; contención por importación: listado `200`, detalle `409`, nunca `503`. Aclaración registrada en D3 §33.2.2 |
| `4EA-003` | `MEDIUM`. `alembic upgrade head --sql` fallaba en `0034` por lógica que exigía conexión activa | CERRADO — `--sql` funciona en upgrade y downgrade con salida determinista; `test_upgrade_creates_only_the_eleven_schemas` vuelve a pasar |
| `4EA-004` | `LOW`. Un Result ID que incorporaba un CVE nuevo rechazaba la publicación completa con `409` | CERRADO — `EVIDENCE_VARIANT`: reutiliza Asset, Definition, Finding y Observation; promueve el Finding una sola vez; la repetición exacta da `DUPLICATE` |

**Correcciones sin identificador.** 4E-P2 corrigió además dos inconsistencias que la
auditoría no numeró: la página de Observation mostraba una decisión distinta de la de
Reportes, y la promoción `INFORMATIONAL → ACTIONABLE` quedaba habilitada también para
Findings legacy —limitada ahora a `UNIVERSAL_FINDING` v2—. No se les asigna identificador
retroactivo.

**Cadena de evidencia.** Auditoría `2026-09-23-4e-a-final-audit/REPORT-4E-A.md`, veredicto
`NEEDS 4E PATCH` → parche `2026-09-24-4e-p2-implementation/REPORT-4E-P2.md`, sello 28/28,
veredicto `READY FOR 4E-P2 FOCUSED VERIFICATION` → verificación independiente
`2026-09-25-4e-p2-verification/REPORT-4E-P2-VERIFICATION.md`, sello 15/15, veredicto
**`READY TO COMMIT 4E`** → commit `89ee1d7`. Los SHA-256 de cada informe constan en el
`SHA256SUMS` de su expediente; no se reproducen aquí porque el propietario del registro no
los ha verificado directamente.

**Búsqueda de clase asociada a estos cierres** (regla 3):

* `4EA-001` — las otras nueve mutaciones legacy siguen rechazadas, y un lote legacy
  `TIVM_JSON` se valida y se cancela igual con y sin el parche.
* `4EA-002` — la causa estaba en la discrepancia entre capas de identidad; la corrección
  elimina el respaldo por hostname en todas ellas. De la matriz de 19 casos de 4C cambian
  exactamente tres filas, todas OpenVAS sin IP válida; **ningún golden vector de 4C cambia**.
  Las 216 filas privadas conservan identidad byte a byte en cinco fuentes: la almacenada, la
  función de `0033`, la de `0034`, el Python de `HEAD` y el parcheado.
* `4EA-003` — no consta búsqueda de clase en los informes consultados.
* `4EA-004` — el caso inverso, un Result ID que **pierde** su CVE, se identificó y quedó
  registrado como `4E-DEV-001`.

**Pruebas no vacías.** Las 11 pruebas nuevas fallan contra el código pre-parche,
reconstruido y verificado por hash. Un primer intento dio 11 verdes porque la copia
pre-parche ya contenía el código parcheado; el implementador lo detectó y lo descartó.

Veredicto final: **Importaciones v2 cerrada temporalmente con OpenVAS CSV** (Opción A).


---

## 4. Patrones recurrentes

Registro de las clases de defecto que han reaparecido. **Antes de cerrar un hallazgo,
comprueba si pertenece a alguna de estas.**

| Patrón | Instancias | Lección |
|---|---|---|
| **Cierre de instancia sin cierre de clase** | `B-1` (V1) → `MINOR-2`; `REAUDIT-001` → `REPATCH-001`; `D-7` → `RRV-001`; `D-4` → `OBS-2` (el informe de parche contó dos de los tres sitios `array_agg(DISTINCT …)`; faltaba `basis_codes`); `IMP-017` → `CORPUS-004` (el cierre de `IMP-017` corrigió la medición por bytes UTF-8 en la capa de canonicalización JSON, pero **no cubrió la capa `identity_binary`**, que mantiene su propio `MAX_UTF8_BYTES` y que ningún vector ejercita) | Todo parche responde por escrito: «¿dónde más aparece este patrón?»; `CORPUS-007` — el parche de `CORPUS-002` cerró la causa raíz moviendo la decisión al productor y **eliminó la red de seguridad aguas abajo**: el control retirado habría marcado las cuatro mutaciones |
| **Prueba vacua** | `m-2a`; escena de golden vectors incoherente; `IMP-015` (la suite pasaría en verde con toda la cadena criptográfica divergente y la ruta de finalización deshabilitada); `NOTE-1` (la prueba de invariancia de locale no invoca `setlocale`); `CORPUS-001` (once vectores cuya comprobación no alcanza el oracle: cuatro corrupciones del dato base no producen ningún fallo); `CORPUS-003` (la búsqueda negativa registra la misma evidencia haya leído D2 y D3 o ningún documento); `CORPUS-005` (la rama de rechazo de `REQ-D2-21.3.1-SET` no se ejercita: se registra que los bytes cambian, no que la entrada se rechace) | Una prueba debe demostrar **qué cláusula** produjo el resultado, no solo que el resultado ocurrió; `CORPUS-009` — `test_user_or_host_name_requires_differential_control` no ejecuta ningún productor: escribe a mano dos valores ya distintos y comprueba que el comparador los distingue. **Séptima instancia** |
| **Acoplamiento al entorno** | `MAJOR-1` (rutas absolutas); `MINOR-1` (colación); `V1-003` (HEAD mutable); ancla residual de `AUDIT_SHA256`/`AUDIT_VERDICT` introducida por el propio cierre de `MAJOR-1`; `CORPUS-002` (denylist de seis cadenas en `_reject_absolute_paths()`) — **cuarta instancia comprobada**, y la introdujo la corrección de `DET-008`/`DET-009` | Nada se ancla a rutas, locale ni identificadores mutables. Anclar a contenido —y comprobar que la corrección no introduce un ancla nueva de la misma familia. **Sustituir una ruta absoluta por una denylist de nombres de host, prefijos o sistemas de archivos conserva la misma familia de acoplamiento; una ruta del manifest debe validarse estructuralmente.**; `CORPUS-006` y `CORPUS-009` — la misma clase alcanza artefactos sellados distintos del manifest |
| **Defecto solo visible en SQL** | `REAUDIT-001`, `REPATCH-001`, `D-1`–`D-5`, `RRV-001` | El análisis estático y Python no bastan. Ejecutar contra el motor |
| **Contabilidad del informe** | Seis identificadores cruzados en `Pegado text(20260904-124153).txt`; recuento corto de `D-4` (`OBS-2`); imprecisión de causa en `OBS-1`; colisiones `B-1`/`M-1` y `D-7` entre familias; enumeración errónea de los diez gates de D3 §29 en la revisión anterior de este archivo | El registro de IDs es este archivo, no la memoria del implementador |
| **La salida de sesión no es un artefacto** | `QUALYS-004` — fila registrada a partir de un resumen de pantalla y no del informe sellado; sus dos fundamentos resultaron falsos y hubo que descartarla tras un commit publicado. Inspección de Greenbone — el informe existió solo en la salida de la sesión; el expediente **no estaba en disco** y hubo que rehacerlo | Un hallazgo se registra desde el **informe sellado**, nunca desde un resumen. Y todo encargo verifica que sus entregables **existen en disco** antes de cerrar, con `ls -la` y `sha256sum -c` del sello |
| **Numeraciones paralelas sin mapeo verificado** | `F-1`…`F-9` (D3 §31.3) frente a `IMP-001`…`IMP-017`: dos series para el mismo terreno técnico, sin un solo mapeo `F-n → IMP-m` citado por ningún informe. Dentro de `Pegado text(20260902-122640).txt` conviven `B‑1`/`M‑1`/`m‑1`/`m‑2a`/`m‑2b` y `MAJOR‑1`…`MINOR‑2`, y solo dos de las cuatro quedan mapeadas (`MINOR‑1 = m‑1`, `MAJOR‑2 = m‑2a`); `MAJOR‑1` y `MINOR‑2` no tienen correspondencia declarada | Dos series que describen el mismo terreno exigen un mapeo explícito, elemento a elemento, citado en un informe. **El solapamiento de área nunca cierra un identificador** |
| **Veredicto sin auditor identificable** | La cadena `VERIFIER REQUIERE PARCHE` aparece con idéntica literalidad en `Pegado text(20260902-033207).txt` —**autoinforme del constructor**— y en `Pegado text(20260902-122640).txt` —reauditoría independiente | Un veredicto se cita con el SHA-256 de su informe y la naturaleza de quien lo emite. Un autoinforme no emite veredicto de auditoría |

---

## 5. Protocolo de mantenimiento

**Alta de un hallazgo**

1. Lo asigna **quien audita**, no quien implementa.
2. ID nuevo, nunca reutilizado. Prefijo por origen: `IMP-`, `REAUDIT-`, `REPATCH-`,
   `RRV-`, `V1-`, `D-`, `F-`, `NP-`, `NOTE-`, `OBS-`, `CORPUS-`.
3. Se añade a §1 con severidad, componente, descripción de una línea y puntero a la
   evidencia.

**Cierre de un hallazgo**

1. Solo tras reauditoría independiente.
2. Se mueve de §1 a §3, con el informe que lo confirma **y su SHA-256**.
3. Se registra la búsqueda de clase: dónde más se buscó el patrón y qué se encontró.
4. Si el patrón es nuevo o reincidente, se añade fila en §4.
5. **El criterio de cierre es el que fijó el informe que levantó el hallazgo.** Una
   recomendación posterior de otro auditor no modifica ese criterio. Si sigue siendo
   pertinente, se abre con identificador propio; no se usa para mantener abierto el
   original. Cuando el cierre no agote todo lo que se discutió alrededor del hallazgo,
   la fila declara su **alcance** en lugar de quedar `ABIERTO`.

   *Origen de la regla:* en la revisión del 2026-09-06 se intentó mantener `MAJOR-1`
   abierto porque no eliminaba la dependencia del informe externo. Esa eliminación era
   una recomendación de un auditor posterior, no parte del criterio de `122640`, que
   admite «parámetro obligatorio» como forma válida de cierre. Sin esta regla, cualquier
   auditor puede bloquear indefinidamente un cierre añadiendo requisitos que el hallazgo
   original no pedía.

**En cada encargo de parche, incluir:**

> Los identificadores de hallazgo pertenecen a `FINDINGS.md`. Cítalos literalmente. No
> los reasignes, renumeres ni reordenes. Si consideras que alguno está mal asignado,
> dilo en una nota aparte; no lo corrijas en la matriz. Además de corregir el hallazgo,
> responde por escrito: «¿dónde más aparece este mismo patrón?».

**En cada encargo de auditoría, incluir:**

> Contrasta tus hallazgos contra `FINDINGS.md`. Un hallazgo que ya tenga identificador
> conserva el suyo. Uno nuevo recibe identificador nuevo. Reporta cualquier hallazgo del
> registro que no puedas confirmar como cerrado.

---

## 6. Pendiente de completar

> Los pasajes que describen verificaciones todavía no ejecutadas son snapshots
> históricos del 2026-09-07. Cuando contradicen la tabla vigente de §1 o el
> cierre independiente de §7.11, prevalecen estos últimos. Se conservan para no
> reescribir la cronología del expediente.

* **Mapeo `F-n → IMP-m`.** Determinar si el ciclo `IMP-*` cerró en sustancia `F-1`…`F-9`.
  Para cada `F-n`, o se identifica el `IMP-m` que lo corrigió **con cita del informe que lo
  cierra**, o se declara que ningún parche lo aborda. **Ningún `F-n` pasa a `CERRADO` por
  solapamiento de área.** La columna «Posible solapamiento» de §2.2 es una hipótesis de
  trabajo, marcada como no verificada.
* **Colisiones `B-1`, `M-1` y `D-7` — resueltas por clave cualificada.** Los legacy IDs y
  sus textos históricos no se renumeran. La clave autoritativa nueva es
  `<familia>:<legacy-id>` y los seis aliases exactos están en §0. Así,
  `DOC-ARCH:B-1` y `VERIFIER-V1:B-1` no son el mismo hallazgo, ni lo son
  `IMPLEMENTATION-REAUDIT-20260904:D-7` y `POSTGRESQL-PATCH-20260905:D-7`.
  Toda referencia futura usa la clave cualificada.
* **Contenido preparche del verificador.** `Pegado text(20260902-152755).txt` §C.1 declara
  `DESCONOCIDO`: el expediente preserva `BASELINE-VERIFIER-PREPATCH.sha256` (solo hashes), no
  los bytes. No puede determinarse por inspección si `--document-root`, `--scene-fixture` o
  `--expected-manifest` fueron introducidos por el parche o ya existían. No afecta a ningún
  cierre de §3.4, que se apoyan en evidencia reconstruida sobre el árbol posparche.
* **`TIMESTAMP-CALENDAR-001`** espera decisión normativa de D2. Las dos lecturas conformes
  están documentadas en §1.
* **`V1-003`** sigue `ABIERTO`: el verificador ancla a `HEAD` y el freeze a `a44bc84` lo
  rompió. Requiere parche autorizado del verificador, fuera del alcance de esta revisión.
* **`CORPUS-002` — nota histórica resuelta.** En el corte del 2026-09-07 la reauditoría
  todavía no se había ejecutado. El estado vigente es `CERRADO`, confirmado por la
  reauditoría independiente registrada en §7.11.
* **`CORPUS-006` — nota histórica resuelta.** Nació como candidato, fue reproducido y
  corregido; el estado vigente es `CERRADO` conforme a la fila de §1 y §7.11.
* **Representación de puerto en Greenbone.** El artifact real
  (`22d7325b40a9f448f5201b4ec29be74dc0767553150a3130aa65c158ae2209cf`, GVM 22.7, 216
  resultados, 8 hosts) contiene **doce filas** con `general/tcp` o `general/icmp` en el campo
  `<port>`: un **literal centinela** que significa «hallazgo a nivel de host, sin puerto
  concreto, sobre ese protocolo». No es `EMPTY` ni `ABSENT`, y el protocolo **sí es
  significativo y debe conservarse**. La resolución de `A-4` —`EMPTY_EQ_ABSENT` declarada por
  manifest para Qualys CSV V1— **no cubre este caso**: cubre una celda vacía, no un centinela
  con contenido. **No reabre `A-4`**, cuyo criterio original quedó satisfecho para su propia
  fuente. Decisión pendiente para el manifest de Greenbone: a qué estado de presencia mapea
  `general` sin inventar un puerto, y cómo se declara que el protocolo permanece `PRESENT`.
  Es la primera divergencia de representación detectada con datos reales, y no la anticipó
  ningún vector sintético.
* **Ambigüedad `/tmp/x`: JSON Pointer frente a ruta POSIX absoluta.** El repatch consolidado de
  `CORPUS-006`/`-007`/`-009` se detuvo con `BLOCKED` antes de editar, invocando la condición de
  parada del encargo. Contraejemplo: `"/tmp/x"` es simultáneamente una ruta POSIX absoluta y un
  JSON Pointer RFC 6901 válido; el corpus vigente ya contiene cuatro casos `/cases/…` en
  `corpus/schema.json`. Rechazarla incumple el control positivo de JSON Pointer; aceptarla permite
  una ruta absoluta; distinguirla por campo o productor reintroduce la allowlist que `CORPUS-002`
  prohíbe. **La detención fue correcta.** Requiere decisión del propietario sobre cómo se define la
  propiedad protegida. Dos vías registradas, sin elegir: **(a) reformular la propiedad** de «ruta
  absoluta del host» —una forma, ambigua— a «cadena que varía con el entorno de ejecución» —el
  defecto real reproducido en `DET-008`/`DET-009`—, comprobable con los valores concretos del
  entorno de esta ejecución y, para el residuo, por comparación diferencial entre dos entornos con
  raíces distintas, mecanismo que el corpus ya usa para `portable_manifest_sha256`; **(b)**
  representación estructurada explícita de los JSON Pointer, vía que el propio encargo autorizaba
  y que cambia bytes de artefactos sellados. Registrar también que el encargo mezcla dos
  propiedades distintas —determinismo, que es el defecto, e higiene de rutas, que es preferible
  pero no bloqueante— y que perseguir ambas con un solo mecanismo reproduce el conflicto.
* **Perímetro del control diferencial (`CORPUS-009`).** Registrado como `PARKED` con su
  criterio de cierre en la nota de §1. No se abre otra iteración de parche: fue la cuarta
  ronda sobre la misma clase y la regla de salida se aplicó.
* **Representación de «sin puerto»: tres formas incompatibles, confirmadas con datos
  reales de tres escáneres.** Qualys CSV: celda vacía, **314 de 992 filas**, y **pierde
  también el protocolo**. Greenbone XML: centinela `general/tcp`, 12 filas, conserva el
  protocolo. Tenable CSV: `Port = 0`, **758 de 1019 filas**, conserva el protocolo.
  Contando `ABSENT` son cuatro estados distintos, y ninguna de las tres formas reales fue
  anticipada por los 293 vectores sintéticos. La resolución de `A-4` —`EMPTY_EQ_ABSENT`
  por manifest para Qualys— no cubre las otras dos. Diferencia de fondo, no solo de forma:
  Greenbone y Tenable informan «hallazgo de host **sobre TCP**»; Qualys solo «hallazgo de
  host». Cada manifest debe declarar a qué estado mapea su forma, sin inventar puerto.
* **Contrato de columnas por perfil — CORTE HISTÓRICO SUPERADO.** La decisión pendiente
  planteada el 2026-09-10 partía de una firma Qualys exacta de 33 columnas. La evidencia
  posterior demostró que ese perfil no es generable y D2 §22.4 sustituyó la disyuntiva por
  reconocimiento determinista `required/optional/forbidden` dentro de un contrato separado
  por formato y perfil. El descriptor `QUALYS_SCAN_REPORT_CSV_V1` queda únicamente como
  reconstrucción histórica de `0032`: **HISTÓRICO NO IMPLEMENTABLE — NO CONSTITUYE
  MANIFEST OPERATIVO**. No es un pendiente, no se crea para completar `0032` y no habilita
  bindings. Los perfiles Qualys reales requieren evidencia, delimitación, estrategia
  temporal/occurrence, mapping, normalizadores, golden vectors, suite, revisión
  independiente y binding explícito conforme a D2 §22 y D3 §29.
* **Comportamiento en producción ante un export incompleto.** Hoy la consecuencia de
  subir un informe sin las columnas requeridas es abstención del lote entero, sin
  mensaje que indique qué falta ni cómo obtenerlo. Decisión pendiente sobre el
  comportamiento esperado: qué se le dice al operador, si el rechazo es del lote o
  parcial, y si el manifest debe declarar la plantilla y el modo de exportación
  requeridos. Nace de `QUALYS-001`.
* **Auditoría del artifact de Qualys con trending — completada.** El segundo export
  (`c5428e1f…`, 36 columnas, 196 registros) fue inspeccionado el 2026-09-10. Confirmó
  `Last Detected` en 196/196, `First Detected ≤ Last Detected` en 196/196 y los ocho
  componentes del occurrence fingerprint derivables. Véanse `QUALYS-001`,
  `QUALYS-002`, `QUALYS-005`, `QUALYS-006` y §7.13.
* **Perfil canónico de exportación de Qualys — decisión normativa pendiente.** Las dos
  inspecciones del 2026-09-10 dejan el problema completamente caracterizado y **sin
  decidir**, que es lo que correspondía. Los datos: ningún perfil da todos los hallazgos y
  el ancla a la vez (`QUALYS-002`); ninguno era procesable con la firma exacta de D2 0.4
  (`QUALYS-001`); el ancla del perfil con trending sí funciona (`QUALYS-006`); `Type` sí
  tiene destino en el envelope (`QUALYS-004`, descartado); y migrar de un perfil a otro
  duplica el historial de ocurrencias (`QUALYS-005`). La decisión no es
  solo cuál perfil aceptar: es si el modelo de importación de TIVM —un archivo por lote—
  sigue siendo adecuado cuando la fuente reparte la información en dos consultas
  excluyentes. Interlocutores previstos: propietario del registro, D2 y el equipo de
  implementación.
* **Declaración de completitud del artifact — decisión normativa aplicada.** `GB-002`
  demostró que Greenbone declara 216 de 2 127 resultados, mientras Qualys y Tenable no
  declaran equivalentes. D2 §22.3 y D3 §33.5 adoptan el eje
  `COMPLETE/PARTIAL/UNKNOWN`: se registra lo declarado, `UNKNOWN` no invalida señales
  positivas y solo scopes `COMPLETE` comparables habilitan inferencias negativas.
  `GB-002` queda `PARCHEADO`, no cerrado, hasta reauditoría e implementación.
* **Reconocimiento format-neutral (`GB-004`) — decisión normativa aplicada.** D2 §22.4
  sustituye la firma tabular única por predicados deterministas required/optional/forbidden
  y exactamente un candidato; D2 §22.5 define slices/locators CSV y XML. `GB-004` queda
  `PARCHEADO`, pendiente de reauditoría y programación.
* **Prediseño del módulo Intelligence — pendiente de revisión.** Documento
  `EXPLOITABILITY-INTELLIGENCE-DEFERRED-SCOPE.md` en
  `~/audits/tivm-core-v2/2026-09-07-exploitability-deferred-scope/`, redactado por ChatGPT.
  **No revisado por ningún auditor.** No forma parte del fundamento `0032` congelado, no es
  normativo y no ha pasado por el ciclo de auditoría del expediente. Su revisión pertenece a una
  fase posterior al sello de la Fase A y a la validación con Greenbone. Registrado aquí para que
  no se pierda entre fases.
* **Verificación estructural del manifest serializado.** El parche de `CORPUS-002` desplaza
  la decisión al productor mediante `PathField`. Está pendiente determinar si sobrevive
  alguna comprobación aguas abajo sobre el manifest ya serializado, con independencia del
  tipo declarado del campo. Si no existe, la clase queda cerrada **por disciplina del
  productor, no estructuralmente**: un solo `PathField` omitido la reabriría sin señal. Es
  §8.1 del encargo de reauditoría limitada.

---

## 7. Cambios de esta revisión

Revisión de **2026-09-06**. Ninguna fila se eliminó. Ningún `GATE` ni `PARKED` pasó a
`CERRADO`. `IMP-016` no se creó. No se modificó `0032`, D1–D4, el verificador ni ningún
informe preservado del expediente.

### 7.1 Filas que cambiaron de estado

| ID | Antes | Ahora | Evidencia |
|---|---|---|---|
| `MAJOR-1` | *(confirmar)* | `CERRADO` (§3.4) | `Pegado text(20260902-152755).txt` §8 y §9 |
| `MAJOR-2` | *(confirmar)* | `CERRADO` (§3.4) | Ídem §8 y §10 |
| `MINOR-1` | *(confirmar)* | `CERRADO` con residuo declarado (§3.4), residuo abierto como `NOTE-1` | Ídem §8, §11 y §20.28 |
| `MINOR-2` | *(confirmar)* | `CERRADO` (§3.4) | Ídem §8 y §12 |

La reauditoría verifica en su §3.1 el sello `REAUDIT-INPUTS.sha256` = `9ec5fb19…cebc0922`,
que incluye `BASELINE-VERIFIER-POSTPATCH.sha256`: es inequívocamente la reauditoría del árbol
**parcheado**, y está sellada a su vez en `FINAL-VERIFIER-FREEZE.sha256` (`c6e42512…c81fc65`).
Ninguno de los cuatro cierres se apoya en la declaración del parcheador: `152755` reconstruye
la evidencia de cero (matriz de portabilidad, escenario de tamper en `mktemp -d`, manifiesto
independiente, 46 negativos de schema) en lugar de reejecutar la suite existente.

### 7.2 Filas añadidas

| ID | Nº | Estado | Motivo |
|---|---:|---|---|
| `F-1` … `F-9` | 9 | `GATE` | Hallazgos de D3 §31.3 sin fila previa. Ningún informe los cierra por identificador |
| `NP-1` … `NP-13` | 13 | Alias `CERRADO` con su principal | Hallazgos de D3 §31.4 sin fila previa. No alteran el total de 60 |
| `GATE-D3-29-01` … `-10` | 10 | `GATE` | Sustituyen a la fila agregada `GATE-D3-29-*` |
| `NOTE-1`, `NOTE-2`, `NOTE-3` | 3 | `ABIERTO` | Hallazgos nuevos de `152755` §20.28, sin fila previa |
| `OBS-1`, `OBS-2` | 2 | `ABIERTO` | Hallazgos de `claude-postgresql-execution-rereview-20260905.md` §14, sin fila previa |
| `D-7 (0904)` | 1 | `ABIERTO` | Hallazgo de `claude-implementation-rereview-20260904.md` §D-7, sin fila previa; colisiona con el `D-7` de §3.3 |

Total: **38 identificadores** incorporados al registro.

### 7.3 Filas que quedan sin confirmar

Ninguna fila quedó `SIN CONFIRMAR`. Las cuatro que lo estaban se resolvieron con informe.
Lo que permanece sin resolver son **preguntas abiertas**, no estados sin confirmar, y está
en §6: el mapeo `F-n → IMP-m` (nueve filas en `GATE`, ninguna cerrada por solapamiento), las
dos colisiones de identificador, y el contenido preparche del verificador que el propio
expediente declara `DESCONOCIDO`.

### 7.4 Informes consultados

| Informe | SHA-256 |
|---|---|
| `sources/Pegado text(20260902-022939).txt` | `2b8495384e4602e5bf79c5bf5a997f29f82790b2b6f758cff0ba97c05541e87b` |
| `sources/Pegado text(20260902-033207).txt` | `ad326b6ae5f8dbfc0acf01215c4136d7450782645914be7d3afc77c04885843a` |
| `sources/Pegado text(20260902-122640).txt` | `0dc44329850080d81f7b0ab18ec823c93b095abf699b12df63013a1dc497bd2b` |
| `sources/Pegado text(20260902-134256).txt` | `a6ea1b9e90dff315678ed3fb4e79cf7b929c55dbd9640280b02cf509f07f50f9` |
| `sources/Pegado text(20260902-152755).txt` | `1eba416c7714a9e8fe5ec9c297f67fa6b02e6e4a096a18c69eee4694a1a3803c` |
| `sources/Pegado text(20260902-160559).txt` | `06b5bcb46f922d3c4cc55bd26b1c55ee4f5d37900abfda2a50efad62bd4f77cd` |
| `sources/Pegado text(20260904-124153).txt` | `219e373a6f75a885b5ed023280536e9bc3f911cae3caabbd0f935040a2946073` |
| `sources/claude-implementation-reaudit-20260904.md` | `20bb8139e07209e99265583a0e14eb01e9f58178abb2533f623881ad74405486` |
| `sources/claude-implementation-rereview-20260904.md` | `52c931f74b32cc6a0958b4692d8801d08a4646e146e532ffd4f72d82e84da6de` |
| `sources/codex-implementation-repatch-20260904.md` | `45994689672c06d39d41b3505ea13a7a4d60511b213c46c33ff892ec573db6a6` |
| `sources/codex-postgresql-execution-patch-20260905.md` | `ed7f25e763740f64e25b598b72df76a4e96b6ab9dcddacb13137e212d48d86a8` |
| `sources/claude-postgresql-execution-rereview-20260905.md` | `4930d48623b26eb79b91b86f4f238b17ef568ce1dac079f18445aa580c5f7909` |
| `sources/codex-rrv001-micropatch-20260905.md` | `a33900daefb0d87861a623affb6bf3360426bed95637c80f51e6bd44a7c1db07` |
| `sources/claude-rrv001-final-reaudit-20260905.md` | `4b7df74f369703f12811133285cff23484b4640de41e0642ec83f8cd38ebbbfa` |
| `sources/documental/revision-arquitectonica-0032.md` | `ff69a569e0c35e83296e03c942cef47a6b4efc7f55d32e10b53c745a8e09db35` |
| `sources/documental/contraste-diseno-vs-auditoria-0032.md` | `2f392bf6183f7e4e1c1c90b2d01452bdd7bbd3f080af2b7d49a8a83c5b7a7b87` |
| `sources/documental/reauditoria-externa-parche-0032.md` | `b5d9d2b5359ecee58c9dc3dcdbe23c4983de432bf29515b566341c2fea52da07` |
| `sources/documental/segunda-reauditoria-cierre-0032.md` | `d67c79ebf9b6b0ac56a4e0c77f9ea4ecc74f1d365279a44e47ead58cdb1efba7` |
| `sources/documental/reauditoria-final-congelacion-0032.md` | `ae7d98c9c07f9f4bb28a2dbf4f6e95250abad8f329cc575de95c85536b37cf06` |

Sellos verificados con `sha256sum -c`, todos OK: `SOURCES.sha256`,
`FINAL-VERIFIER-FREEZE.sha256`, `BASELINE-VERIFIER-POSTPATCH.sha256`,
`sources/documental/MANIFEST-informes-0032.sha256`. Fuente normativa de §2.1 y §2.2:
`docs/design/universal-ingestion-physical-design.md` §29 y §31.

### 7.5 Discrepancias encontradas entre informes

1. **«Los seis archivos del verificador cambiaron de SHA-256» es falso.** Cambiaron cuatro
   (`README.md`, `test_verifier.py`, `verifier.py`, `verify.py`). `expected.json` y
   `scene.json` son byte-idénticos entre `BASELINE-VERIFIER-PREPATCH.sha256` y
   `BASELINE-VERIFIER-POSTPATCH.sha256`. `Pegado text(20260902-134256).txt` lo declara
   («modificaciones permitidas únicamente en cuatro archivos del verificador») y
   `Pegado text(20260902-152755).txt` §6 lo confirma por diferencia de baselines.

2. **La enumeración anterior de `GATE-D3-29-*` en este archivo era incorrecta.** Listaba
   «…runbook, firma externa, paquete exportable»: once conceptos en diez ranuras. Omitía el
   gate **Paridad ORM/DDL** y partía en dos el gate «Cadena de custodia externa», que en D3
   §29 cubre firma/KMS/HSM **y** paquete exportable como un solo gate. Corregido en §2.1 con
   los diez nombres y criterios literales de D3.

3. **Seis identificadores cruzados en `Pegado text(20260904-124153).txt`** — cuatro ya
   documentados y dos detectados en esta revisión. Detalle en la nota al pie de §3.2. El
   informe hermano `codex-implementation-repatch-20260904.md` usa la numeración correcta, de
   modo que el cruce está aislado en un solo documento.

4. **Dos informes distintos emiten el mismo veredicto `VERIFIER REQUIERE PARCHE`:**
   `Pegado text(20260902-033207).txt` (autoinforme del constructor) y
   `Pegado text(20260902-122640).txt` (reauditoría independiente). Esto explica el incidente
   que originó este registro —un veredicto atribuido a un auditor que no lo emitió, cuyo
   informe de origen «nunca apareció»—: los informes existen, son dos, y solo uno es
   independiente. Registrado como patrón en §4.

5. **Colisión de `D-7`** entre `claude-implementation-rereview-20260904.md` (suite no
   idempotente) y `codex-postgresql-execution-patch-20260905.md` (trigger sin permiso). Ver
   §3.3 y §6.

6. **Colisión de `B-1` y `M-1`** entre la familia documental (D3 §31.1) y la del verificador
   (§3.4). Ver §6.

7. **`OBS-1` y `OBS-2`** son defectos del informe de parche de Codex, no de la implementación:
   una causa mal atribuida y un recuento corto. `claude-postgresql-execution-rereview-20260905.md`
   §14 los clasifica `NO BLOQUEANTE` y verifica que la implementación es conforme en ambos
   casos.

8. **Alcance verificado de `MAJOR-1` y `MINOR-2`** (revisión de esta misma entrega, a petición
   del propietario del registro). `MAJOR-1` cierra la **portabilidad**, no la dependencia: el
   informe externo sigue siendo obligatorio y su SHA-256 y veredicto se siguen exigiendo. El
   criterio de cierre de `122640` admite expresamente «parámetro obligatorio», de modo que el
   cierre **no es parcial**. `MINOR-2` cierra el schema en **todos** los niveles —raíz, once
   objetos anidados, `records[]`, `raw_record_source` por variante e `issues[]`—, no solo en
   `issues`; reverificado empíricamente contra `verifier.py`. Ninguna de las dos vuelve a
   `ABIERTO`. Detalle en las filas de §3.4.

### 7.6 Adiciones de la revisión b (2026-09-06)

Tres adiciones sobre la revisión anterior. **Ningún estado cambió**; las tres precisan
reglas o alcance.

1. **Regla 5 en §5 — el criterio de cierre pertenece al informe que levantó el hallazgo.**
   Cierra una vía de bloqueo indefinido: un auditor posterior no puede impedir un cierre
   añadiendo requisitos que el hallazgo original no pedía. Su origen documentado es el
   intento de mantener `MAJOR-1` abierto por la dependencia del informe externo, que nunca
   formó parte del criterio de `122640`.

2. **`MAJOR-1` — consecuencia operativa declarada.** Mientras `V1-003` siga `ABIERTO`, el
   segundo tramo del criterio («suite en verde en entorno limpio») no es reverificable. El
   cierre se sostiene sobre la evidencia de `152755`, no sobre una ejecución actual.

3. **`MAJOR-1` — ancla residual registrada.** El cierre fija `AUDIT_SHA256` y
   `AUDIT_VERDICT` en código contra un documento externo concreto: misma familia de
   acoplamiento que `V1-003`. No se levanta como hallazgo propio, pero queda anotado para
   que el parche que resuelva `V1-003` aborde ambas anclas a la vez. Añadido también como
   instancia en el patrón «Acoplamiento al entorno» de §4, con la lección ampliada:
   comprobar que la corrección no introduce un ancla nueva de la misma familia.

### 7.7 Incorporación de la reauditoría del Corpus V2 Fase A — 2026-09-07

> **CORTE HISTÓRICO SUPERADO.** Esta subsección conserva el estado observado el
> 2026-09-07; no presenta estados vigentes ni reabre hallazgos. La evidencia
> independiente posterior de §7.11 sustituyó este corte y cerró
> `CORPUS-002`, `CORPUS-006` y `CORPUS-007`; sus estados actuales autoritativos
> son `CERRADO` en §1.

Origen: **reauditoría externa, independiente, adversarial y read-only** del corpus
`TIVM_CONFORMANCE_CORPUS_V2` Fase A, realizada los días 2026-09-06 y 2026-09-07. Es la única
reauditoría externa general autorizada para esa fase. Veredicto emitido por el auditor:
**`DIFERENCIAS NO BLOQUEANTES — LA FASE A PUEDE SELLARSE`**, el tercero de los cuatro
resultados permitidos.

| Artefacto | SHA-256 |
|---|---|
| `REAUDIT-CORPUS-V2-FASE-A.md` | `f3255cc235b565b5cbfc97a170d9826579ad407030d941cb0770bfda7fc20dd2` |
| `REAUDIT-DELIVERY.sha256` | `739ad72880e31293807106a32bb4490791b30e267215fe03734bb47bf731a34b` |

Sello de la entrega verificado en esta incorporación: `LC_ALL=C sha256sum -c
REAUDIT-DELIVERY.sha256` → **64/64 OK**, cero `FAILED`. Expediente:
`/home/dfierro/audits/tivm-core-v2/2026-09-06-corpus-v2-fase-a-reaudit/`.

#### Filas añadidas

| ID | Sev. | Estado | Bloquea el sello final de Fase A |
|---|---|---|---|
| `CORPUS-001` | MINOR | ABIERTO | No |
| `CORPUS-002` | MINOR | ABIERTO | **Sí — parche dirigido obligatorio, por disposición del propietario** |
| `CORPUS-003` | MINOR | ABIERTO | No |
| `CORPUS-004` | MINOR | ABIERTO | No |
| `CORPUS-005` | OBSERVACIÓN | ABIERTO | No |

**En aquel corte, las cinco permanecían `ABIERTO`.** Ninguna se cerró ni pasó a
`PARKED` en esa auditoría histórica. Esta frase no describe el estado actual.

#### Disposición sobre `CORPUS-002`

En aquel corte, `CORPUS-002` quedó **autorizado para un parche dirigido antes del sello final de la Fase A**.
La autorización alcanza al defecto reproducido y a su misma clase; no reabre una auditoría
general del corpus, de D2, de D3 ni de `0032`.

Esta disposición es una **decisión del propietario del registro**, posterior y externa al
informe. Conforme a la regla 5 de §5, **no** modifica retrospectivamente el veredicto del
auditor —que clasificó las cinco diferencias como no bloqueantes— ni la severidad `MINOR`
que asignó. Ambos se conservan tal como fueron emitidos.

Los otros cuatro hallazgos son **no bloqueantes para el sello**.

#### Lo que no cambió

* Ningún hallazgo `CERRADO` cambió de estado ni de alcance.
* `TIMESTAMP-CALENDAR-001` sigue `PARKED`. `CORPUS-003` afecta al **alcance de su evidencia
  dentro del corpus**, no a la ambigüedad normativa, que sigue esperando decisión de D2.
* Los 23 `GATE` siguen intactos: `M-17`, `REAUDIT-002`, `REAUDIT-003`, `GATE-PG-FASE-B`,
  `GATE-D3-29-01`…`-10` y `F-1`…`F-9`. La reauditoría **no** alcanzó PostgreSQL y su
  veredicto no cierra, no satisface ni debilita ninguno de ellos.
* `IMP-016` **no** se creó.
* `IMP-017` sigue `CERRADO`: `CORPUS-004` describe una laguna de **cobertura del corpus** en
  la capa `identity_binary`, no una reapertura.
* `REPATCH-001` y `REAUDIT-001` siguen `CERRADOS`: `CORPUS-005` no reabre el primero, y la
  reauditoría generalizó el segundo a su clase sin encontrar fallo.
* El total de **38 identificadores** incorporados en §7.2 pertenece a la revisión de
  2026-09-06 y no se altera. Los recuentos de la cabecera sí quedan actualizados: abiertos
  **7 → 12**, `Parked` 1 y `Gates` 23 sin cambio.
* No se modificó el corpus, `0032`, D1–D4 ni el verificador V1. Los conjuntos protegidos se
  verificaron idénticos antes y después: 19/19, 4/4, 6/6, los 39 archivos del corpus y el
  sello vigente de la Fase A 38/38.

#### Estado de la Fase A

**En aquel corte, la Fase A todavía no se declaraba sellada.** Quedaban pendientes el
parche dirigido de `CORPUS-002` y su verificación limitada a ese defecto y a su misma
clase. §7.11 contiene la evidencia posterior que supera esta disposición histórica.

**No se solicita rediseño, ampliación general ni nueva auditoría global**, que quedan fuera
de alcance. No procede una décima ronda general.

### 7.8 Registro del parche dirigido de `CORPUS-002` — 2026-09-07

> **CORTE HISTÓRICO SUPERADO.** Los estados de esta subsección son transiciones
> registradas el 2026-09-07, no estados vigentes. Para el cierre independiente
> posterior de `CORPUS-002`, `CORPUS-006` y `CORPUS-007`, ver §7.11 y la tabla
> autoritativa de §1.

Ningún hallazgo se cerró en esta revisión. Cuatro cambios, todos de estado o de alta.

1. **Dos estados nuevos en §0:** `PROPUESTO` —candidato señalado por quien lo encontró, sin
   reproducción independiente— y `PARCHEADO` —defecto con corrección aplicada, pendiente de
   verificación—. El segundo existía de hecho y se registraba como `ABIERTO` con una nota,
   lo que ocultaba la diferencia entre «nadie lo ha tocado» y «está corregido pero nadie lo
   ha comprobado».

2. **`CORPUS-002`: `ABIERTO` → `PARCHEADO`.** Parche aplicado el 2026-09-07, sellado
   `20/20 OK`, corpus de 291 a 293 vectores y sello de 38 a 39 entradas. La nota bajo la
   tabla de §1 recoge la corrección declarada, la búsqueda de clase y las dos desviaciones
   que el propio implementador declaró. **No pasa a `CERRADO`:** quien parchea no cierra.

3. **`CORPUS-006`: alta como `PROPUESTO`.** Lo señaló el implementador del parche y no lo
   registró. Se le da fila para que no repita el modo de fallo de `D-7 (0904)`, que
   desapareció cinco rondas detrás de una colisión de identificador. No cuenta como abierto
   ni como descartado hasta que la reauditoría limitada lo resuelva.

4. **Tres pendientes nuevos en §6:** la verificación independiente del parche, la resolución
   de `CORPUS-006`, y la cuestión de si sobrevive alguna verificación estructural sobre el
   manifest ya serializado tras mover la decisión al productor.

Recuentos de cabecera actualizados: 12 abiertos → 11 abiertos, 1 parcheado, 1 propuesto.

### 7.9 Registro del artifact real de Greenbone — 2026-09-07

Ningún cambio de estado. Dos altas informativas.

1. **Artifact registrado en la cabecera.** Export real de Greenbone/OpenVAS, GVM 22.7, XML
   nativo, 2.152.807 bytes, 216 resultados sobre 8 hosts, SHA-256
   `22d7325b40a9f448f5201b4ec29be74dc0767553150a3130aa65c158ae2209cf`. Procede de un
   laboratorio doméstico propio, sin datos de cliente. Custodiado con permisos `700`/`600` y
   sello propio `GREENBONE-ARTIFACT.sha256`, fuera del repositorio. **No consumido**: su
   inspección pertenece a la fase posterior al sello de la Fase A.

2. **Pendiente nuevo en §6: representación de puerto en Greenbone.** La inspección
   estructural preliminar del artifact detectó doce filas con el centinela `general/tcp` o
   `general/icmp`. Es una tercera forma de representar la ausencia de puerto, distinta de la
   celda vacía de Qualys y de los estados `EMPTY`/`ABSENT` que ejercitan los vectores
   sintéticos. Se registra ahora para que no se pierda entre el sello de la Fase A y el
   encargo de Greenbone.

Observación de método, sin ID propio: esta es la primera divergencia de representación del
expediente **detectada por datos reales y no por análisis**. Confirma el límite declarado en
§3.1 del encargo de Fase A y en el patrón «defecto solo visible en SQL» de §4: hay clases de
diferencia que ninguna revisión documental ni ningún vector sintético puede anticipar.

### 7.10 Incorporación de la reauditoría limitada de `CORPUS-002` — 2026-09-09

> **CORTE HISTÓRICO SUPERADO.** Esta subsección registra el resultado limitado
> disponible en ese momento. El cierre independiente posterior de
> `CORPUS-002`, `CORPUS-006` y `CORPUS-007` está en §7.11 y es el estado vigente.

Veredicto de la reauditoría independiente del parche: **`NEEDS CORPUS-002 REPATCH`**.
Expediente `2026-09-07-corpus-002-limited-reaudit/`, 37/37 OK. Auditor declaró
independencia: no implementó el parche, sesión nueva, sin contexto heredado.

**Lo que el parche resolvió y queda verificado.** Gramática desacoplada del host con cero
discrepancias en 49 entradas contra un oracle independiente que calcula el conjunto completo
de violaciones sin cortocircuitar; NFC y NFD como cadenas distintas, sin reescritura;
contención 13/13 reconstruida con `realpath`+`commonpath`; 291/291 casos históricos byte a
byte idénticos; un solo `portable_manifest_sha256` en 16 ejecuciones; `DET-011`/`DET-012`
detectando seis mutaciones con atribución limpia. **Nada de esto se toca.**

**Por qué falla igualmente.** `CORPUS-007`: la decisión se movió al productor y con ella
desapareció la red de seguridad aguas abajo. Cobertura 0,201 %.

**Cambios de estado aplicados en esta revisión**

1. `CORPUS-006`: `PROPUESTO` → `ABIERTO`, confirmado por ejecución, `NONBLOCKING`.
2. `CORPUS-007`: alta, MINOR, `ABIERTO`, **bloqueante para el cierre de `CORPUS-002`**.
3. `CORPUS-008`: alta, OBSERVACIÓN, `ABIERTO`, `NONBLOCKING`.
4. `CORPUS-009`: alta, MINOR, `ABIERTO`, **bloqueante para el sello de Fase A**. Asignado por
   el propietario del registro, con regla de agrupación: toda instancia nueva de la clase en
   otro `.json` sellado queda comprendida por este ID.
5. `CORPUS-002`: permanecía `PARCHEADO` en este corte histórico, con el resultado de la verificación anotado. **No
   vuelve a `ABIERTO`**: su corrección sigue aplicada y verificada en su parte gramatical; lo
   que impide el cierre es `CORPUS-007`.

**Disciplina del auditor, registrada como precedente.** Tres aciertos de método que conviene
conservar: (a) refutó uno de sus cuatro preliminares —`PATH_NOT_CANONICAL` no pertenece al
patrón de prueba vacua porque ninguna de las 50 clases de `DET-011` lo declara— y lo publicó
como resultado válido en lugar de encajarlo en el patrón que tenía a mano; (b) no preasignó
identificadores: `CORPUS-007` y `CORPUS-008` se asignaron al escribir el informe, tras
confirmar por ejecución; (c) cerró la clase con datos —502 801 cadenas contra los quince
códigos— demostrando instancia única en vez de suponerla. Declaró además tres artefactos
propios y los revirtió, con el hash del árbol devuelto a `8e4fa738…`.

**Repatch consolidado detenido.** El encargo posterior de `CORPUS-006`/`-007`/`-009` devolvió
`BLOCKED` antes de editar, por la ambigüedad `/tmp/x`. Cero archivos creados o modificados,
untracked 46/46 con manifest idéntico, `docs/FINDINGS.md` intacto. Ver §6.

**Patrones actualizados (§4).** `CORPUS-007` se añade a «cierre de instancia sin cierre de
clase»: el parche corrigió la causa raíz y abrió un hueco aguas abajo. `CORPUS-006` y
`CORPUS-009` se añaden a «acoplamiento al entorno»: la misma clase alcanza artefactos
sellados distintos del manifest.

### 7.11 Cierre de la clase de JSON sellados — 2026-09-09

Reauditoría independiente del parche consolidado. Veredicto **`NEEDS PATCH`**. Informe
`CORPUS-SEALED-JSON-INDEPENDENT-REAUDIT.md`, SHA-256
`ecbaa73ced021b66284c6089a5927cfef24e6c9a947e2031197becbfb104f36f`, expediente
`DELIVERY.sha256` 21/21 OK. Auditor declaró independencia: sesión nueva, no implementó el
parche.

**Cambios de estado aplicados**

1. `CORPUS-002` → **CERRADO**. Gramática 49/49 contra oracle independiente, contención
   13/13, 15 bypasses rechazados. Su cierre estaba condicionado a `CORPUS-007`.
2. `CORPUS-006` → **CERRADO**. Diagnósticos saneados en origen; 22 mutaciones sin filtrar
   ninguna ruta.
3. `CORPUS-007` → **CERRADO**. Cobertura del 0,201 % al 100 %; las cuatro mutaciones que
   lo definían, todas detectadas. Decisión del propietario: el auditor lo dejó a su
   criterio; se cierra con constancia, y la clase permanece abierta bajo `CORPUS-009`.
4. `CORPUS-009` → **PARKED**, con el perímetro exacto documentado en §1.
5. `CORPUS-008` sigue `ABIERTO`, `NONBLOCKING`.

**Regla de salida aplicada.** Cuarta ronda sobre la misma clase —`CORPUS-002`, `-006`,
`-007`, `-009` describen el mismo defecto en cuatro lugares—. Por decisión del propietario
del registro no se abre una quinta iteración: se registra el límite, se sella la Fase A con
la deuda declarada y el trabajo continúa con los artifacts reales.

**Lo que este cierre no es.** No es que el control funcione. Es que **su perímetro está
escrito**: protege frente a dependencias de raíz, `TMPDIR` y `cwd`; no protege frente a
usuario, host, `HOME`, locale ni zona horaria. Una garantía con límite conocido es
preferible a una que se creía completa, y era esto último lo que había antes de esta
reauditoría.

**Disciplina del auditor, registrada como precedente.** Formuló cuatro hipótesis
refutables antes de ejecutar y las probó todas; explicó la discrepancia numérica del
informe del implementador en vez de ajustarla —15 247 frente a 15 665 = 412 de conformance
degradado más 6 de manifest—; determinó `GLOBAL_PYTEST_FAILURES_INHERITED` por
construcción, sin ejecutar la suite prohibida; y declaró **ocho errores propios**, entre
ellos una mutación mal construida —`repr()` de `OSError` omite el `filename`— que habría
producido un falso hallazgo.

**Material real incorporado.** Este párrafo registraba el estado al 2026-09-09: tres
artifacts custodiados y todavía no consumidos. El estado vigente al 2026-09-12 está en la
cabecera y §7.16: se inspeccionaron dos perfiles Qualys, Greenbone XML y Tenable CSV, cada
uno en expediente sellado. La cola histórica Qualys → Greenbone → Tenable quedó agotada.

### 7.12 Inspección del primer artifact real — Qualys, 2026-09-10

Primera fase de descubrimiento del expediente. No es verificación: no había respuesta
correcta conocida. Expediente `2026-09-10-qualys-artifact-inspection/`.

**Resultado principal.** Los 992 registros del artifact real **no pueden procesarse**:
su firma de 28 columnas no coincide con el descriptor candidato de 33, lo que según
D2 §13.2 produce `UNSUPPORTED_SOURCE_CONTRACT` y **abstención del lote completo**. La
inspección distingue correctamente esa abstención de `NOT_PROCESSABLE`: sin envelope no
se alcanza ese estado, de modo que el recuento no es «992 no procesables» sino «992 en
abstención».

**Causa determinada fuera del código.** Las siete columnas ausentes dependen del modo
`Include trending` de la plantilla de Qualys, desmarcado por defecto en `Technical
Report`, que es plantilla de sistema. Se verificó en la consola: no existe casilla por
columna, es un modo del informe.

**Hallazgo no anticipado.** Un segundo export del mismo escaneo con trending activado
produce **196 registros en vez de 992**, todos `Type = Vuln`, con 60 claves que no
aparecen en el primero. Los dos perfiles no son el mismo conjunto con más columnas:
responden a preguntas distintas. Ese hecho no lo anticipó nadie y solo apareció al
generar el segundo export.

**Altas.** `QUALYS-001` MAJOR, `QUALYS-002` MAJOR, `QUALYS-003` OBSERVACIÓN. Los tres
propuestos por la inspección o derivados de ella, aplicados por el propietario.

**Tres pendientes nuevos en §6:** el contrato de columnas mínimas, el comportamiento en
producción ante un export incompleto, y la inspección del artifact con trending.

**Lo que esto confirma sobre el método.** Nueve rondas de auditoría documental, 293
vectores sintéticos y cuatro reproducciones independientes de
`qualys_source_occurrence_fingerprint_v1` verificaron que la fórmula era correcta.
Ninguna podía detectar que **su entrada obligatoria no existe en el export real**,
porque todas verificaban la fórmula, no la disponibilidad de sus insumos. El primer
contacto con datos reales lo encontró en la primera pasada.

### 7.13 Inspección del segundo perfil de Qualys — con trending, 2026-09-10

Segunda inspección de descubrimiento. Expediente `2026-09-10-qualys-trending-inspection/`.
No repite la primera: la toma como entrada y amplía.

**El ancla funciona.** `Last Detected` poblada en 196/196, formato inequívoco, `First ≤ Last`
en todos, y los ocho componentes del occurrence fingerprint derivables sin inventar nada.
Es la respuesta afirmativa a la pregunta que motivó la inspección. `QUALYS-006`, cerrado.

**Pero el descriptor de 33 columnas no es generable.** `33 = 28 − 2 + 7`, y los dos
conjuntos son mutuamente excluyentes: los siete campos de trending solo existen con el modo
activo, y ese modo elimina `Result Errors` y `Result Debug`. **Ningún export real de Qualys
es procesable hoy**: el de 28 columnas por siete faltantes, el de 36 por tres sobrantes.
`QUALYS-001` sube a `CRÍTICO`.

**Una hipótesis del propio auditor quedó refutada.** Predijo que el perfil con trending
podría perder vulnerabilidades confirmadas. No las pierde: los 136 `Vuln` están íntegros y
además aporta 60 de escaneos anteriores. Lo declaró como refutación, no lo encajó en el
marco que ya tenía. `QUALYS-002` se precisa con ese dato.

**Dos candidatos que nadie pidió.** `QUALYS-004` se propuso aquí por una lectura errónea:
la inspección Greenbone demostró después que `Type` sí tiene destino en
`definition.source_type`, por lo que quedó `DESCARTADO`. `QUALYS-005` sí permanece: migrar
de un perfil a otro reintroduce el 100 % de los `Vuln` como ocurrencias nuevas, porque
`last_seen_at` procede de fuentes distintas. Es decir: **corregir la configuración según
se le indique al cliente duplica su historial**.

**Altas históricas.** Se propusieron `QUALYS-004` y `QUALYS-005`; el primero fue después
`DESCARTADO` y el segundo permanece `MAJOR`. `QUALYS-006` cerró como hecho positivo,
`QUALYS-001` se reclasificó a `CRÍTICO` y `QUALYS-002` se precisó.

**Estado del problema.** Completamente caracterizado y **sin decidir**, que es lo que
correspondía a una fase de descubrimiento. La decisión del perfil canónico pasa a §6 como
pendiente normativo, con los cinco datos que la condicionan.

**Nota de método.** Dos inspecciones, cuatro artifacts medidos, cinco hallazgos nuevos y un
bloqueante, en dos días. Frente a nueve rondas de auditoría documental que verificaron
correctamente una fórmula cuya entrada obligatoria no existe en el mundo real. La diferencia
no es de rigor: es de si se mira el papel o el dato.

### 7.14 Inspección del artifact real de Greenbone — 2026-09-10

Tercera inspección de descubrimiento. Expediente
`2026-09-10-greenbone-artifact-inspection/`, 11 archivos, sello 9/9 OK, informe SHA-256
`3e6e5bfd30de74e557d9339dd79c57f37c07c6508b5b4f0527005d299dd7cab0`.

**`QUALYS-004` descartado, y el error era del registro.** La fila la redactó el propietario
a partir de un resumen de sesión, no del informe sellado de la inspección de trending. Sus
dos fundamentos son falsos y el auditor los refutó con cuatro citas literales verificadas,
incluida la del expediente sellado que la propia fila invocaba como evidencia. `Type` sí
tiene receptor declarado: `definition.source_type`. Se descarta, no se reformula: no queda
afirmación que preservar.

**Altas y corrección posterior.** `GB-001` OBSERVACIÓN — ningún campo semántico tiene
proyección tipada ni entra en identidad, que es el único sentido en que la lectura estrecha
de `QUALYS-004` era cierta, y lo es para todos los campos por igual, no solo para `Type`.
`GB-002` MAJOR — la completitud declarada. `GB-003` se registró inicialmente como
`CERRADO`, pero el propietario lo corrigió a `GATE` en §7.15 porque la estabilidad
longitudinal de `result/@id` no fue medida. `GB-004` MAJOR — la firma exacta no tenía forma
aplicable a XML.

**El hallazgo de mayor alcance.** El artifact declara ser una vista filtrada: 216 de 2 127,
con `levels=chml min_qod=70`. Y lo declara **de forma legible por máquina**, cosa que Qualys
no hace en ninguno de sus dos exports. Tres escáneres, tres maneras de no entregar el
conjunto completo, y solo una de ellas lo dice. Eso convierte D4 en una pregunta distinta:
no «cuál perfil aceptamos», sino **«puede el contrato saber si tiene el conjunto completo»**.

**Para D1, la respuesta era doble con las dos fuentes entonces comparadas.** Qualys y
Greenbone permitían un núcleo común semántico, pero el mecanismo que reconoce el contrato
fuente —firma exacta de columnas— no tenía forma aplicable a XML, y dos campos de
`integrity` declarados obligatorios no tenían origen inequívoco en ese formato. La
inspección posterior de Tenable refutó la idea de un mínimo común físico universal; véanse
`TENABLE-004` y §7.16.

**Corrección factual posterior de este párrafo.** La afirmación «47 `Log`» fue un error de
transcripción. El expediente Greenbone sellado demuestra **0 resultados `threat=Log`**;
`levels=chml` excluye `Log`. La reformulación de `QUALYS-004` con severidad menor tampoco
procedía: era una forma de salvar el hallazgo sin evidencia para hacerlo.

**Nota de método.** El informe existió primero solo en la salida de la sesión; el expediente
no estaba en disco y hubo que rehacerlo. Junto con el origen de `QUALYS-004`, son dos
instancias del mismo patrón, añadido a §4: **la salida de una sesión no es un artefacto**.

### 7.15 Correcciones del propietario a las filas de Greenbone — 2026-09-11

Tres correcciones aplicadas por el propietario del registro **antes** de lanzar la
inspección de Tenable. Ninguna procede de evidencia nueva: proceden de revisar con más
cuidado la evidencia que ya existía.

1. **`GB-003`: `CERRADO` → `GATE`.** Se registró como cerrado un hallazgo cuyo informe de
   origen declaraba **dos reservas `DESCONOCIDO`**. La inspección confirmó que `result/@id`
   es único **dentro de un artifact**; su estabilidad longitudinal —entre exportaciones y
   entre escaneos— no se midió y no puede medirse con un solo artifact. Llamarlo
   «identificador fuerte» y cerrarlo era prematuro: un UUID aleatorio que cambiara al
   reexportar sería inutilizable y **no reconstruible**. Criterio de avance registrado.

2. **`GB-002`: precisado.** El hallazgo es la ausencia de un lugar donde registrar el
   alcance declarado, **no** que un artifact filtrado sea una importación inválida. Una
   vista filtrada puede ser un caso de uso legítimo; lo que falta es que el sistema pueda
   saber que lo es.

3. **`GB-001`: precisado.** No se considera defecto demostrado. Es una característica
   declarada del diseño de D3 §3.1 y se registra como material para una decisión futura
   sobre consulta y filtrado.

**Nota de método.** Las tres correcciones nacen del mismo lugar que el descarte de
`QUALYS-004`: el propietario redactó filas con más seguridad de la que la evidencia
sostenía. La diferencia es que esta vez se detectaron **antes** de que otra sesión las
usara como entrada. Refuerza el patrón de §4: una fila del registro debe decir exactamente
lo que el informe sellado demuestra, ni más ni menos, y una reserva `DESCONOCIDO` del
informe **nunca** puede desaparecer al registrarla.

### 7.16 Inspección Tenable y consolidación multiescáner — 2026-09-12

El expediente `2026-09-11-tenable-artifact-inspection/` quedó sellado 10/10. Su informe
principal tiene SHA-256
`cda46aab01a4677ee91686e382bade044624779df2f18eb8368dd775f1664c6c`.
La consolidación usó además los expedientes Qualys sin/con trending y Greenbone; sus cuatro
manifests iniciales y finales son idénticos. No se tomaron resúmenes de conversación como
evidencia.

**Hechos Tenable.** El artifact contiene 1 019 registros, 30 columnas, 353 plugins y 3
hosts. Tiene tres secuencias UTF-8 truncadas y 44 code points no ASCII válidos. No declara
completitud, no contiene IP ni ancla temporal de observación, usa `Port = 0` en 758 filas y
produce 544 tuplas candidatas de Finding/exposición. Las 475 rows adicionales se explican
por CVE desnormalizado o evidencia variante. Ninguna identidad candidata depende de fila,
archivo, ruta, batch o importación.

**Altas permanentes.** Se asignaron `TENABLE-001`…`TENABLE-005` sin reutilizar IDs.
`TENABLE-001` permanece `ABIERTO` y bloquea la publicación del CSV medido;
`TENABLE-002` queda `GATE` porque el modelo muchos-a-uno exige evidencia publicable;
`TENABLE-003`, `TENABLE-004` y `TENABLE-005` quedan `PARCHEADO`, pendientes de revisión
independiente e implementación.

**Decisiones del propietario incorporadas.** D2 0.5, D3 0.5 y D4 0.8 documentan, sin
programar: contratos scanner×formato×perfil×versión; niveles
`CUSTODIABLE→CANONICALIZABLE→PUBLISHABLE`; completitud
`COMPLETE/PARTIAL/UNKNOWN`; reconocimiento determinista; raw slices CSV/XML;
decodificación por campo; versiones identitarias y de occurrence separadas; estrategias
`STRONG_SOURCE_OCCURRENCE_ID`, `OBSERVED_AT_FINGERPRINT` y `NONE`; selectores de activo
source-scoped; extensiones tipadas; `Port=0→NOT_APPLICABLE`; y prohibición de inferencias
negativas sin scopes completos comparables.

**Efecto inmediato y límite.** El parche corrige la norma, no la implementación.
`CanonicalSecurityObservationV1`, los golden vectors y `0032` permanecen congelados. No
existen todavía manifests/bindings productivos para estos cuatro perfiles. Un archivo
Tenable completo, otro formato Tenable o un scanner no analizado requerirá inspección y un
`SourceContractKey` propio; no exige rediseñar el núcleo universal, pero sí programar y
validar el adapter/manifest concreto antes de publicar.

**Revisión externa.** La confirmación final de Claude no se obtuvo por límite de uso. No se
oculta ni se reemplaza por una aprobación ficticia: este parche se entrega para nueva
reauditoría independiente y ningún elemento `PARCHEADO` pasa a `CERRADO` por esta revisión.

### 7.17 Reauditoría externa multiescáner y parche dirigido — 2026-09-12

> **CORTE HISTÓRICO SUPERADO.** Esta subsección registra el primer parche y su
> estado antes de la reauditoría sustantiva. Los estados vigentes de
> `AUD-MS-001`…`AUD-MS-007` están en §1 y la disposición posterior en §7.18.

La reauditoría read-only de Codex verificó los cuatro expedientes sellados, la
propuesta v0.2, D1–D4, `FINDINGS.md` y `tools/`. Su veredicto fue
`NEEDS DOCUMENT PATCH`; el informe preservado tiene SHA-256
`184843976fc7ef36cdffbec5caf5dc279f3cb375739d3ed687b52a48cfc30d48`.
Registró siete hallazgos nuevos, `AUD-MS-001`…`AUD-MS-007`: dos críticos,
cuatro major y un minor. Este parche los deja `PARCHEADO`, nunca `CERRADO`,
hasta una nueva verificación independiente.

**Correcciones.** D2 fija un único raw slice exacto y desacopla occurrence de
la versión técnica del manifest; D3 separa expresamente la semántica congelada
de `0032` de los contratos futuros; D4 elimina la orden de implementar el
descriptor Qualys imposible; el perfil Qualys sin trending queda en
`occurrence_strategy=NONE`; este registro marca los snapshots históricos y
adopta claves cualificadas para IDs colisionados.

**Búsqueda del mismo patrón — resultado de aquel intento, corregido por §7.18.**
La revisión cubrió las apariciones de
`raw_record_sha256`, `manifest_version` en fórmulas de occurrence,
`occurrence_semantics_key/version`, `QUALYS_SCAN_REPORT_CSV_V1`, referencias a
implementar manifest Qualys, estados `PARCHEADO/CERRADO` de `CORPUS-002/-006/-007`
y colisiones `B-1`, `M-1`, `D-7` en D2, D3, D4 y este registro. Las fórmulas y
vectores congelados se conservaron. La afirmación de aquel intento de que no
quedaba otra orden vigente de implementar el descriptor imposible fue refutada
por la reauditoría sustantiva: D3 §§4.2 y 29 todavía la contenían. También
permanecían expectativas incompatibles de occurrence en D3 §21 y el corte de
Corpus §7.7 sin rótulo. Este párrafo preserva la cronología, no certifica el
parche final.

**Disposición de `tools/`.** El árbol untracked conserva 48 archivos históricos
del verificador/corpus de `0032` (29 Python, 12 JSON, 5 Markdown y 2 manifests
SHA; 1 002 787 bytes), sin symlinks ni nombres indicadores de secretos en la
inspección read-only. Sus seals internos verifican, pero prueban el corpus
histórico, no la norma multiescáner actual ni artifacts de scanners. Permanece
fuera de Git, no se ejecuta ni se modifica en este parche. Si se decide
versionarlo, será un paquete de evidencia histórica separado e inmutable, con
procedencia, commit/document hashes y regla explícita de precedencia; nunca se
presentará como tooling operativo vigente.

### 7.18 Reauditoría sustantiva externa y parche final dirigido — 2026-09-13

> **CORTE HISTÓRICO SUPERADO.** Esta subsección conserva los estados del
> 2026-09-13. Los estados autoritativos vigentes están en §1 y su evidencia
> independiente posterior, junto con el microparche de D2 §14.1, en §7.19.

La reauditoría sustantiva independiente del 2026-09-12 se conserva en
`/home/dfierro/audits/tivm-core-v2/external-multiscanner-document-reaudit-20260912/tivm-multiscanner-document-reaudit-substantive-20260912.md`,
SHA-256 `2f2612c97cd93a5477d4e478b2de06229983e37b97a3bafdde97efa2611cbdc0`.
Su veredicto fue `NEEDS DOCUMENT PATCH`. Confirmó externamente el cierre
documental de `AUD-MS-001`, `AUD-MS-004`, `AUD-MS-006` y `AUD-MS-007`; por eso
figuran `CERRADO` en §1. No son autocierres de este parche.

La misma reauditoría dejó pendientes `AUD-MS-002`, `AUD-MS-003` y `AUD-MS-005`.
El parche final se limita a D3 y este registro:

1. **`AUD-MS-002` — `PARCHEADO`.** D3 §§6.5, 21 y 27.1 rotulan la regla de
   manifest en occurrence como **HISTÓRICO CONGELADO — 0032/V1 — NO REUTILIZABLE
   EN CONTRATOS FUTUROS**. D3 §21 prueba para contratos futuros la invariancia
   de occurrence ante cambios técnicos compatibles y la transición explícita
   cuando cambia `occurrence_semantics_version`, conforme a §33.2.
2. **`AUD-MS-003` — `PARCHEADO`.** §7.7 se marca
   **CORTE HISTÓRICO SUPERADO**. Sus estados quedan expresamente situados en
   2026-09-07 y remiten a §7.11; `CORPUS-002`, `CORPUS-006` y `CORPUS-007`
   continúan `CERRADO` en el estado autoritativo de §1.
3. **`AUD-MS-005` — `PARCHEADO`.** D3 §§4.2, 19, 29 y 30 retiran el mandato de
   crear `QUALYS_SCAN_REPORT_CSV_V1`. El descriptor de 33 columnas queda como
   **HISTÓRICO NO IMPLEMENTABLE — NO CONSTITUYE MANIFEST OPERATIVO**; ningún
   binding productivo puede usarlo. Cada formato/perfil real exige contrato
   separado, evidencia y conformidad propias. La nota histórica de §6 y la
   afirmación errónea de §7.17 se alinean con ello.

En aquel corte, estos tres estados seguían `PARCHEADO`, pendientes de
reauditoría final independiente. Esta frase no describe el estado actual. No
se asignó `AUD-MS-008`: los residuos pertenecían a los tres hallazgos ya
existentes. D1, D2 y D4 permanecieron read-only en aquel parche; ninguna
decisión de este registro aprueba implementación ni reanuda `0032`.

### 7.19 Reauditoría final independiente y microparche D2 — 2026-09-16

> **CORTE HISTÓRICO SUPERADO.** Esta subsección conserva el estado anterior a la
> reauditoría final reducida de `AUD-MS-005`. El estado autoritativo vigente y
> la separación entre cierre documental, deuda operativa y capacidades
> diferidas están en §7.20.

La reauditoría final independiente de Claude se conserva en
`/home/dfierro/audits/tivm-core-v2/external-multiscanner-final-document-reaudit-20260916/claude-final-multiscanner-document-reaudit-20260916.md`,
SHA-256 `bcdeaffdb626bf2c6ff29838e9ee74db1c5e86142faa98d985d8fb3f7ea6b5dd`.
Su veredicto fue `NEEDS DOCUMENT PATCH`: confirmó el cierre de `AUD-MS-002` y
`AUD-MS-003`, mantuvo sin regresión los otros cuatro cierres y dejó
`AUD-MS-005` en `PARCHEADO` por una única reserva residual en D2 §14.1.

**`AUD-MS-002` — cierre administrativo.** La auditoría confirmó que las
versiones técnicas están separadas de la semántica de occurrence; un cambio
técnico compatible conserva occurrence; un cambio de
`occurrence_semantics_version` exige transición explícita; las fórmulas
`0032/V1` están congeladas inequívocamente; D3 §§21 y 33.2 son coherentes; y
las dos preimágenes V2 fueron reproducidas de forma independiente. Con esa
evidencia externa, el estado vigente pasa a `CERRADO`.

**`AUD-MS-003` — cierre administrativo.** La auditoría confirmó que
`CORPUS-002`, `CORPUS-006` y `CORPUS-007` están actualmente `CERRADO`, que sus
estados anteriores solo aparecen en cortes históricos expresamente superados
y que no queda ninguna afirmación no calificada que los presente como abiertos
en el presente. Se conserva toda la trazabilidad y el estado vigente pasa a
`CERRADO`.

**`AUD-MS-005` — permanece `PARCHEADO`.** D3 ya había eliminado todos los
mandatos operativos sobre el descriptor imposible y Claude confirmó que
`QUALYS_33_COLUMN_MANIFEST_REQUIRED=False`,
`QUALYS_HISTORICAL_PROFILE_IS_OPERATIVE=False` y
`QUALYS_REAL_PROFILES_REQUIRE_SEPARATE_CONTRACTS=True`. Claude identificó la
reserva residual de D2 §14.1; D2 0.7 la corrige al declarar el descriptor de 33
columnas exclusivamente histórico, no implementable y no operativo. El cierre
requiere una última reauditoría independiente reducida a D2 §14.1 y la
coherencia D2↔D3. El autor de este microparche no declara el hallazgo cerrado.

Matriz autoritativa en ese corte histórico:

| Hallazgo | Estado |
| --- | --- |
| `AUD-MS-001` | `CERRADO` |
| `AUD-MS-002` | `CERRADO` |
| `AUD-MS-003` | `CERRADO` |
| `AUD-MS-004` | `CERRADO` |
| `AUD-MS-005` | `PARCHEADO` |
| `AUD-MS-006` | `CERRADO` |
| `AUD-MS-007` | `CERRADO` |

No se crea `AUD-MS-008`. Este microparche modifica únicamente D2 y este
registro, no aprueba implementación y no reanuda `0032`.

### 7.20 Cierre controlado del ciclo documental multiescáner — 2026-09-16

La reauditoría externa final, reducida y read-only de `AUD-MS-005` se conserva
en
`/home/dfierro/audits/tivm-core-v2/external-multiscanner-final-document-reaudit-20260916/claude-aud-ms-005-final-reaudit-20260916.md`,
SHA-256 `efef1c04a2fa142466337cf6c6f808f756acadf6160a78d16275acfe9716b48d`.
Su veredicto literal es:

```text
AUD-MS-005 FINAL RE-AUDIT PASSED
```

**Alcance y conclusión.** La revisión del 2026-09-16 se limitó a
`AUD-MS-005`, comprobó la integridad de `FINDINGS.md` y D1–D4, leyó D2 §14.1 y
contrastó su coherencia con D3. Confirmó que la corrección elimina la última
contradicción sobre `QUALYS_SCAN_REPORT_CSV_V1`: las 24 apariciones del
descriptor quedaron clasificadas, sin contradicción residual, y los seis
criterios booleanos del informe se cumplieron. D2, D3 y D4 conservan el
descriptor únicamente como referencia histórica no implementable; los
perfiles Qualys reales requieren contratos separados. La disposición
administrativa es `AUD-MS-005 → CERRADO`. No se requiere una nueva ronda
documental del contrato multiescáner.

Matriz autoritativa vigente del ciclo documental:

| Hallazgo | Estado | Disposición |
| --- | --- | --- |
| `AUD-MS-001` | `CERRADO` | Definición única futura de `raw_record_sha256`; legado limitado a `0032` |
| `AUD-MS-002` | `CERRADO` | Versiones técnicas separadas de semántica de occurrence |
| `AUD-MS-003` | `CERRADO` | Estados históricos del Corpus identificados como cortes superados |
| `AUD-MS-004` | `CERRADO` | Colisiones de IDs preservadas mediante claves cualificadas |
| `AUD-MS-005` | `CERRADO` | Veredicto `AUD-MS-005 FINAL RE-AUDIT PASSED` |
| `AUD-MS-006` | `CERRADO` | Qualys sin trending permanece no publicable y sin tiempo inventado |
| `AUD-MS-007` | `CERRADO` | `tools/` permanece evidencia histórica fuera de Git |

Este cierre distingue tres planos:

| Plano | Estado vigente | Alcance |
| --- | --- | --- |
| Parche normativo y ciclo documental multiescáner | **CERRADO** | D2, D3 y D4 tienen disposición documental suficiente; los siete `AUD-MS-*` están cerrados por evidencia independiente |
| Implementación y operación | **PARCIAL** | `D-8` (`PIPELINE_VERSION_MISMATCH`) está cerrado técnicamente; permanecen abiertos la validación operativa Tenable, la implementación y conformidad real de `0032`, Snapshot V2 y todos los gates preproducción |
| Capacidades posteriores al baseline inmediato | **DIFERIDO** | reglas universales, resolver exacto, drift, Machine Learning, adapters y manifests productivos por perfil, y decisión condicionada de dividir `0032` |

Permanecen expresamente sin satisfacer: el verificador offline independiente,
el corpus privado o anonimizado de Qualys, Tenable y Greenbone/OpenVAS,
property-based testing, el presupuesto de rendimiento, la medición de locks,
la política de retención, las métricas operativas por tenant, el runbook de
issues, la decisión sobre firma externa y paquete exportable, la totalidad de
los requisitos previos al primer binding productivo, el adapter y manifest de
cada perfil Qualys real, la prueba operativa de Snapshot V2 y la evaluación de
la división de `0032`. `REAUDIT-002`, `REAUDIT-003`, `GATE-PG-FASE-B`,
`GATE-D3-29-01`…`-10`, `F-1`…`F-9`, `M-17`, `GB-003` y `TENABLE-002`
conservan sus estados y criterios. La aprobación documental no declara la
implementación lista para producción.

**Parada documental.** No se realizará otra ronda documental del contrato
multiescáner antes de obtener evidencia operativa de una prueba vertical
controlada. No se inicia esa prueba con este cierre.

### 7.21 Cierre temporal de Importaciones v2 — vertical OpenVAS, 2026-09-24

**Resultado.** La vertical OpenVAS CSV funciona de extremo a extremo con datos reales y queda
comprometida en `89ee1d7`: el archivo se reconoce, se valida, se persiste, se publica en
Assets, Definitions, Findings y Observations, y se muestra en la interfaz. Con el artifact
privado: 216 filas, 8 Assets, 108 Definitions, 208 Findings, 216 Observations, 353
asociaciones CVE; replay idéntico y reordenado sin crecimiento del dominio.

**Commits de la vertical:** 4A `d1c5c76`, 4B-0 `61d113a`, 4B-1 `50a8cd1`, 4B-2 `28c18d7`,
4C `79b8f24`, 4D `a1891da`, 4E con 4E-P2 `89ee1d7`.

**Cambios de estado aplicados**

1. `4EA-001`, `4EA-002`, `4EA-003` y `4EA-004`: alta y cierre en §3.5, con verificación
   independiente.
2. `4EA-005` y `4EA-006`: alta como `ABIERTO`, diferidos a dev.
3. `4E-DEV-001` a `4E-DEV-006`: alta como `ABIERTO`. Son observaciones que la auditoría o la
   verificación registraron sin numerar; reciben prefijo propio para no reutilizar ni
   extender la numeración `4EA-` del auditor.
4. `GATE-4F` y `GATE-ASSET-RECONCILIATION`: alta en §2.

**Decisiones técnicas registradas**

* **Identidad OpenVAS = solo IP, en todas las capas.** `0034` elimina el respaldo por
  hostname que tenía `0033`. Se hizo como aclaración preproductiva de la versión `v1`, sin
  crear versión nueva, porque no existen bindings productivos ni imports reales con este
  contrato. Registrado en D3 §33.2.2.
* **Reconciliación de activos por DHCP**, como módulo posterior en v2: activo lógico sobre
  activos contextuales, nunca por hostname automático. `GATE-ASSET-RECONCILIATION`.
* **`GATE-4F` diferido.** La validación longitudinal con un segundo escaneo real no bloquea
  el cierre temporal, pero sí el uso productivo.
* **`tools/` excluido de Git** por `.gitignore` (`b545ee2`). Se conserva como evidencia
  sellada fuera del control de versiones; no se borra, porque los sellos de Fase A y del
  verificador V1 apuntan a sus archivos.

**Roles.** Implementación por Claude Code, verificación independiente por Codex. Se respetó
la regla 2: quien parcheó no cerró.

**Fuera de este registro.** Las decisiones de negocio —plataforma de demostración, cliente,
condiciones de presentación— no se registran aquí.
