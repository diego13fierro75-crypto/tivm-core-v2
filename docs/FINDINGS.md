# FINDINGS — Registro de hallazgos

Registro único de hallazgos del fundamento universal de Ingestion `20260829_0032`
y de sus herramientas asociadas.

**Este archivo es la fuente autoritativa de los identificadores.** Auditores e
implementadores citan IDs de aquí. Nadie reasigna, renumera ni reordena
identificadores en un informe.

| Campo | Valor |
|---|---|
| Última actualización | *(fecha)* |
| Fundamento | `20260829_0032`, congelado en `a44bc84a9d8ce975882f1269bffba8394f086649` |
| Documentos normativos | D1 `2c08291d…`, D2 `29e1a9b2…`, D3 `b17aa3eb…`, D4 `f9fceb5c…` |
| Abiertos | *(ver §1)* |
| Parked | *(ver §1)* |
| Gates | *(ver §2)* |

---

## 0. Convenciones

**Estados**

| Estado | Significado |
|---|---|
| `ABIERTO` | Defecto confirmado, sin corregir |
| `PARKED` | Divergencia conservada; requiere decisión normativa antes de actuar |
| `CERRADO` | Corregido y verificado por reauditoría independiente |
| `GATE` | Diferido deliberadamente, con criterio de avance explícito |
| `DESCARTADO` | Analizado y desestimado, con justificación registrada |

**Severidades:** `CRÍTICO`, `MAJOR`, `MINOR`, `OBSERVACIÓN`.

**Reglas del registro**

1. Los identificadores son **inmutables**. Nunca se reutilizan ni se reasignan.
   `IMP-016` no existe y no debe crearse.
2. Un hallazgo solo pasa a `CERRADO` cuando una **reauditoría independiente** lo
   confirma. Un parche autoevaluado no cierra nada.
3. Al cerrar un hallazgo se registra **dónde más se buscó el mismo patrón**. Cerrar
   la instancia no cierra la clase.
4. Un hallazgo cuya base normativa sea ambigua va a `PARKED`, nunca a `CERRADO` por
   conveniencia.
5. Cada fila apunta al informe sellado que contiene la evidencia. Este archivo es un
   índice, no un sustituto de los informes.

---

## 1. Abiertos y parked — lista de trabajo

| ID | Sev. | Estado | Componente | Descripción | Evidencia |
|---|---|---|---|---|---|
| `MAJOR-1` | MAJOR | *(confirmar)* | Verificador V1 | Rutas absolutas codificadas en `default_audit_report()`; el comando primario del README falla fuera de la máquina original | Auditoría técnica del verificador |
| `MAJOR-2` | MAJOR | *(confirmar)* | Verificador V1 | `test_wrong_document_hash_is_rejected` pasa de forma vacua: no recorre `validate_frozen_sources()` | Ídem |
| `MINOR-1` | MINOR | *(confirmar)* | Verificador V1 | El manifiesto del árbol solo se reproduce forzando `LC_ALL=C`; el README no fija la colación | Ídem |
| `MINOR-2` | MINOR | *(confirmar)* | Verificador V1 | Schema cerrado solo en `issues`; claves desconocidas en el nivel superior y en `records[]` se ignoran con exit 0 | Ídem |
| `V1-003` | MINOR | ABIERTO | Verificador V1 | Anclaje a un identificador mutable: `verifier.py:15` fija `HEAD == 0560026…`; el freeze lo rompió. Mismo patrón que `MAJOR-1` | Fase A, gate inicial |
| `TIMESTAMP-CALENDAR-001` | — | PARKED | Corpus V2 / D2 | Python acepta `2026-02-30T23:59:58` como `PRESENT`. D2 §20.3 define solo el patrón léxico; §5 y §13.3 sugieren validez calendárica. Dos lecturas conformes | `phase_a/evidence/timestamp-calendar-001.json` |

**Nota sobre `MAJOR-1`, `MAJOR-2`, `MINOR-1` y `MINOR-2`:** los seis archivos del
verificador cambiaron de hash tras aquella auditoría, luego hubo un parche. Su estado
actual **no está confirmado en este registro**. Verifícalo contra el informe de la
reauditoría del verificador y actualiza la columna. No los des por cerrados sin esa
evidencia.

---

## 2. Gates — diferidos con criterio de avance

| ID | Componente | Qué difiere | Criterio de avance |
|---|---|---|---|
| `M-17` | Migración `0032` | División de la migración en revisiones separadas | Medir locks y duración del recambio de índices de `asset_identifiers`, y el efecto del ledger sobre el downgrade. Decidir por beneficio demostrado, no por tamaño |
| `REAUDIT-002` | Snapshot V2 | `parser_descriptor_sha256` y `normalizer_manifest_sha256` reciben valores sin la semántica declarada. `NULL` no es compatible: ambas son `NOT NULL` | D3 debe definir una fuente autoritativa inequívoca o redefinir formalmente las columnas. Solo entonces se autoriza cambio de schema |
| `REAUDIT-003` | Orden de colecciones | Tres criterios de orden conviviendo; sin contraejemplo dentro del dominio contractual actual | Property-based testing obligatorio antes de ampliar allowlists, namespaces, tipos de selector o alfabetos |
| `GATE-PG-FASE-B` | Corpus V2 | La Fase A no alcanza PostgreSQL. `REAUDIT-001`, `REPATCH-001` y `D-1`–`D-5` fueron exclusivos de SQL | Reejecutar el corpus completo contra PostgreSQL disposable con comparación oracle↔Python↔PostgreSQL |
| `GATE-D3-29-*` | Fundamento | Los diez gates de D3 §29 —verificador offline, corpus multi-scanner, property-based testing, presupuesto de rendimiento, medición de locks, retención, métricas, runbook, firma externa, paquete exportable | Cada uno con su criterio en D3 §29. Bloquean el primer binding productivo |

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

Veredicto final documental: **`DISEÑO APTO PARA CONGELACIÓN`**, con los 34 valores
normativos reproducidos de forma independiente.

### 3.2 Implementación

| ID | Descripción abreviada | Estado |
|---|---|---|
| `IMP-001` | Canonicalización | CERRADO |
| `IMP-002` | Envelope cerrado | CERRADO |
| `IMP-003` | Identidades | CERRADO (dependía de `REAUDIT-001`) |
| `IMP-004` | Finding / occurrence identity | CERRADO |
| `IMP-005` | Members, roots y headers | CERRADO |
| `IMP-006` | Fingerprints server-side | CERRADO |
| `IMP-007` | Seed | CERRADO |
| `IMP-008` | Issues y barreras | CERRADO |
| `IMP-009` | Snapshot y comparación | CERRADO |
| `IMP-010` | Allowlists y basis codes | CERRADO (tras `REPATCH-001`) |
| `IMP-011` | `CONTRACT_DECLARED` | CERRADO |
| `IMP-012` | Severidad textual | CERRADO |
| `IMP-013` | Downgrade fail-closed | CERRADO |
| `IMP-014` | Lineage | CERRADO |
| `IMP-015` | Pruebas no autoaprobatorias | CERRADO con residuo declarado |
| `IMP-016` | **No existe.** No crear | — |
| `IMP-017` | Límites UTF-8 | CERRADO |

### 3.3 Ejecución PostgreSQL

| ID | Descripción | Estado |
|---|---|---|
| `D-1` | Paréntesis sin cerrar en `staging_universal_resolutions` | CERRADO |
| `D-2` | Tres `CREATE OR REPLACE` renombraban parámetros | CERRADO |
| `D-3` | `CASE … THEN` sin delimitar dentro de un `IF` | CERRADO |
| `D-4` | `array_agg(DISTINCT … ORDER BY …)` inválido en tres sitios | CERRADO |
| `D-5` | Variable `item` ambigua frente a alias | CERRADO |
| `D-6` | Test materializaba `None` prohibidos | CERRADO — clasificado `TEST FIX` |
| `D-7` | Trigger sin permiso sobre el helper protegido | CERRADO (introdujo `RRV-001`) |
| `REAUDIT-001` | SQL ordenaba selectores por bytes crudos del valor en lugar de por `value_entry` completo | CERRADO |
| `REPATCH-001` | `basis_codes` sin orden ni unicidad en la frontera SQL | CERRADO |
| `RRV-001` | `SECURITY DEFINER` sin guarda de tenant: oráculo de un bit cross-tenant | CERRADO |

Veredicto final de implementación: **`READY FOR IMPLEMENTATION FREEZE`**, congelada en
`a44bc84`.

### 3.4 Verificador V1

| ID | Descripción | Estado |
|---|---|---|
| `B-1` | Schema de issue no cerrado; `issue_sequence` preinyectable | CERRADO |
| `M-1` | Creación de bytecode | CERRADO |
| `m-2b` | Cascada de contador | CERRADO |
| `m-1` / `MINOR-1` | Colación del manifiesto | Ver §1 |
| `m-2a` / `MAJOR-2` | Prueba de tamper vacua | Ver §1 |

---

## 4. Patrones recurrentes

Registro de las clases de defecto que han reaparecido. **Antes de cerrar un hallazgo,
comprueba si pertenece a alguna de estas.**

| Patrón | Instancias | Lección |
|---|---|---|
| **Cierre de instancia sin cierre de clase** | `B-1` → `MINOR-2`; `REAUDIT-001` → `REPATCH-001`; `D-7` → `RRV-001` | Todo parche responde por escrito: «¿dónde más aparece este patrón?» |
| **Prueba vacua** | `m-2a`; escena de golden vectors incoherente | Una prueba debe demostrar **qué cláusula** produjo el resultado, no solo que el resultado ocurrió |
| **Acoplamiento al entorno** | `MAJOR-1` (rutas absolutas); `MINOR-1` (colación); `V1-003` (HEAD mutable) | Nada se ancla a rutas, locale ni identificadores mutables. Anclar a contenido |
| **Defecto solo visible en SQL** | `REAUDIT-001`, `REPATCH-001`, `D-1`–`D-5`, `RRV-001` | El análisis estático y Python no bastan. Ejecutar contra el motor |
| **Contabilidad del informe** | Identificadores cruzados ×4; recuento corto de `D-4` | El registro de IDs es este archivo, no la memoria del implementador |

---

## 5. Protocolo de mantenimiento

**Alta de un hallazgo**

1. Lo asigna **quien audita**, no quien implementa.
2. ID nuevo, nunca reutilizado. Prefijo por origen: `IMP-`, `REAUDIT-`, `REPATCH-`,
   `RRV-`, `V1-`, `D-`.
3. Se añade a §1 con severidad, componente, descripción de una línea y puntero a la
   evidencia.

**Cierre de un hallazgo**

1. Solo tras reauditoría independiente.
2. Se mueve de §1 a §3, con el informe que lo confirma.
3. Se registra la búsqueda de clase: dónde más se buscó el patrón y qué se encontró.
4. Si el patrón es nuevo o reincidente, se añade fila en §4.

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

* Confirmar el estado de `MAJOR-1`, `MAJOR-2`, `MINOR-1` y `MINOR-2` contra el informe
  de la reauditoría del verificador.
* Enumerar los diez gates de D3 §29 como filas individuales en §2, con su criterio
  literal.
* Añadir la descripción completa de `IMP-001`…`IMP-017` desde el informe de auditoría
  de implementación; aquí solo constan sus rótulos.
