# Contrato arquitectónico — Inteligencia y Catálogo CVE

| Campo | Valor |
| --- | --- |
| Versión | `0.3` |
| Fecha | `2026-08-27` |
| Estado | `BORRADOR PARA REVISIÓN` |
| Proyecto | `TIVM Core v2` |

Este documento define decisiones arquitectónicas, límites y guardrails. No
define DDL, modelos SQLAlchemy, migraciones, endpoints, jobs ni componentes
frontend. Los nombres conceptuales no son nombres definitivos de tablas o clases.

## Resumen de cambios 0.2 → 0.3

La versión 0.3 incorpora el benchmark oficial de la fundación y aprueba:

- el modelo híbrido, con relaciones principales normalizadas y
  CPE/configurations completo como JSONB validado y versionado;
- enriquecimiento del 100 % de los CVE conocidos por TIVM, sin replicar el
  catálogo CVE mundial;
- publicación de Findings no bloqueada y enriquecimiento oficial automático,
  asíncrono y observable;
- precedencia `oficial → scanner → derivado aprobado → Sin clasificar`, sin
  sobrescritura de candidatos;
- la vista futura `Administración → Catálogos de Inteligencia` para el
  Administrador de la plataforma;
- tamaños y alertas calculados desde métricas reales, no cuotas funcionales;
- 700 MiB como alerta operativa y 1 GiB como solicitud de revisión;
- coexistencia de actualización automática y manual;
- manejo conceptual seguro y migración posterior de credenciales;
- independencia entre cobertura, adquisición y frescura;
- finalización legítima de CVE especiales o incompletos sin retries infinitos;
- Administración de la plataforma por capability global en modos
  `multi_tenant` y `single_tenant`;
- progreso persistido, historial de ejecuciones, correlation ID, checkpoints y
  errores estructurados/sanitizados.

Los escenarios de 25 % y 50 % enriquecido se conservan solo como evidencia del
benchmark. No limitan cobertura ni autorizan descartar o compactar información.

## Historial de cambios 0.1 → 0.2

La versión 0.2 incorpora la auditoría read-only de VulnPlatform v1 y las
decisiones posteriores:

- aclara que «global» significa compartido entre tenants, no catálogo mundial;
- adopta una capacidad de producción de 20.000–25.000 CVE conocidos por TIVM;
- distingue cobertura **indexada** y **enriquecida**;
- reemplaza la expectativa de catálogo mundial por un modelo híbrido,
  orientado a CVE conocidos y local-first;
- prohíbe fallback externo síncrono durante lecturas de aplicación;
- formaliza frecuencias, reintentos y reconciliación;
- define estrategias específicas para NVD, EPSS, KEV y CVE Program;
- limita CPE/configurations completos a CVE enriquecidos;
- aprueba la precedencia CVSS;
- establece retención inicial de artifacts, presupuesto de almacenamiento y
  benchmark obligatorio;
- resuelve seis pendientes de 0.1 y actualiza el registro de decisiones.

Las fortalezas de 0.1 continúan vigentes: separación de dominios, CVE no
universal, multiautoridad, procedencia, aislamiento tenant, estados explícitos,
separación del scanner y exclusión de riesgo/exploitability en fase 1.

## 1. Propósito

La fundación de Inteligencia proporciona conocimiento técnico local, verificable
y reutilizable para interpretar vulnerabilidades conocidas por TIVM. Su producto
visible inicial es:

```text
Inteligencia → Catálogo CVE
```

El Catálogo es read-only, consulta PostgreSQL y diferencia datos mínimos
indexados de datos completamente enriquecidos.

### 1.1 Significado contractual de «global»

**Inteligencia global** significa:

- conocimiento compartido entre tenants autorizados;
- ausencia de `tenant_id` en el conocimiento canónico;
- una sola representación reutilizable de cada hecho externo;
- adquisición y actualización independientes del tenant que originó el CVE.

**Inteligencia global no significa:**

- copiar localmente todo el catálogo CVE mundial;
- almacenar todos los registros NVD;
- enriquecer todos los CVE existentes en el catálogo mundial;
- cargar el catálogo CPE mundial;
- conservar datasets mundiales históricos sin una necesidad aprobada.

### 1.2 Relación con dominios

| Dominio | Relación con Inteligencia |
| --- | --- |
| `knowledge` | Propietario del conocimiento canónico global indexado y enriquecido. |
| `source` | Registro de fuentes, configuración, salud y ejecución. |
| `ingestion` | Custodia, valida, normaliza, deduplica y publica artifacts. |
| `detection` | Propietario de Observations y evidencia de scanners, incluido su CVSS. |
| `finding` | Propietario de Findings operativos tenant-aware y consumidor de proyecciones. |
| `asset` | Propietario del activo y su contexto tenant-aware. |
| `risk` | Consumidor futuro; Inteligencia no calcula riesgo, SLA, MTTR ni prioridad final. |

Los módulos se comunican mediante interfaces de aplicación, comandos, eventos e
identificadores; no mediante acceso arbitrario a tablas ajenas.

## 2. Alcance, capacidad y no objetivos

### 2.1 Alcance de fase 1

- extensión compatible de identidad global;
- índice local de CVE conocidos por TIVM;
- enriquecimiento completo de todo CVE conocido por TIVM;
- CVSS `4.0`, `3.1`, `3.0` y `2.0`, multiautoridad;
- CWE asociado informado por CNA/NVD;
- CPE/configurations completos como JSONB validado y versionado para todo CVE
  conocido cuando finaliza su enriquecimiento;
- EPSS actual para CVE indexados e historial limitado;
- CISA KEV completo como dataset pequeño y proyección a CVE indexados;
- sincronización, salud, procedencia, frescura y artifacts;
- lectura exclusiva desde PostgreSQL;
- actualización externa asíncrona y manual autorizada;
- proyección tenant-aware hacia Findings, Assets y Observations.

### 2.2 Supuesto de capacidad

- Capacidad esperada de producción: **20.000–25.000 CVE indexados**.
- Los CVE proceden de importaciones, Findings, Observations y consultas
  administrativas.
- El crecimiento ocurre con nuevas importaciones, solicitudes administrativas y
  CVE fijados para seguimiento.
- No se precargan cientos de miles de CVE sin una necesidad demostrada.
- El 100 % de los CVE conocidos se enriquece; no existe cuota funcional de
  25 % o 50 %.
- Alcanzar el volumen esperado nunca autoriza descartar Findings, CVE ni
  Observations.

### 2.3 No objetivos

- catálogo CVE mundial completamente enriquecido;
- copia completa de NVD en PostgreSQL;
- clon permanente de `cvelistV5`;
- catálogo CPE mundial o dataset CPE independiente;
- E0–E5 o puntuación agregada de exploitability;
- Exploit-DB/SearchSploit, GitHub PoC o Metasploit;
- ejecución o validación de exploits;
- laboratorio de validación;
- evaluación exploitability por activo;
- efectividad de controles;
- RBVM o fórmula de riesgo;
- Attack Graph o Attack Exposure;
- CAPEC, ATT&CK o D3FEND;
- IA/ML;
- inteligencia privada por tenant.

## 3. Glosario

| Término | Definición contractual |
| --- | --- |
| Vulnerabilidad global | Identidad opaca de conocimiento técnico; puede tener CVE, advisory u otros identificadores. |
| CVE indexado | CVE conocido localmente con la cobertura mínima de la sección 5. |
| CVE enriquecido | CVE con cobertura ampliada, revisiones y procedencia detallada. |
| Cobertura | Avance global del CVE dentro de TIVM; independiente de fuente y frescura. |
| Adquisición | Resultado de obtener un dato concreto desde una fuente concreta. |
| Identificador CVE | Identificador del CVE Program; no representa toda vulnerabilidad o Finding posible. |
| Finding | Exposición operacional tenant-aware sobre un activo. Puede existir sin CVE. |
| Observation | Evidencia tenant-aware recibida de una fuente operativa. |
| Evidencia del scanner | Afirmación del scanner, incluido CVSS; no es inteligencia global oficial. |
| Autoridad CVSS | Organización que asignó/publicó la métrica, por ejemplo NVD o una CNA. |
| Versión CVSS | `4.0`, `3.1`, `3.0` o `2.0`. |
| EPSS | Probabilidad y percentil temporales publicados por FIRST. |
| KEV | Catálogo CISA de vulnerabilidades conocidas como explotadas. |
| CWE | Debilidad asociada por una fuente a un CVE. |
| CPE | Identificador estructurado de producto/plataforma; no equivale a un Asset. |
| Configuración | Árbol lógico NVD de aplicabilidad con operadores, negación y rangos. |
| Artifact | Bytes oficiales comprimidos o segmentados, privados e identificados por hash. |
| Snapshot/revisión | Estado inmutable de una fuente o dato en un momento. |
| Procedencia | Cadena fuente→artifact→parser/reglas→dato normalizado. |
| Frescura | Estado respecto de la política temporal; no elimina el último valor. |
| Administrador de la plataforma | Identidad autorizada por capability global para administrar Inteligencia; no equivale necesariamente a un nombre rígido de rol. |
| Trigger | Origen de una ejecución: importación, scheduler, manual, recuperación o reintento. |
| Proyección tenant-aware | Combinación autorizada de conocimiento global con exposición del tenant actual. |

## 4. Límites y propiedad

### 4.1 Autoridades iniciales

| Propiedad | Autoridad/fuente | Propietario TIVM |
| --- | --- | --- |
| Identidad opaca de vulnerabilidad | TIVM | `knowledge` |
| Identidad y estado CVE | CVE Program/CNA, inicialmente transportados por NVD | `knowledge` |
| Descripciones y referencias | CNA/CVE Program y NVD, por fuente | `knowledge` |
| CVSS | NVD, CNA u otra autoridad explícita | `knowledge` |
| CWE asociado | CNA/NVD | `knowledge` |
| CPE/configurations | NVD | `knowledge` |
| EPSS | FIRST | `knowledge` |
| KEV | CISA | `knowledge` |
| Estado/configuración de fuente | TIVM + fuente oficial | `source` |
| Artifact y ejecución | Fuente oficial | `ingestion` |
| Datos del scanner | Scanner | `detection.observations` |
| Finding operativo | Publicación TIVM | `finding` |
| Activo/contexto | Tenant/TIVM | `asset` |
| Riesgo final | Futuro motor aprobado | `risk` |

Cuando las autoridades discrepan se conservan todos sus valores. La política de
presentación selecciona sin sobrescribir.

### 4.2 Fronteras

```mermaid
flowchart LR
    O[Fuentes oficiales\nNVD · FIRST · CISA]
    S[source\nsalud y configuración]
    I[ingestion\nartifacts y validación]
    K[knowledge\nInteligencia compartida\nsin tenant_id]
    C[API/UI\nCatálogo CVE]
    P[Proyección autorizada\ntenant actual]
    F[finding]
    A[asset]
    D[detection]

    O --> S --> I --> K --> C
    K --> P
    F --> P
    A --> P
    D --> P
    P --> C
```

## 5. Estados de cobertura y enriquecimiento completo

| Dimensión | Estados conceptuales |
| --- | --- |
| Cobertura | `INDEXED`, `PENDING_ENRICHMENT`, `ENRICHED`, `UPDATE_ERROR` |
| Adquisición por fuente o dato | `PRESENT`, `NOT_FOUND`, `UNKNOWN`, `SOURCE_NOT_CONNECTED`, `FETCH_ERROR`, `NOT_APPLICABLE` |
| Frescura | `FRESH`, `STALE` |

> Cobertura, adquisición y frescura son dimensiones diferentes. No deben
> implementarse como un único campo o enum. Un CVE puede estar enriquecido y
> tener una fuente vencida, o puede estar pendiente mientras otra fuente ya
> presenta información válida.

### 5.1 CVE indexado

Cobertura mínima:

- identidad CVE y estado;
- descripción corta cuando esté disponible y estado de adquisición;
- CVSS preferido con autoridad/versión cuando exista, sin sustituir ausencia por
  cero;
- EPSS actual cuando exista y estado de adquisición;
- dato/estado KEV por fuente;
- CWE asociado cuando exista o ausencia explícita;
- fechas de fuente: publicación, modificación y fecha efectiva cuando aplique;
- frescura;
- procedencia mínima.

Un campo todavía no obtenido conserva un estado explícito; indexado no significa
completo ni vigente. **Indexado es un estado transitorio de cobertura**, no un
nivel funcional permanente elegido para ahorrar almacenamiento.

### 5.2 CVE enriquecido

Cobertura ampliada:

- identidad y estado;
- todas las métricas CVSS multiversión y multiautoridad preservadas;
- descripciones por idioma, fuente y autoridad;
- referencias;
- productos;
- CWE asociados;
- coincidencias CPE y árbol completo de configurations;
- rangos inclusivos/exclusivos;
- EPSS y CISA KEV;
- fechas de fuente, recolección y procesamiento;
- revisiones;
- procedencia detallada.

TIVM enriquece el **100 % de los CVE conocidos por la plataforma**. Un CVE es
conocido cuando:

- fue incorporado por una importación;
- está relacionado con un Finding;
- aparece en una Observation;
- fue solicitado administrativamente;
- fue fijado expresamente para seguimiento.

«100 % conocido» no significa precargar ni enriquecer el catálogo CVE mundial.
Los porcentajes 25 % y 50 % son escenarios medidos del benchmark, no límites,
prioridades ni criterios de compactación. Un CVE puede permanecer temporalmente
con cobertura `PENDING_ENRICHMENT` o `UPDATE_ERROR`; su frescura y el estado de
adquisición de cada fuente se representan por separado.

**Enriquecido significa que TIVM obtuvo y conservó toda la información
oficialmente aplicable y disponible para el estado vigente del CVE. Un CVE
rechazado, reservado, retirado o legítimamente incompleto puede completar su
enriquecimiento con ausencias explícitas y no debe permanecer en reintento
infinito.**

Reglas para CVE especiales y ausencias legítimas:

- `REJECTED`, `RESERVED`, retirado o equivalente son estados del CVE declarados
  por su autoridad; no son por sí solos errores de adquisición;
- ausencia legítima de CVSS, CWE o CPE no constituye error de enriquecimiento;
- cada ausencia se conserva con estado de adquisición y procedencia aplicables,
  sin inventar valores ni convertirla en cero;
- `NOT_FOUND` es temporal y específico de fuente, consulta y momento;
- los reintentos inmediatos son limitados y solo afectan fallos recuperables;
- agotados los reintentos, se conserva cobertura/diagnóstico explícito y se
  detiene el ciclo inmediato;
- la reconciliación programada puede comprobar posteriormente si cambió la
  fuente y abrir una nueva ejecución, sin mantener un retry infinito.

### 5.3 Modelo conceptual

| Concepto | Responsabilidad |
| --- | --- |
| Identidad global | Ancla opaca existente |
| Identificador externo | CVE/advisory asociado a la identidad |
| Estado CVE por autoridad | Publicado, reservado, rechazado, retirado o equivalente, con procedencia |
| Cobertura de CVE | `INDEXED`, `PENDING_ENRICHMENT`, `ENRICHED` o `UPDATE_ERROR` |
| Adquisición por fuente/dato | Presencia, ausencia contextual, desconexión, error o no aplicabilidad |
| Frescura por dato/fuente | `FRESH` o `STALE`, independiente de cobertura |
| Registro CVE por fuente | Estado especial/edición según autoridad |
| Descripción localizada | Texto, idioma, fuente y vigencia |
| Métrica CVSS | Autoridad, versión, vector, score y revisión |
| Asociación CWE | Afirmación fuente→CWE |
| Referencia externa | Referencia tipada y validada |
| Nodo de configuración | Operador, negación, hijos y orden |
| Coincidencia CPE | Criteria, vulnerable y rangos |
| Punto EPSS | Score, percentil, fecha efectiva y versión de modelo |
| Registro KEV | Presencia y campos de la edición CISA |
| Ejecución | Correlation ID, trigger, fuente, fases, progreso, lotes, checkpoint, resultados y errores |
| Artifact/manifest | Bytes, hash, tamaño, parser y validación |
| Estado de fuente | Salud, última/próxima ejecución y error |
| Decisión de presentación | Selección explicable entre candidatos |

### 5.4 Extensión de la base existente

`knowledge.vulnerabilities` continúa como identidad global.
`knowledge.vulnerability_identifiers` continúa relacionando CVE, advisories y
otros identificadores. Este contrato no reemplaza esas entidades ni convierte
su UUID en CVE.

Se preservan:

- Findings con advisory;
- Findings sin CVE;
- identificadores ambiguos/provisionales;
- valor reportado por la fuente;
- historia de retiros o cambios de identificador.

### 5.5 CPE y configurations

Para todo CVE conocido que complete su enriquecimiento se conserva, en un
documento JSONB validado y versionado:

- `AND`/`OR`;
- negación;
- jerarquía y orden;
- vulnerable/no vulnerable;
- criteria CPE;
- límites de versión inclusivos/exclusivos;
- procedencia y revisión.

Las relaciones principales —identidad, identificadores, métricas, fuentes,
referencias y procedencia— permanecen normalizadas. No se cargan el catálogo
CPE mundial ni un dataset CPE independiente. Mientras un CVE está solamente
indexado puede mostrar un resumen de productos, pero nunca etiquetarlo como
árbol completo. Fase 1 no evalúa correspondencia Asset↔CPE.

## 6. Flujo de un CVE nuevo y lectura local

### 6.1 Publicación no bloqueante

```mermaid
flowchart LR
    IMP[Importación] --> ID[Registro inmediato CVE]
    IMP --> F[Publicación Finding]
    ID --> P[Pendiente de enriquecimiento]
    P --> J[Trabajo asíncrono automático]
    J --> O[Fuentes oficiales]
    O --> V[Validación]
    V --> N[Normalización]
    N --> DB[(PostgreSQL)]
    DB --> PUB[Publicación de Inteligencia]
```

La importación registra inmediatamente cada CVE identificado y no espera NVD,
FIRST ni CISA. Los Findings pueden publicarse con Inteligencia pendiente. El
registro crea automáticamente un trabajo asíncrono que consulta únicamente
fuentes oficiales configuradas, valida, normaliza, persiste y publica el
resultado.

Si una fuente falla, Finding e identidad permanecen publicados, se conserva el
dato del scanner como evidencia en `detection`, claramente identificado, y el
lote fallido se reintenta con espera progresiva. El fallo no convierte el dato
en cero, `NO` ni ausencia definitiva.

Una alta aproximada de 2.500 CVE puede tardar entre **10 y 20 minutos** en
completar el enriquecimiento. Esta ventana es una **expectativa operacional
aceptada pendiente de una prueba end-to-end**; no es SLA ni resultado confirmado
del benchmark de almacenamiento. La importación no se bloquea técnicamente y la
UI muestra progreso, pendientes, completados y errores.

### 6.2 Persistencia del trabajo y progreso

El procesamiento asíncrono cumple estas invariantes:

- no mantiene una petición HTTP abierta durante todo el enriquecimiento;
- no mantiene una transacción PostgreSQL abierta durante todo el trabajo;
- persiste trabajo, estado, fase, progreso y checkpoint;
- continúa aunque el navegador se cierre;
- permite abandonar la pantalla y regresar sin perder seguimiento.

Desde la experiencia del analista, la primera importación puede requerir esperar
mientras observa el progreso, aunque la importación y el enriquecimiento sean
procesos técnicos separados. La interfaz distingue, por ejemplo:

```text
Importación: COMPLETADA
Inteligencia: EN PROCESO — 75 %
```

El progreso se calcula con datos persistidos, no con una animación o temporizador:

- CVE únicos totales;
- encontrados localmente;
- pendientes;
- consultados;
- enriquecidos;
- sin cambios;
- fallidos;
- en reintento;
- porcentaje;
- fase actual;
- tiempo transcurrido;
- tiempo estimado solo cuando exista información suficiente.

Fases conceptuales:

1. Identificación.
2. Planificación.
3. Adquisición.
4. Validación.
5. Normalización.
6. Publicación.
7. Reconciliación.
8. Finalización.

### 6.3 Consulta de aplicación

La API y la UI consultan exclusivamente PostgreSQL. No consultan directamente:

- JSON/CSV;
- repositorios Git;
- NVD;
- FIRST;
- CISA;
- CVE Program;
- GitHub.

No existe fallback externo síncrono durante una lectura.

Cuando un dato falta o está vencido:

1. devolver el último valor local con frescura `STALE`, si existe, conservando
   por separado su adquisición, por ejemplo `PRESENT`;
2. devolver `UNKNOWN` o `FETCH_ERROR` si no existe valor utilizable;
3. encolar actualización en segundo plano;
4. permitir sincronización manual con capability;
5. responder sin esperar a la fuente externa.

GitHub/PoC continúa fuera de fase 1. Su inclusión en la lista anterior expresa
que ninguna UI futura puede esperarlo directamente, no habilita su conector.

```mermaid
flowchart LR
    UI[UI/API] --> DB[(PostgreSQL)]
    DB --> C[Cobertura]
    DB --> A[Adquisición por fuente/dato]
    DB --> F[Frescura]
    F -- STALE --> S[Mostrar último valor + enqueue]
    A -- UNKNOWN/FETCH_ERROR --> U[Mostrar diagnóstico + enqueue]
    E[Worker asíncrono] --> O[Fuente oficial]
    O --> V[Validación]
    V --> DB
    S --> E
    U --> E
```

### 6.4 Invariantes de procesamiento

- **Idempotencia:** reprocesar el mismo artifact con las mismas versiones produce
  el mismo resultado lógico y no crea revisiones duplicadas.
- **Replay:** una revisión puede reconstruirse desde artifact, manifest, parser y
  reglas; un parser nuevo genera una ejecución diferente.
- **Deduplicación:** combina fuente, edición, clave semántica y hash; coincidencia
  de texto no fusiona autoridades.
- **Transaccionalidad:** una unidad de publicación queda completamente visible con
  procedencia o no se publica.
- **Versionado:** dataset, parser, reglas y política de selección evolucionan de
  forma independiente.
- **Caché negativa:** `NOT_FOUND` se limita a fuente, consulta y momento; nunca se
  convierte en ausencia global.

### 6.5 Modalidad según volumen

| Caso | Modalidad aprobada |
| --- | --- |
| Pocos CVE aislados | Consulta puntual a la fuente oficial |
| Lotes grandes, incluida un alta cercana a 2.500 | Feed oficial o procesamiento agrupado |
| Actualizaciones periódicas | Dataset incremental y cruce con CVE conocidos |

No se realizan miles de consultas puntuales cuando un feed o lote oficial es
más eficiente. Tampoco se descarga un catálogo mundial para resolver un único
CVE.

## 7. Frecuencias y estrategia por fuente

### 7.1 Frecuencias aprobadas

| Fuente/proceso | Frecuencia |
| --- | --- |
| NVD/CVSS/CWE/CPE | Cada 24 horas para CVE locales |
| FIRST EPSS | Cada 24 horas |
| CISA KEV | Cada 24 horas |
| CVE nuevo | Al registrarse/importarse |
| Scheduler | Tick cada hora para tareas vencidas |
| Reintento | Primer intento una hora después; espera progresiva para fallos sucesivos |
| Reconciliación | Semanal |
| Sincronización manual | Bajo demanda administrativa |

El tick horario no implica una consulta externa horaria. Si una fuente/dato está
vigente, se realizan cero llamadas externas. La frecuencia TIVM es una decisión
operacional propia y no necesariamente la máxima frecuencia de publicación.

La reconciliación semanal comprueba cobertura indexada/enriquecida, ejecuciones
incompletas, lotes fallidos, referencias rotas y coherencia entre revisiones y
artifacts. No vuelve a consultar datos vigentes por el solo hecho de reconciliar.

NVD, EPSS y KEV se evalúan diariamente. El scheduler puede revisar cada hora,
pero consulta externamente solo cuando la planificación lo requiere. Por fuente:

- existe como máximo una ejecución activa; scheduler y operación manual usan el
  mismo bloqueo lógico;
- una ejecución manual requiere capability global del Administrador de la
  plataforma;
- ejecutar manualmente no elimina ni invalida la próxima planificación
  automática;
- se exponen progreso, última ejecución, próxima ejecución, duración, cantidad
  procesada y error controlado;
- solo los lotes fallidos entran en retry y la espera aumenta progresivamente
  tras el primer reintento de una hora.

Los intentos inmediatos tienen un máximo configurable. Al agotarlo, la ejecución
queda parcial o fallida con diagnóstico y checkpoint; no permanece en retry
activo. La reconciliación programada puede comprobar la fuente posteriormente.

### 7.2 FIRST EPSS

- Descargar el CSV diario oficial completo.
- Procesarlo por streaming.
- Persistir únicamente CVE indexados.
- No usar FIRST API para sincronización masiva.
- Reservar API para comprobaciones puntuales o recuperación.
- Retener como máximo artifact actual e inmediatamente anterior, salvo incidente
  auditado.
- No conservar indefinidamente cada CSV diario.

Política temporal:

- EPSS actual para todos los CVE indexados.
- Historial diario de 90 días solo para CVE vinculados a Findings activos.
- Para CVE sin exposición activa: último valor, valor anterior, fecha del cambio
  y versión del modelo.
- Al pasar a inactivo no se elimina inmediatamente el historial; su compactación
  debe ser auditable.
- Fecha principal en UI: fecha efectiva del score.
- Fecha secundaria: última sincronización TIVM.

### 7.3 CISA KEV

- Descargar el JSON completo cada 24 horas.
- Procesarlo completo; v1 midió 1.257.169 bytes (1,20 MiB).
- Crear revisión solo cuando cambie el hash.
- Proyectar resultados a CVE indexados.
- No consultar KEV individualmente.
- Conservar revisiones cuyo contenido sea diferente.

### 7.4 NVD

**Bootstrap y lotes grandes:**

- usar feeds oficiales por año para bootstrap o lotes grandes cuando sean más
  eficientes que consultas individuales; el benchmark 2026 validó esta ventaja;
- descargar un archivo por vez;
- verificar `Content-Length` cuando esté disponible;
- requerir revisión antes de aceptar un artifact comprimido individual mayor a
  100 MiB;
- procesar por streaming;
- persistir únicamente CVE indexados;
- no cargar todo NVD en PostgreSQL;
- eliminar o archivar temporalmente el feed tras publicación verificada.

**Operación normal:**

- usar feed/ventana de modificados;
- intersectar cambios con CVE indexados;
- consultar individualmente CVE nuevos;
- ejecutar cada 24 horas;
- reintentar solo lotes fallidos.

**CVE aislado nuevo:**

- usar consulta puntual oficial;
- validar y persistir antes de publicar como canónico;
- aplicar rate limit, timeout, circuit breaker y retry progresivo;
- no convertir la consulta puntual en lectura síncrona de UI/API.

### 7.5 CVE Program

- No clonar permanentemente `cvelistV5` en fase 1.
- NVD puede transportar inicialmente información CNA conservando autoridad
  original.
- El conector CVE Program independiente se difiere hasta demostrar una brecha.
- CVE continúa como identificador, no identidad universal.

## 8. Política temporal y estados

### 8.1 Fechas distintas

| Fecha | Significado |
| --- | --- |
| Publicada por fuente | Publicación declarada por autoridad |
| Modificada por fuente | Última modificación declarada |
| Efectiva del dato | Día/modelo EPSS o fecha propia equivalente |
| `collected_at` | Recepción de bytes por TIVM |
| `processed_at` | Fin de validación/normalización |
| `last_checked_at` | Última comprobación, con o sin cambios |
| Última sincronización exitosa | Última ejecución publicada correctamente |
| Próxima sincronización | Momento programado por TIVM |

No se sustituye una fecha ausente por otra. Manual, scheduler, importación o
fallback asíncrono/recuperación se registran como trigger, no como fecha del
dato.

Para KEV se muestran `dateAdded`, `dueDate` cuando exista y última
sincronización TIVM.

### 8.2 Estado de adquisición por fuente o dato

| Estado | Significado |
| --- | --- |
| `PRESENT` | La fuente entregó un valor validado; su frescura se evalúa aparte |
| `NOT_FOUND` | Fuente concreta no encontró el dato en un momento |
| `UNKNOWN` | Evidencia insuficiente |
| `SOURCE_NOT_CONNECTED` | Fuente no configurada/habilitada |
| `FETCH_ERROR` | Falló adquisición; no afirma ausencia |
| `NOT_APPLICABLE` | No aplica por regla explícita |

`NOT_FOUND` es fuente-específico y temporal. Ausencia de CVE no invalida un
Finding; ausencia de CVSS no equivale a cero; ausencia en KEV no prueba que no
exista explotación.

### 8.3 Estado de frescura

| Estado | Significado |
| --- | --- |
| `FRESH` | El dato está dentro de la política temporal aplicable |
| `STALE` | El último valor conocido excede la política de frescura |

`STALE` permite seguir mostrando el último valor con advertencia. No cambia la
cobertura a pendiente ni convierte `PRESENT` en `FETCH_ERROR`. La cobertura del
CVE, la adquisición de cada fuente/dato y su frescura se consultan y auditan de
forma independiente.

## 9. Procedencia, artifacts y retención

Cadena mínima reproducible:

```text
fuente oficial
→ ejecución + trigger
→ artifact/manifest
→ SHA-256
→ validación
→ parser y reglas versionados
→ revisión
→ dato normalizado
→ decisión de presentación
```

Cada artifact conserva:

- fuente;
- media type;
- tamaño;
- fecha;
- compresión/segmentación;
- SHA-256;
- versión de parser y reglas;
- resultado de validación;
- vínculo a ejecución y datos publicados.

Reglas:

- artifacts privados y no ejecutables;
- artifacts comprimidos cuando el formato oficial o la compresión segura lo
  permita;
- segmentación por fuente, edición o lote para mantener unidades controlables;
- deduplicación por hash;
- una comprobación sin cambios conserva manifest/auditoría, no duplica bytes;
- si el binario deja de conservarse, permanecen manifest, hash, fuente,
  timestamps, parser, validación y vínculos normalizados;
- la purga es auditable y no rompe procedencia.

### 9.1 Política inicial de retención

| Fuente | Retención inicial |
| --- | --- |
| EPSS | Artifact actual y anterior |
| KEV | Revisiones con contenido diferente |
| NVD incremental | Hasta 90 días mientras el almacenamiento observado sea aceptable |
| NVD bootstrap | Hasta validación y reconciliación; después puede eliminarse el binario |
| Comprobación sin cambios | Manifest y auditoría, no bytes duplicados |

Administración debe hacer observable el crecimiento antes de reducir retención.
La política definitiva de archivo/purga permanece pendiente y nunca elimina
datos canónicos solamente por alcanzar una alerta.

## 10. Política CVSS aprobada

### 10.1 Conservación

Se conservan todas las métricas disponibles por autoridad y versión, con vector,
score, componentes, fechas y procedencia. No se promedian ni mezclan.

### 10.2 Precedencia de presentación

Regla general congelada:

```text
fuente oficial → scanner → derivado aprobado → Sin clasificar
```

Dentro de las fuentes oficiales se selecciona:

```text
NVD 4.0
→ NVD 3.1
→ NVD 3.0
→ NVD 2.0
→ CNA/otra autoridad oficial 4.0
→ CNA 3.1
→ CNA 3.0
→ CNA 2.0
→ scanner
→ derivado aprobado
→ Sin clasificar
```

Reglas:

- oficial antes que scanner;
- scanner antes que derivado;
- ausencia nunca se convierte en cero;
- mostrar score, versión y autoridad;
- scanner nunca sobrescribe inteligencia global;
- el Catálogo CVE no presenta scanner como CVSS oficial;
- mientras la fuente oficial está pendiente, scanner puede mostrarse como
  respaldo exclusivamente en la proyección tenant-aware de un Finding y siempre
  con su autoridad/evidencia explícita;
- el dato oficial validado es la presentación global preferida, pero su llegada
  no borra el valor del scanner;
- un valor derivado conserva regla y versión y nunca se etiqueta como oficial;
- Informativos permanecen sin severidad técnica.

Ejemplo:

```text
9.8 · CVSS 3.1 · NVD
```

Una discrepancia conserva y muestra candidatos. Precedencia significa selección
de presentación, nunca sobrescritura, promedio ni mezcla de scores.

## 11. Catálogo CVE

### 11.1 Listado

Muestra todos los CVE indexados:

- CVE;
- cobertura: `INDEXED`, `PENDING_ENRICHMENT`, `ENRICHED` o `UPDATE_ERROR`;
- estado de adquisición resumido por fuente/dato, sin fusionarlo con cobertura;
- frescura `FRESH` o `STALE`;
- descripción corta;
- CVSS oficial preferido con autoridad/versión;
- EPSS actual y fecha efectiva;
- KEV;
- CWE;
- última actualización y frescura.

Filtros:

- CVE/texto;
- cobertura;
- adquisición;
- severidad;
- versión/autoridad CVSS;
- CWE;
- KEV;
- rango EPSS;
- estado CVE;
- fuente;
- frescura.

### 11.2 Detalle

- identidad y estado CVE declarado por autoridad;
- cobertura y motivo;
- adquisición por fuente/dato;
- frescura por fuente/dato;
- descripciones por fuente;
- métricas CVSS;
- CWE;
- resumen de productos o, si está enriquecido, CPE/configuration completo;
- EPSS actual e historial permitido;
- KEV;
- referencias;
- procedencia;
- salud de fuentes;
- exposición autorizada del tenant actual.

No se definen aquí rutas HTTP, payloads ni componentes React.

## 12. Proyección tenant-aware

La inteligencia canónica no contiene `tenant_id`. La proyección operacional sí
exige tenant efectivo, RLS y capabilities.

Puede mostrar:

- Findings del tenant actual;
- Assets afectados del tenant actual;
- Observations autorizadas;
- accionables e informativos separados.

Reglas:

- tenant proviene del contexto autorizado;
- un CVE global no autoriza Findings de otro tenant;
- la ausencia de exposición local no implica ausencia global;
- leer Catálogo no concede automáticamente leer Observations;
- Informativos no reciben severidad, riesgo, SLA ni MTTR;
- consultas futuras evitan N+1 mediante lectura por lote/proyección acotada.

## 13. Administración, capabilities y seguridad

### 13.1 Vista futura

```text
Administración → Catálogos de Inteligencia
```

La vista es visible exclusivamente para el **Administrador de la plataforma**.

> En modo `multi_tenant`, la administración global de Catálogos de Inteligencia
> corresponde exclusivamente al administrador de la plataforma; los
> administradores de tenant no reciben este acceso. En modo `single_tenant`, el
> administrador de la instalación actúa también como administrador de la
> plataforma. En ambos casos, backend y frontend autorizan mediante capabilities
> explícitas y alcance global, no mediante comparaciones rígidas del nombre del
> rol.

La capability administrativa se asigna inicialmente solo al Administrador de la
plataforma. Sus códigos definitivos permanecen pendientes. La vista proyecta,
como mínimo:

| Campo | Contenido |
| --- | --- |
| Catálogo | NVD/CVE, EPSS, CISA KEV u otro conector aprobado |
| Datos normalizados | Espacio real ocupado en PostgreSQL |
| Artifacts | Espacio real ocupado en almacenamiento privado |
| Tamaño total | Suma sin doble contabilización |
| Registros | CVE, puntos EPSS, entradas KEV u objeto correspondiente |
| Última actualización | Fecha efectiva y fecha de recepción |
| Próxima actualización | Según planificación vigente |
| Modalidad | Automática, manual o ambas |
| Estado | Actualizado, pendiente, ejecutando, fallido o vencido |
| Acción | `Actualizar ahora`, si la capability lo permite |

También muestra frecuencia, duración, artifact/hash, registros nuevos,
actualizados, rechazados y sin cambios, progreso del trabajo y último error
controlado.

Al final presenta:

- total PostgreSQL de Inteligencia;
- total de artifacts;
- total general de Catálogos, sin doble contabilización;
- última actualización exitosa;
- trabajos pendientes o fallidos.

Los tamaños proceden de métricas reales de PostgreSQL y almacenamiento privado.
No son constantes de interfaz ni configuración. Ejemplo exclusivamente visual:

```text
NVD/CVE                    300 MB
EPSS                        50 MB
CISA KEV                     4 MB
Artifacts conservados      346 MB
Total Catálogos            700 MB
```

Estos números no son tamaños obligatorios ni valores a fijar en código.

Acciones propuestas:

- Sincronizar ahora.
- Reintentar lote fallido.
- Habilitar/deshabilitar fuente.
- Consultar historial de ejecuciones.

No se permite editar manualmente CVSS, EPSS ni KEV.

### 13.2 Capabilities conceptuales pendientes

| Capability | Alcance |
| --- | --- |
| Lectura Catálogo CVE | Conocimiento global indexado |
| Lectura de procedencia | Manifests/artifacts autorizados |
| Sincronización manual | Ejecutar fuente configurada; alcance global del Administrador de la plataforma |
| Administración de fuentes | Habilitar/configurar fuentes; alcance global de plataforma |
| Lectura exposición | Findings/Assets del tenant actual |
| Lectura evidencia | Observations autorizadas |

Códigos, roles y scope definitivo están pendientes; no modifica IAM actual.

### 13.3 Seguridad/disponibilidad

- allowlist de fuentes oficiales;
- TLS y validación de hostname;
- prevención SSRF y control de redirects;
- límites de tamaño/profundidad;
- validación de media type y estructura;
- protección contra archivos expansivos;
- contenido externo nunca ejecutado;
- artifacts privados;
- secretos fuera de Git, logs, manifests y API;
- timeouts, rate limiting, retry limitado y circuit breaker;
- lectura local disponible aunque falle Internet;
- auditoría de configuración, ejecución y selección.

### 13.4 Credenciales

Diseño conceptual obligatorio:

- nunca almacenar secretos en tablas ordinarias, frontend, logs, artifacts o
  repositorio;
- la interfaz muestra solamente `configurada`/`no configurada`, fecha de última
  validación, estado de conexión y, si fuera imprescindible, un identificador
  parcial no sensible;
- la interfaz y la API nunca devuelven el valor almacenado;
- no imprimir claves en terminal, auditorías o informes;
- no copiar `.env` completo de VulnPlatform v1;
- cualquier migración de claves desde v1 será posterior, explícita, controlada
  y precedida por evaluación de vigencia y rotación;
- GitHub/PoC permanece diferido; su credencial podrá inventariarse en una fase
  posterior sin habilitar el conector ni ampliar fase 1.

Este contrato no implementa almacenamiento físico de secretos ni selecciona un
secret manager. Esa decisión requiere revisar primero el mecanismo vigente de
TIVM Core v2.

## 14. Observabilidad, progreso y diagnóstico

### 14.1 Navegación y audiencias

```text
Administración
└── Catálogos de Inteligencia
    ├── Estado general
    ├── Fuentes
    ├── Ejecuciones
    └── Detalle de ejecución
```

La pantalla de importación muestra al analista información operacional
comprensible: separación Importación/Inteligencia, fase, porcentaje, cantidades,
tiempo transcurrido y diagnóstico accionable sin detalles internos. El historial
técnico, los lotes, artifacts y errores estructurados corresponden al
Administrador de la plataforma con capability global explícita.

### 14.2 Historial de ejecuciones

Cada ejecución conserva como mínimo:

- ID de ejecución;
- correlation ID;
- fuente;
- trigger: importación, scheduler, manual, recuperación o reintento;
- estado: pendiente, ejecutando, completada, parcial, fallida o cancelada;
- fecha de inicio y fin;
- duración;
- fase actual;
- progreso;
- cantidad total;
- procesados;
- nuevos;
- actualizados;
- sin cambios;
- rechazados;
- fallidos;
- número de intento;
- próximo reintento;
- artifact o manifest;
- tamaño;
- SHA-256;
- parser y reglas;
- checkpoint;
- código de error;
- mensaje sanitizado.

El correlation ID relaciona de extremo a extremo:

```text
importación → trabajo → ejecución → lote → artifact → publicación → error
```

El progreso y checkpoint se persisten. Una ejecución parcial o fallida conserva
lo necesario para diagnosticar y, cuando sea seguro, reanudar sin repetir lotes
ya publicados.

### 14.3 Errores estructurados y sanitizados

Categorías conceptuales mínimas:

- error DNS;
- conexión rechazada;
- timeout;
- error TLS o certificado;
- autenticación `401/403`;
- ruta o recurso `404`;
- rate limit `429`;
- error externo `5xx`;
- media type inesperado;
- artifact excedido;
- hash inválido;
- estructura inválida;
- parser;
- validación;
- almacenamiento;
- publicación transaccional;
- configuración ausente;
- credencial ausente o inválida;
- cancelación o recuperación incompleta.

El diagnóstico indica:

- fuente afectada;
- fase;
- fecha;
- cantidad de CVE afectados;
- si habrá reintento;
- próximo intento;
- checkpoint preservado;
- acción administrativa disponible.

La interfaz puede mostrar un código sanitizado y correlation ID. Nunca muestra:

- claves, tokens o contraseñas;
- headers de autenticación;
- query strings sensibles;
- contenido completo de credenciales;
- stack traces internos.

Los logs técnicos privados pueden contener mayor detalle controlado, pero
tampoco secretos.

### 14.4 Acciones administrativas

Con autorización global explícita se puede:

- consultar ejecución;
- consultar lotes;
- reintentar lote fallido;
- reanudar desde checkpoint;
- sincronizar fuente;
- consultar artifact/manifest autorizado.

No se permite modificar manualmente inteligencia oficial.

### 14.5 Retención inicial de logs

- conservar permanentemente el resumen auditable de cada ejecución;
- conservar logs técnicos detallados durante 90 días;
- permitir ajuste posterior de la retención;
- eliminar logs técnicos no elimina manifests, hashes, resultados, checkpoints
  ni auditoría.

La retención definitiva de logs técnicos permanece pendiente.

## 15. Presupuesto de almacenamiento

Los tamaños son observaciones y proyecciones, no cuotas de cobertura. Guardrails
aprobados:

- **700 MiB es una alerta operativa**, no límite, error ni motivo de descarte;
- **1 GiB solicita revisión de capacidad**, pero tampoco bloquea ingesta ni
  elimina información automáticamente;
- ningún artifact individual comprimido mayor a **100 MiB** sin revisión;
- la expansión descomprimida se procesa por streaming;
- no duplicar artifacts con el mismo hash;
- no crear bytes de artifact ante comprobaciones sin cambios;
- los feeds de bootstrap pueden eliminarse después de validación y
  reconciliación;
- NVD `modified` puede conservarse hasta 90 días mientras el almacenamiento
  observado sea aceptable;
- aunque el binario se elimine, se conservan manifest y hash;
- medir tablas e índices con `pg_total_relation_size` y artifacts sin doble
  contabilización;
- observar el crecimiento en Administración antes de cambiar retención;
- nunca eliminar CVE, Findings, Observations, historial o artifacts únicamente
  por alcanzar una alerta.

El enriquecimiento del 100 % de los CVE conocidos continúa siendo obligatorio.
El almacenamiento medido no justifica limitarlo a 25 % o 50 %.

## 16. Benchmark ejecutado y evidencia

El benchmark controlado está documentado en
`docs/benchmarks/intelligence-foundation-benchmark-20260827.md`.

SHA-256:

```text
f2b33e895c6d84373068bcd60cf06535b545bec20b6789bfaa2f44a611e440c0
```

### 16.1 CONFIRMADO

- muestras deterministas de 1.000 y 10.000 CVE reales;
- presencia de CVSS 4.0/3.1/3.0/2.0, múltiples autoridades, CWE, KEV, EPSS y
  CPE/configurations simples y complejos;
- PostgreSQL 18.4 disposable con WAL, índices, TOAST e idempotencia medidos;
- modelo híbrido validado como alternativa aprobada;
- relaciones principales normalizadas;
- CPE/configurations completo conservado correctamente en JSONB validado y
  versionado;
- JSONB consumió menos almacenamiento y recuperó el árbol más rápido que la
  representación relacional experimental;
- las cargas repetidas no duplicaron hechos ni aumentaron el tamaño físico;
- ningún artifact descargado superó 100 MiB comprimidos.

### 16.2 INFERIDO

- capacidad productiva de 20.000–25.000 CVE conocidos;
- PostgreSQL para 25.000 CVE con 100 % enriquecido: **177,15 MiB**;
- historial EPSS de 90 días para 25 % activos: **77,23 MiB**;
- 90 artifacts NVD `modified`: **382,64 MiB**, extrapolados desde un día;
- total aproximado con 100 % enriquecido, 25 % activo, NVD `modified` y
  artifacts auxiliares retenidos: **645 MiB**.

Estas proyecciones muestran que 700 MiB es una alerta razonable y que el
almacenamiento no justifica limitar funcionalmente el enriquecimiento.

### 16.3 DESCONOCIDO

- distribución real de complejidad en los 20.000–25.000 CVE productivos;
- cantidad efectiva de días con hash NVD distinto;
- crecimiento anual y porcentaje real de CVE con Findings activos;
- retención definitiva y compresión del almacenamiento privado;
- impacto físico de RLS y proyecciones tenant-aware, fuera del benchmark global;
- concurrencia productiva y comportamiento con red degradada.

### 16.4 Mediciones que deben permanecer reproducibles

- tamaño descargado y comprimido;
- tamaño normalizado;
- tablas e índices;
- artifacts;
- CPE/configurations;
- tiempos de ingestión y actualización;
- memoria;
- consultas externas;
- búsquedas y detalle.

Si una instalación alcanza alertas, revisar antes de ampliar infraestructura,
sin reducir cobertura automáticamente:

1. retención;
2. artifacts duplicados o sin bytes necesarios;
3. índices no utilizados;
4. compactación auditable del historial EPSS;
5. capacidad de infraestructura.

No se elimina conocimiento ni se degrada el 100 % de enriquecimiento para
forzar una cifra.

## 17. Criterios de aceptación del MVP

1. Un dataset repetido no duplica hechos ni artifacts.
2. Importar un Finding no espera fuentes externas.
3. Todo CVE conocido queda indexado, crea trabajo automático y tiene cobertura
   explícita hasta completar legítimamente el enriquecimiento o agotar retries.
4. API/UI leen únicamente PostgreSQL.
5. Una lectura no realiza llamadas externas.
6. Un dato vencido conserva último valor con frescura `STALE`, independiente de
   cobertura y adquisición.
7. Los refresh externos son asíncronos automáticos o manuales autorizados.
8. NVD/EPSS/KEV respetan frecuencia de 24 horas.
9. El tick horario no llama fuentes con datos vigentes.
10. Reintentos inmediatos son limitados y afectan solo lotes recuperables.
11. Agotados los retries, se conserva diagnóstico; reconciliación puede comprobar
    cambios posteriores sin retry infinito.
12. EPSS masivo se procesa desde CSV diario oficial.
13. EPSS conserva 90 días solo para CVE con Findings activos.
14. KEV se descarga completo y solo crea revisión al cambiar hash.
15. NVD persiste solo CVE conocidos por TIVM.
16. CVSS conserva autoridades/versiones y aplica precedencia aprobada.
17. Scanner no sobrescribe inteligencia ni aparece como oficial en Catálogo.
18. CPE/configurations enriquecido se conserva como JSONB validado y versionado.
19. Un CVE solo indexado no presenta resumen de productos como árbol completo.
20. El 100 % de los CVE conocidos converge a enriquecido, incluida terminación
    legítima con ausencias explícitas, o conserva `UPDATE_ERROR` sin retry
    infinito; 25 % y 50 % no son límites funcionales.
21. Un lote cercano a 2.500 muestra progreso real persistido y no bloquea
    publicación, petición HTTP ni transacción PostgreSQL.
22. No existen dos ejecuciones simultáneas de una misma fuente.
23. Una ejecución manual no invalida la planificación automática.
24. Procedencia reconstruye fuente, artifact, hash, parser y reglas.
25. La eliminación de bytes no rompe manifest ni procedencia.
26. El Administrador de la plataforma observa tamaños reales, progreso y salud
    por catálogo mediante capability y alcance global.
27. La API/UI nunca devuelve secretos.
28. Dos tenants no observan exposición entre sí.
29. Findings sin CVE continúan publicables.
30. Informativos permanecen fuera de severidad/riesgo/SLA/MTTR.
31. Las vistas futuras evitan N+1.
32. Benchmark de 1.000/10.000 sustenta la extrapolación a 25.000.
33. Alcanzar 700 MiB o 1 GiB no provoca descarte automático.
34. Cobertura, adquisición y frescura se almacenan y consultan como dimensiones
    independientes.
35. `REJECTED`, `RESERVED`, retirado y ausencia legítima de CVSS/CWE/CPE pueden
    completar enriquecimiento sin inventar valores.
36. Cerrar el navegador no cancela el trabajo y regresar recupera su progreso.
37. La UI separa `Importación: COMPLETADA` de `Inteligencia: EN PROCESO`.
38. El historial conserva ejecuciones completadas, parciales y fallidas.
39. Un correlation ID relaciona importación, trabajo, ejecución, lote, artifact,
    publicación y error.
40. Un lote fallido puede reintentarse o reanudarse desde checkpoint sin repetir
    publicaciones ya confirmadas.
41. Mensajes y códigos de interfaz están sanitizados y no exponen secretos ni
    stack traces.
42. En `multi_tenant`, administradores tenant no acceden a Catálogos globales;
    en `single_tenant`, el administrador de instalación actúa como plataforma.
43. Backend y frontend autorizan Catálogos por capability global, no por nombre
    rígido de rol.
44. Los 10–20 minutos para ~2.500 CVE se muestran como expectativa operacional
    pendiente de validación end-to-end, nunca como SLA o benchmark confirmado.

## 18. Registro de decisiones

### D-INT-001 — Inteligencia global

- **Estado:** `APROBADA`.
- **Fundamento:** el conocimiento externo es compartido entre tenants.
- **Consecuencia:** datos canónicos sin `tenant_id`; exposición separada.
- **Evidencia:** arquitectura `knowledge` y auditoría v1.
- **Pendiente residual:** interfaces físicas entre módulos.

### D-INT-002 — CVE no universal

- **Estado:** `APROBADA`.
- **Fundamento:** existen advisories y Findings sin CVE.
- **Consecuencia:** CVE es identificador de identidad opaca.
- **Evidencia:** modelo existente y auditoría v1.
- **Pendiente residual:** estados CVE especiales.

### D-INT-003 — Propiedad por fuente

- **Estado:** `APROBADA`.
- **Fundamento:** autoridades pueden discrepar.
- **Consecuencia:** conservar valores por autoridad sin sobrescritura.
- **Evidencia:** NVD transporta métricas CNA/NVD.
- **Pendiente residual:** política de idiomas.

### D-INT-004 — Local-first

- **Estado:** `APROBADA`.
- **Fundamento:** disponibilidad, latencia y auditabilidad.
- **Consecuencia:** aplicación lee PostgreSQL.
- **Evidencia:** flujo v1 UI→backend→SQLite.
- **Pendiente residual:** contrato físico de lectura.

### D-INT-005 — Recuperación oficial validada y persistida

- **Estado:** `APROBADA`.
- **Fundamento:** una respuesta externa no es canónica por sí sola.
- **Consecuencia:** refresh asíncrono, validación y persistencia; no fallback síncrono.
- **Evidencia:** límites observados en v1 y decisión 0.2.
- **Pendiente residual:** mensajes/API exactos de estado.

### D-INT-006 — CVSS multiautoridad y multiversión

- **Estado:** `APROBADA`.
- **Fundamento:** versiones y autoridades coexisten.
- **Consecuencia:** conservar todas y aplicar precedencia de sección 10.
- **Evidencia:** v1 midió v4/v3.1/v3.0/v2, pero descartaba candidatos.
- **Pendiente residual:** ninguno arquitectónico.

### D-INT-007 — Separación del scanner

- **Estado:** `APROBADA`.
- **Fundamento:** scanner es evidencia operacional.
- **Consecuencia:** respaldo solo en proyección tenant-aware.
- **Evidencia:** cascada source-first v1.
- **Pendiente residual:** presentación comparativa.

### D-INT-008 — EPSS temporal

- **Estado:** `APROBADA`.
- **Fundamento:** EPSS cambia diariamente.
- **Consecuencia:** política histórica selectiva de sección 7.2.
- **Evidencia:** v1 solo guardaba último valor, brecha confirmada.
- **Pendiente residual:** compactación de inactivos.

### D-INT-009 — KEV independiente

- **Estado:** `APROBADA`.
- **Fundamento:** KEV no es CVSS ni EPSS.
- **Consecuencia:** dataset/revisión propia y proyección.
- **Evidencia:** JSON v1 de 1,20 MiB.
- **Pendiente residual:** política definitiva de archivo.

### D-INT-010 — CPE jerárquico

- **Estado:** `APROBADA`.
- **Fundamento:** aplanar cambia aplicabilidad.
- **Consecuencia:** árbol completo solo para CVE enriquecidos.
- **Evidencia:** v1 dedicó 75,24% del payload NVD a CPE aplanado.
- **Pendiente residual:** límites de profundidad/tamaño.

### D-INT-011 — Proyección tenant-aware

- **Estado:** `APROBADA`.
- **Fundamento:** exposición pertenece al tenant.
- **Consecuencia:** contexto efectivo, RLS y capabilities.
- **Evidencia:** aislamiento v1 y arquitectura Core v2.
- **Pendiente residual:** capability definitiva.

### D-INT-012 — Estados explícitos

- **Estado:** `APROBADA`.
- **Fundamento:** ausencia, error y vencimiento no equivalen.
- **Consecuencia:** cobertura, adquisición y frescura independientes según
  secciones 5 y 8.
- **Evidencia:** v1 distinguía parcialmente estados.
- **Pendiente residual:** serialización UX/API.

### D-INT-013 — Alcance diferido

- **Estado:** `APROBADA`.
- **Fundamento:** exploitability, riesgo e IA requieren contratos propios.
- **Consecuencia:** exclusiones de sección 2.3.
- **Evidencia:** alcance aprobado y DOCX histórico no aprobado.
- **Pendiente residual:** aprobación separada de fases futuras.

### D-INT-014 — Global significa compartido, no catálogo mundial

- **Estado:** `APROBADA`.
- **Fundamento:** global describe tenancy, no cobertura.
- **Consecuencia:** no copiar todo CVE/NVD.
- **Evidencia:** v1 almacenó selectivamente 1.226 CVE canónicos.
- **Pendiente residual:** cobertura del índice mínimo.

### D-INT-015 — Capacidad de 20.000–25.000 CVE

- **Estado:** `APROBADA`.
- **Fundamento:** volumen de producción definido.
- **Consecuencia:** diseño y benchmark usan 25.000 como techo esperado inicial.
- **Evidencia:** extrapolación de almacenamiento v1.
- **Pendiente residual:** curva de crecimiento real.

### D-INT-016 — Cobertura indexada y enriquecida

- **Estado:** `APROBADA`.
- **Fundamento:** adquisición asíncrona requiere un estado transitorio explícito.
- **Consecuencia:** indexado es transitorio y todo CVE conocido converge a
  enriquecido o conserva `UPDATE_ERROR` y diagnóstico tras retries finitos.
- **Evidencia:** flujo local-first y benchmark 2026.
- **Pendiente residual:** mensajes exactos de progreso.

### D-INT-017 — Actualización automática cada 24 horas

- **Estado:** `APROBADA`.
- **Fundamento:** frescura suficiente sin consultas constantes.
- **Consecuencia:** frecuencias de sección 7.1.
- **Evidencia:** operación v1 de 24 horas.
- **Pendiente residual:** ventanas horarias.

### D-INT-018 — Lectura exclusivamente local

- **Estado:** `APROBADA`.
- **Fundamento:** UI no depende de Internet.
- **Consecuencia:** API/UI solo PostgreSQL.
- **Evidencia:** flujo principal v1.
- **Pendiente residual:** ninguno arquitectónico.

### D-INT-019 — Refresh externo asíncrono

- **Estado:** `APROBADA`.
- **Fundamento:** fuentes externas no deben bloquear importación/lectura.
- **Consecuencia:** enqueue y respuesta degradada inmediata.
- **Evidencia:** límites/rate limits observados en v1.
- **Pendiente residual:** mecanismo técnico de cola interna.

### D-INT-020 — EPSS mediante CSV diario

- **Estado:** `APROBADA`.
- **Fundamento:** sincronización masiva eficiente y oficial.
- **Consecuencia:** streaming e intersección local; API solo puntual.
- **Evidencia:** FIRST publica dataset diario; v1 consultaba lotes API.
- **Pendiente residual:** formato de checkpoint.

### D-INT-021 — KEV completo local

- **Estado:** `APROBADA`.
- **Fundamento:** dataset pequeño y consulta global eficiente.
- **Consecuencia:** descarga completa diaria y revisión por hash.
- **Evidencia:** 1.257.169 bytes medidos en v1.
- **Pendiente residual:** archivo histórico definitivo.

### D-INT-022 — NVD híbrido

- **Estado:** `APROBADA`.
- **Fundamento:** bootstrap e incrementales tienen perfiles distintos.
- **Consecuencia:** feeds benchmarkeados, ventana modificada y consulta de nuevos.
- **Evidencia:** v1 funcionó selectivamente; catálogo completo no existía.
- **Pendiente residual:** unidad exacta de feed/checkpoint.

### D-INT-023 — CPE completo solo para enriquecidos

- **Estado:** `APROBADA`.
- **Fundamento:** un estado todavía indexado no puede fingir un árbol completo.
- **Consecuencia:** índice guarda como máximo resumen; al completar
  enriquecimiento conserva CPE/configurations completo.
- **Evidencia:** benchmark JSONB y semántica NVD.
- **Pendiente residual:** índices JSONB necesarios para consultas productivas.

### D-INT-024 — Capacidad observable sin descarte

- **Estado:** `APROBADA`.
- **Fundamento:** el benchmark reemplaza el objetivo rígido de 600 MiB.
- **Consecuencia:** 700 MiB alerta; 1 GiB solicita revisión; ninguno elimina
  información ni limita enriquecimiento.
- **Evidencia:** proyección 0.3 aproximada de 645 MiB.
- **Pendiente residual:** distribución y crecimiento productivos.

### D-INT-025 — Benchmark obligatorio

- **Estado:** `APROBADA`.
- **Fundamento:** no aprobar modelo físico por estimación.
- **Consecuencia:** el diseño físico debe respetar y poder repetir las
  mediciones de 1.000/10.000 y proyección a 25.000.
- **Evidencia:** benchmark 20260827 ejecutado con datos oficiales.
- **Pendiente residual:** repetición con distribución productiva real.

### D-INT-026 — Modelo híbrido validado por benchmark

- **Estado:** `APROBADA`.
- **Fundamento:** las relaciones críticas requieren integridad y los árboles
  externos requieren preservación semántica.
- **Consecuencia:** relaciones principales normalizadas y detalle documental
  versionado donde corresponda.
- **Evidencia:** benchmark de 1.000/10.000 CVE y SHA-256 de sección 16.
- **Pendiente residual:** nombres y constraints del diseño físico.

### D-INT-027 — CPE/configurations en JSONB

- **Estado:** `APROBADA`.
- **Fundamento:** JSONB preservó el árbol y consumió menos que el modelo
  relacional experimental.
- **Consecuencia:** documento completo validado, versionado y ligado a
  procedencia; relaciones principales permanecen normalizadas.
- **Evidencia:** 177,15 MiB proyectados para PostgreSQL totalmente enriquecido.
- **Pendiente residual:** necesidad y forma de índices JSONB.

### D-INT-028 — Enriquecimiento completo de CVE conocidos

- **Estado:** `APROBADA`.
- **Fundamento:** el almacenamiento no justifica cobertura parcial.
- **Consecuencia:** enriquecer 100 % de CVE provenientes de importaciones,
  Findings, Observations o consultas administrativas.
- **Evidencia:** escenarios 25/50/100 % del benchmark.
- **Pendiente residual:** ninguno arquitectónico; progreso es diseño de contrato.

### D-INT-029 — Fallback oficial automático y asíncrono

- **Estado:** `APROBADA`.
- **Fundamento:** ausencia local no debe bloquear ni depender de una lectura UI.
- **Consecuencia:** trabajo automático, fuente oficial, validación, persistencia
  y retry progresivo, limitado y observable.
- **Evidencia:** flujo benchmarkeado puntual, feed e incremental.
- **Pendiente residual:** mecanismo técnico de ejecución y backoff.

### D-INT-030 — Publicación no bloqueada por Inteligencia pendiente

- **Estado:** `APROBADA`.
- **Fundamento:** Finding y evidencia existen antes que el enriquecimiento.
- **Consecuencia:** publicar Finding, conservar scanner y mostrar estado
  pendiente; una espera de 10–20 minutos para ~2.500 es expectativa operacional
  pendiente de validación end-to-end.
- **Evidencia:** separación de dominios y decisión operacional; el benchmark no
  confirmó ese tiempo.
- **Pendiente residual:** prueba end-to-end y estimación basada en telemetría.

### D-INT-031 — Administración de Catálogos

- **Estado:** `APROBADA`.
- **Fundamento:** operación necesita visibilidad de salud, tamaño y trabajos.
- **Consecuencia:** vista exclusiva del Administrador de la plataforma con
  capability global, métricas reales y acciones autorizadas de sección 13.1;
  administradores tenant quedan excluidos en `multi_tenant` y el administrador
  de instalación asume plataforma en `single_tenant`.
- **Evidencia:** artifacts dominaron la proyección del benchmark.
- **Pendiente residual:** capabilities definitivas y contrato de métricas.

### D-INT-032 — Tamaños observados, no valores fijos

- **Estado:** `APROBADA`.
- **Fundamento:** tamaño varía por distribución, índices, retención y fuente.
- **Consecuencia:** PostgreSQL y artifacts se miden sin doble contabilización;
  ejemplos visuales no son constantes.
- **Evidencia:** diferencias entre escenarios del benchmark.
- **Pendiente residual:** frecuencia y persistencia de métricas operativas.

### D-INT-033 — 700 MiB como alerta

- **Estado:** `APROBADA`.
- **Fundamento:** total estimado ~645 MiB supera el objetivo anterior sin revelar
  inviabilidad.
- **Consecuencia:** 700 MiB alerta; 1 GiB revisión; cero eliminación automática.
- **Evidencia:** secciones 15 y 16.
- **Pendiente residual:** playbook operacional de revisión.

### D-INT-034 — Actualización automática y manual

- **Estado:** `APROBADA`.
- **Fundamento:** frescura ordinaria y recuperación administrativa son
  necesidades distintas.
- **Consecuencia:** evaluación diaria, scheduler horario, exclusión mutua por
  fuente y manual del Administrador de la plataforma sin invalidar planificación.
- **Evidencia:** operación 0.2 y requisitos 0.3.
- **Pendiente residual:** capability y bloqueo técnico definitivos.

### D-INT-035 — Credenciales seguras y traslado posterior

- **Estado:** `APROBADA`.
- **Fundamento:** secretos no pertenecen a tablas ordinarias ni documentos.
- **Consecuencia:** UI solo muestra estado no sensible; traslado desde v1 será
  explícito, posterior y con revisión de vigencia/rotación.
- **Evidencia:** política de secretos Core v2.
- **Pendiente residual:** revisar mecanismo vigente y elegir almacenamiento
  físico en una decisión separada.

### D-INT-036 — GitHub y fuentes de exploits diferidos

- **Estado:** `APROBADA`.
- **Fundamento:** PoC/exploits no son necesarios para la fundación fase 1.
- **Consecuencia:** no implementar conector ni credencial GitHub ahora; posible
  inventario posterior no amplía alcance.
- **Evidencia:** no objetivos de sección 2.3.
- **Pendiente residual:** contrato futuro separado para artifacts de exploit.

### D-INT-037 — Observabilidad y diagnóstico de Inteligencia

- **Estado:** `APROBADA`.
- **Fundamento:** el enriquecimiento asíncrono debe ser verificable, reanudable y
  comprensible sin mantener abierta la importación o el navegador.
- **Consecuencia:** progreso persistido, historial de ejecuciones, correlation ID
  end-to-end, errores estructurados/sanitizados, checkpoints y reintentos
  observables; el analista recibe estado operacional y el Administrador de la
  plataforma recibe diagnóstico técnico autorizado.
- **Evidencia:** flujo no bloqueante, fallos/reintentos por fuente y necesidad de
  reproducibilidad establecida por el benchmark.
- **Pendiente residual:** contrato físico de eventos/logs, códigos de error,
  telemetría y retención definitiva.

## 19. Mapeo del documento histórico

El DOCX `TIVM_Modelo_Datos_Exploitability_Intelligence.docx` permanece como
propuesta histórica no aprobada.

| Propuesta | Clasificación | Tratamiento |
| --- | --- | --- |
| Separar CVSS/EPSS/KEV | `CONSERVAR` | Dimensiones independientes |
| Procedencia/hashes/versiones | `CONSERVAR` | Artifacts, manifests y reglas |
| Evidencia inmutable | `CONSERVAR` | Revisiones deduplicadas |
| E0–E5 | `DIFERIR` | Fuera de fase 1 |
| `effectiveExploitability` | `DESCARTAR` fase 1 | Mezcla no aprobada |
| `ExploitEvidence` | `DIFERIR` | Sin exploits/PoC |
| Validación de exploits | `DIFERIR` | Requiere gobierno/laboratorio |
| Modelo Prisma | `DESCARTAR` | Core v2 usa SQLAlchemy |
| `organizationId` | `ADAPTAR` | `tenant_id` solo en dominios tenant-aware |
| Evaluación por activo | `DIFERIR` | Sin exploitability por activo |
| Efectividad de controles | `DIFERIR` | Fuera de alcance |
| Fórmula RBVM | `DESCARTAR` fase 1 | Propiedad futura de `risk` |

## 20. Pendientes resueltos hasta 0.3

| Pendiente | Resolución vigente |
| --- | --- |
| TTL por fuente | 24 h para NVD/EPSS/KEV locales; tick horario sin llamada si vigente |
| Frecuencia EPSS | 24 h, CSV diario |
| Frecuencia KEV | 24 h, JSON completo |
| Precedencia CVSS | Aprobada en sección 10 |
| Estrategia inicial NVD | Modelo híbrido de sección 7.4 |
| Fallback síncrono | Eliminado; refresh asíncrono y lectura local |
| Modelo físico conceptual CPE | JSONB validado/versionado; relaciones principales normalizadas |
| Umbral de enriquecimiento | 100 % de CVE conocidos; 25/50 % solo escenarios de benchmark |
| Presupuesto menor a 600 MiB | Reemplazado por alerta 700 MiB y revisión a 1 GiB |
| Ejecución del benchmark | Completado con 1.000/10.000 y proyección a 25.000 |
| Fallback oficial automático | Trabajo asíncrono automático con retry progresivo |
| Visibilidad administrativa | `Administración → Catálogos de Inteligencia` |
| Deshidratación por porcentaje | Descartada como límite funcional; alertas no eliminan datos |

## 21. Pendientes de aprobación

### P-INT-001 — Capabilities definitivas

- códigos y scopes definitivos; la capability administrativa global se asigna
  inicialmente solo al Administrador de la plataforma.
- **Recomendación mínima:** mantener separadas lectura, procedencia,
  sincronización, fuentes y exposición; no comparar nombres rígidos de rol.

### P-INT-002 — Idioma preferido

- idioma de presentación y fallback.
- **Recomendación mínima:** conservar tags originales y no traducir
  automáticamente en fase 1.

### P-INT-003 — Estados CVE especiales

- equivalencias exactas entre autoridades, transiciones y representación de
  rechazado, reservado, retirado o equivalente.
- **Recomendación mínima:** conservar identidad, estado fuente y revisiones;
  permitir enriquecimiento completo con ausencias explícitas.

### P-INT-004 — Archivo y purga definitivos

- destino y duración después de retención inicial.
- **Recomendación mínima:** ninguna purga que rompa procedencia.

### P-INT-005 — Límites técnicos por fuente

- timeouts, rate limits, tamaño, profundidad, retry y circuit breaker.
- **Recomendación mínima:** valores separados y benchmarkeados.

### P-INT-006 — Compactación EPSS

- comportamiento al pasar un CVE de activo a inactivo.
- **Recomendación mínima:** conservar 90 días existentes hasta una compactación
  auditable.

### P-INT-007 — Almacenamiento físico de secretos

- mecanismo vigente de Core v2, rotación, validación y referencia no sensible.
- **Recomendación mínima:** revisar la solución actual antes de elegir secret
  manager o migrar una clave.

### P-INT-008 — Índices JSONB para CPE/configurations

- consultas productivas que justifican GIN u otros índices y costo observado.
- **Recomendación mínima:** comenzar con acceso por vulnerabilidad y añadir
  índices de contenido solo ante consultas demostradas.

### P-INT-009 — Retención de logs técnicos

- duración definitiva, volumen, archivo, acceso, sanitización y purga
  auditable.
- **Recomendación mínima:** resumen auditable permanente y logs técnicos
  detallados durante 90 días; su purga no elimina manifests, hashes, resultados,
  checkpoints ni auditoría.

## 22. Fuentes oficiales de referencia

- [NVD API](https://nvd.nist.gov/developers/vulnerabilities)
- [NVD Data Feeds](https://nvd.nist.gov/vuln/data-feeds)
- [FIRST EPSS Data](https://www.first.org/epss/data)
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [CVE List V5](https://github.com/CVEProject/cvelistV5)

Estas referencias identifican contratos oficiales de adquisición. La frecuencia
TIVM es una decisión operacional propia.

## Condición de avance

Antes del modelo físico definitivo deben:

- traducirse el modelo híbrido aprobado a un diseño físico revisable;
- definir constraints, versionado y publicación transaccional sin escribir
  todavía migraciones productivas;
- resolver capabilities, límites técnicos y atomicidad de credenciales;
- validar el contrato de progreso/error para lotes asíncronos;
- conservar reproducibles las métricas del benchmark durante la revisión.

La aprobación de 0.3 no aprueba DDL, modelos, endpoints, jobs, frontend,
exploitability, riesgo, IA, exploits ni PoC.
