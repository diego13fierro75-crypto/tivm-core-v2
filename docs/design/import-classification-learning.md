# Contrato de diseño — Aprendizaje de clasificación de Importaciones

| Campo | Valor |
| --- | --- |
| Versión | `0.2` |
| Fecha | `2026-08-28` |
| Estado | `BORRADOR PARA REVISIÓN` |
| Proyecto | `TIVM Core v2` |

Este documento es un contrato de diseño revisable. No autoriza una migración,
un modelo ML, endpoints, jobs, UI, entrenamiento ni activación automática.

## 1. Propósito

En Importaciones, «aprendizaje» significa recordar resoluciones aprobadas,
generalizarlas solamente cuando la identidad semántica y el contrato son
verificables, sugerir clasificaciones para definiciones nuevas y reducir
revisión humana sin perder abstención, trazabilidad ni control.

No significa aceptar automáticamente un archivo desconocido ni convertir una
resolución operativa de un tenant en conocimiento global.

La auditoría de Moderna confirmó que `classification_reviews` es una memoria
operativa tenant/batch-aware: no consulta decisiones anteriores, no cruza
source instances ni tenants, y `final_classification` no es aprendizaje
reutilizable. El archivo completo tuvo 3.065 registros, 16 `REVIEW_REQUIRED` y
solo dos definiciones ambiguas (`CO-0023`, 12 ocurrencias; `RE-0034`, 4).
Ese corpus es válido para probar reglas, no para entrenar ML.

## 2. Alcance y no objetivos

### Alcance

- clasificación de hallazgos normalizados;
- memoria universal de reglas aprobadas;
- dataset global sanitizado y versionado;
- entrenamiento e inferencia ML asistidos;
- revisión humana, promoción, suspensión, reemplazo y rollback;
- métricas, drift y auditoría.

### Fuera de alcance

- parsing automático de esquemas desconocidos;
- cálculo de riesgo, SLA o MTTR;
- Inteligencia CVE;
- deduplicación, `NEW`, `REOBSERVED` o `DUPLICATE` mediante ML;
- identidad de activos o findings;
- generación de severidad;
- validez estructural del archivo;
- descarte de evidencia;
- publicación autónoma inicial;
- LLM externo;
- aprendizaje online después de cada importación.

La severidad es propiedad de cada ocurrencia: `ACTIONABLE` normaliza la
severidad reportada; `INFORMATIONAL` conserva severidad técnica `NULL`.

## 3. Arquitectura híbrida

```mermaid
flowchart LR
    A[Fuente / artifact] --> B[Parser y contrato]
    B --> C{Clasificación explícita válida?}
    C -->|Sí| D[Conservar clasificación de fuente]
    C -->|No| E[Evaluar regla determinista del contrato]
    E --> F{Resultado determinista definitivo?}
    F -->|Sí| G[Continuar con resultado contractual]
    F -->|REVIEW_REQUIRED| H[Consultar regla universal exacta]
    H --> I{Regla compatible activa?}
    I -->|Sí| J[Aplicar regla universal exacta]
    J --> G
    I -->|No| K[Inferencia ML asistida]
    K --> L[Confianza, novedad y OOD]
    L --> M[REVIEW_REQUIRED + revisión humana]
    J --> M
    M --> N[Decisión humana operativa]
    N --> O{Aprobación global explícita?}
    O -->|No| P[Continuar solo el batch]
    O -->|Sí| Q[Regla universal versionada]
    Q --> R[Dataset sanitizado]
    R --> S[Snapshot inmutable]
    S --> T[Entrenamiento reproducible]
    T --> U[Modelo validado]
    U --> V[Modelo activo aprobado]
    V -.->|Solo Fase E, si se aprueba| K
```

La memoria universal sigue siendo necesaria con ML: es exacta, explicable,
determinista, auditable y puede bloquear una inferencia ambigua. ML solo
propone; los servicios deterministas siguen gobernando identidad, severidad,
comparación histórica, validación y publicación.

Precedencia obligatoria:

1. clasificación explícita y válida de la fuente;
2. si no existe, evaluación determinista del contrato;
3. si el contrato produce un resultado definitivo, continuar sin consultar
   memoria ni ML;
4. solo si produce `REVIEW_REQUIRED`, consultar una regla universal exacta y
   compatible;
5. si no existe regla compatible, ejecutar ML asistido;
6. durante las fases iniciales, toda inferencia ML termina en revisión humana;
7. la aplicación automática pertenece exclusivamente a la Fase E.

Una regla universal y ML nunca sobrescriben una clasificación explícita válida
ni una clasificación determinista definitiva del contrato. Cualquier
divergencia se conserva como señal de observabilidad y no altera la
precedencia.

## 4. Identidad semántica universal

La clave universal recomendada es la combinación de:

- `contract_family`;
- `subject_type`;
- `authority_kind`;
- `external_definition_id`;
- `semantic_fingerprint`;
- versión compatible de contrato, parser, mapping y esquema normalizado.

La huella se calcula de forma canónica y reproducible a partir de los campos
clasificatorios del contrato:

- nombre normalizado;
- descripción normalizada/sanitizada;
- categoría y subcategoría;
- recomendación;
- familia o tipo de finding;
- otros campos explícitamente declarados clasificatorios por el contrato.

Algoritmo inicial recomendado, versionado como
`semantic_fingerprint_version`:

1. seleccionar únicamente campos clasificatorios declarados por el contrato;
2. representar cada campo por su nombre y valor, nunca concatenar solo valores;
3. distinguir un campo ausente de un campo presente vacío;
4. normalizar Unicode con `NFKC`;
5. eliminar espacios iniciales/finales;
6. colapsar secuencias internas de whitespace;
7. normalizar terminadores de línea;
8. aplicar `casefold` solo a campos declarados case-insensitive;
9. conservar el case cuando el contrato lo declare significativo;
10. serializar JSON canónico UTF-8 con claves ordenadas;
11. calcular SHA-256 sobre esos bytes UTF-8;
12. almacenar la versión de la huella junto al hash.

La entrada canónica incluye `contract_family`, la versión del esquema semántico,
los nombres de campos y sus valores canónicos. Excluye siempre tenant,
ocurrencia, asset y artifact. Un cambio del algoritmo crea una nueva versión y
no reinterpreta silenciosamente hashes anteriores.

No forman parte de la huella ni de la clave universal:

- `tenant_id` o cliente;
- import, batch o artifact;
- nombre de archivo o número de fila;
- occurrence ID;
- IP, hostname o URL concreta;
- usuario;
- source instance o namespace específico de un cliente;
- fecha de detección.

El recurso afectado puede participar en la identidad de la ocurrencia, pero no
debe convertir una URL concreta en una regla universal de clasificación.

Si el código permanece igual y cambia el significado (nombre, descripción,
categoría o recomendación), cambia la huella. La regla anterior no se aplica,
se conserva intacta y se crea `REVIEW_REQUIRED` con indicación de drift.

La auditoría comparó `contract + definition_key`, esa clave más huella, y
`authority + definition_key + huella`. La primera tiene colisiones por drift;
la segunda es una base segura; la tercera es la recomendada cuando la
autoridad esté formalizada. El modelo actual tiene contrato/parser/mapping y
campos del finding, pero todavía carece de `authority_kind`, `subject_type` y
una huella semántica persistida como concepto de dominio.

La identidad exacta y las features ML son capas distintas. La regla exacta
puede usar autoridad, contrato, tipo de sujeto, `external_definition_id`,
huella semántica y compatibilidad técnica. El modelo no debe recibir
automáticamente esos campos como features: `external_definition_id` sirve para
búsqueda exacta, pero se excluye del baseline ML para evitar memorizar códigos.

Features candidatas iniciales:

- nombre;
- descripción;
- categoría y subcategoría;
- recomendación;
- familia semántica del contrato;
- idioma, solo si se determina de forma controlada.

Tenant, source instance, namespace de cliente, asset, URL, IP y occurrence ID
están prohibidos como features. Se versionan por separado la identidad
semántica y el esquema de features ML.

Para el primer contrato se recomienda provisionalmente
`subject_type = SOURCE_DEFINITION` y una autoridad estable derivada del
contrato o source system global, nunca de source instance o namespace del
cliente. El nombre definitivo de la columna o enumeración queda pendiente de
inspección del modelo vigente.

La compatibilidad inicial debe ser conservadora: una regla solo se aplica con
contrato, parser, mapping y esquema normalizado compatibles. Una versión
desconocida o incompatible produce `REVIEW_REQUIRED`; nunca se asume
compatibilidad por compartir únicamente `external_definition_id`. Más adelante
podrán declararse compatibilidades explícitas entre versiones.

## 5. Memoria universal

La resolución operacional permanece asociada al tenant, batch y source
instance. Puede desbloquear una importación, pero nunca activa conocimiento
global por sí sola.

La futura regla universal debe tener estados:

- `DRAFT`;
- `ACTIVE`;
- `SUSPENDED`;
- `SUPERSEDED`.

Solo puede decidir `ACTIONABLE` o `INFORMATIONAL`. Nunca puede producir
`NOT_PROCESSABLE`; los errores estructurales continúan gobernados por contrato
y validación.

Cada regla requiere fundamento, evidencia de origen, aprobador global,
versionado, vigencia, compatibilidad técnica, relación de reemplazo y
auditoría append-only. La aplicación debe ser exacta, con comparación de
huella y versiones, y debe registrar cualquier drift o incompatibilidad.

La severidad no se almacena como decisión universal. Se conserva y normaliza
por ocurrencia; los informativos mantienen severidad técnica `NULL`.

## 6. Dataset de entrenamiento

Una decisión se convierte en etiqueta únicamente mediante una política de
procedencia explícita. Una simple resolución tenant-aware no es una etiqueta
global.

Niveles de procedencia:

### `HUMAN_APPROVED`

Decisión universal aprobada por el administrador de plataforma. Tiene la
máxima confianza y es apta para entrenamiento.

### `TRUSTED_SOURCE`

Clasificación explícita de una fuente cuyo contrato y semántica fueron
validados. No se incorpora automáticamente: requiere política de aceptación y
trazabilidad.

### `DETERMINISTIC_CONTRACT`

Clasificación producida por una regla contractual validada. Conserva la versión
de la regla y debe evaluarse para evitar que ML solo copie reglas existentes.

### `MODEL_PREDICTED`

Nunca es etiqueta de entrenamiento. Solo puede convertirse en etiqueta después
de decisión humana o aprobación formal.

La política inicial puede usar exclusivamente `HUMAN_APPROVED`. El benchmark
posterior debe comparar de forma controlada:

- solo `HUMAN_APPROVED`;
- `HUMAN_APPROVED + TRUSTED_SOURCE`;
- incorporación justificada de `DETERMINISTIC_CONTRACT`.

No se aprueba todavía una combinación definitiva.

Cada ejemplo debe ser:

- sanitizado y minimizado;
- independiente de tenant, cliente y artefacto;
- libre de activos, IPs, hostnames, URLs y evidencia cruda;
- libre de predicciones no confirmadas;
- identificable por un hash reproducible;
- ligado a una versión del esquema de features;
- ligado a la regla y decisión que lo originaron;
- retirable sin reescribir snapshots históricos.

Se distinguen tres niveles:

1. registro operacional tenant-aware;
2. ejemplo global sanitizado;
3. snapshot inmutable de entrenamiento.

Una etiqueta retirada no se borra de snapshots ya usados: se marca como
retirada y se excluye de nuevos snapshots.

## 7. Estrategia ML realista

Baseline recomendado para el primer benchmark:

- TF-IDF para texto español/inglés;
- regresión logística o clasificador lineal;
- entrenamiento e inferencia local en CPU;
- artifact pequeño fuera de PostgreSQL;
- metadatos, métricas y hash del artifact en PostgreSQL.

Es la alternativa inicial con mejor equilibrio entre tamaño de corpus,
explicabilidad, coste, latencia, memoria, privacidad y reproducibilidad. No se
elige un algoritmo complejo sin benchmark.

Alternativas a comparar, sin adoptar todavía:

- embeddings locales y nearest-neighbor;
- transformer local;
- LLM local o externo.

La decisión debe basarse en mediciones del corpus real y no en complejidad
aparente. El artifact binario nunca se almacena dentro de PostgreSQL.

## 8. Active Learning

El ciclo futuro es:

1. detectar una definición nueva;
2. buscar una regla universal exacta;
3. generar inferencia ML;
4. calcular confianza, novedad y señales OOD;
5. presentar casos inciertos;
6. obtener decisión humana;
7. promover explícitamente una regla universal, si procede;
8. incorporar el ejemplo aprobado;
9. entrenar una nueva versión;
10. validar y activar explícitamente.

El modelo nunca se entrena automáticamente con sus propias predicciones.

Durante las Fases C y D, el modelo únicamente propone. Incluso con confianza
alta, la decisión pasa por revisión humana; la confianza solo ordena y prioriza
casos. La automatización de publicación permanece deshabilitada.

En la Fase E podrá evaluarse aplicación automática, configurable por clase.
Un falso `INFORMATIONAL` es el riesgo principal y puede requerir una política
más restrictiva que `ACTIONABLE`. Los umbrales no se aprueban todavía.

## 9. Confianza y abstención

No se fijan umbrales definitivos en esta versión. Deben evaluarse:

- confianza calibrada y calibration error;
- similitud y distancia al corpus;
- detección out-of-distribution;
- cobertura;
- tasa de abstención;
- precisión y recall por clase;
- falsos `INFORMATIONAL`;
- falsos `ACTIONABLE`;
- matriz de confusión.

El riesgo principal es etiquetar como `INFORMATIONAL` algo que requiere
análisis. Si el modelo, el catálogo o sus features no están disponibles, el
flujo debe degradar a `REVIEW_REQUIRED`, nunca a una decisión silenciosa.

## 10. Evaluación sin fuga de datos

La separación de entrenamiento y prueba debe considerar:

- identidad semántica;
- contrato/familia;
- fuente;
- un identificador de agrupación de tenant pseudónimo, no reversible, solo en
  un manifest restringido de evaluación;
- tiempo.

Ese pseudónimo no forma parte de features, no se almacena en el dataset global
ni en artifacts del modelo, no se expone entre clientes y se usa únicamente
para construir splits y medir fuga. El manifest es separable y descartable
según la política de retención.

No se deben dividir aleatoriamente las ocurrencias repetidas de una misma
definición entre entrenamiento y prueba. Una definición con 100 ocurrencias
sigue siendo una identidad semántica, no 100 ejemplos independientes.

El benchmark debe medir generalización a nuevas definiciones y estabilidad
ante cambios de contrato/parser, no solo memorización textual.

## 11. Registro de modelos

El registro conceptual debe conservar:

- modelo y versión;
- algoritmo y parámetros;
- esquema de features;
- snapshot del dataset;
- hashes de dataset, configuración y artifact;
- métricas y calibración;
- referencia al artifact externo;
- fecha y actor de entrenamiento;
- estado `DRAFT`, `VALIDATED`, `ACTIVE` o `RETIRED`;
- modelo reemplazado;
- información de rollback.

Una versión nueva nunca se activa automáticamente: debe compararse con el
baseline y el modelo activo y aprobarse explícitamente.

## 12. Registro de predicciones

Cada inferencia debe conservar:

- versión del modelo;
- regla o contrato aplicable;
- clasificación propuesta;
- confianza y novedad;
- razones o características explicativas;
- decisión humana posterior;
- coincidencia o discrepancia;
- correlation ID y timestamps.

Las predicciones relacionadas con registros de clientes son tenant-aware,
están protegidas por RLS y no se proyectan como memoria global sin promoción.

## 13. Entrenamiento y activación

Inicialmente el entrenamiento es manual, local y reproducible. Cada ejecución
produce una versión candidata y sus métricas; la activación requiere aprobación
del administrador de la plataforma y rollback inmediato disponible.

La automatización programada debe diferirse hasta disponer de volumen,
diversidad, estabilidad temporal y métricas suficientes.

## 14. Datos mínimos y criterio de inicio

No se aprueba un número fijo de ejemplos como verdad universal. El benchmark
debe considerar simultáneamente:

- definiciones únicas;
- representación de ambas clases;
- diversidad de contratos y autoridades;
- diversidad temporal;
- ausencia de duplicación semántica;
- calidad y trazabilidad de las etiquetas.

El corpus actual de Moderna tiene solo dos definiciones ambiguas y es
insuficiente para entrenar ML. Sí es suficiente para probar la memoria
universal, el drift y el aislamiento.

## 15. Seguridad y privacidad

El diseño debe incluir:

- sanitización y minimización antes de cruzar la frontera global;
- separación estricta de datos globales y tenant-aware;
- prevención de fuga entre clientes;
- ACL y capability global para administrar reglas/modelos;
- RLS para predicciones operativas;
- integridad y hashes de artifacts;
- logs sin evidencia sensible;
- detección y revisión de poisoning;
- control de calidad de etiquetas;
- suspensión y rollback.

La capability conceptual es `imports.classification_rules.manage`, global y
exclusiva del administrador de la plataforma. No depende de nombres rígidos
como `super_admin`. Una capability read-only separada,
`imports.classification_rules.read`, puede ser necesaria para consultar el
catálogo y su historial.

El IAM vigente debe auditarse antes de cerrar el diseño físico: sus capabilities
actuales son tenant-aware, mientras que esta autorización debe ser global. Hay
dos alternativas pendientes: extender IAM correctamente para alcance plataforma
o introducir una base global mínima reutilizable. No se permite autorizar por
nombre de rol, comparar con el texto `super_admin`, otorgar la capability a
administradores tenant ni añadir una excepción específica al servicio de
reglas. Si la capacidad global requiere una migración propia, será una
dependencia explícita y no se inflará silenciosamente `0031`.

## 16. Funcionamiento degradado

El subsistema de aprendizaje nunca debe convertirse en un punto único de fallo:

- si ML no está disponible, continúa la regla universal o
  `REVIEW_REQUIRED`;
- si el catálogo no está disponible, no se invoca ML como reemplazo silencioso;
- si falla la normalización semántica, se conserva el registro y se envía a
  revisión;
- ningún fallo del subsistema descarta filas;
- Importaciones debe seguir funcionando sin ML.

## 17. Observabilidad

Como mínimo deben observarse:

- reglas activas, suspendidas y reemplazadas;
- aplicaciones exactas;
- predicciones y abstenciones;
- revisiones humanas;
- acuerdos y desacuerdos;
- drift;
- modelo activo y última ejecución;
- fallos de entrenamiento e inferencia;
- tiempo ahorrado y cobertura automatizada.

## 18. UI conceptual

La futura ruta sería **Administración → Aprendizaje de importaciones**, con:

- Reglas universales;
- Casos pendientes;
- Dataset;
- Modelos;
- Métricas;
- Ejecuciones y logs.

La interfaz debe distinguir visualmente clasificación de fuente, regla
determinista, regla universal, sugerencia ML y decisión humana.

## 19. Diseño físico preliminar

Inventario conceptual, sin DDL:

| Estructura | Propósito | Momento sugerido |
|---|---|---|
| Reglas universales | Identidad semántica, decisión, estado, compatibilidad y aprobación | `0031` |
| Eventos de reglas | Historial append-only y correlation IDs | `0031` |
| Ejemplos sanitizados | Features y etiqueta global retirada/promovida | Posterior a `0031` |
| Snapshots de dataset | Conjunto inmutable reproducible | Posterior a `0031` |
| Versiones de modelo | Artifact externo, hashes, métricas y estados | Benchmark ML |
| Ejecuciones de entrenamiento | Auditoría reproducible y errores | Benchmark ML |
| Evaluaciones | Baseline, calibración, drift y promoción | Benchmark ML |
| Predicciones | Resultado tenant-aware de inferencia | Producción asistida |

La fase `0031` debe limitarse a reglas universales, eventos, semantic
fingerprint, capability, aplicación exacta y auditoría. No debe incluir todavía
dataset, modelo, jobs ni predicciones.

## 20. Fases de implementación

### Fase A — futura `0031`

- reglas universales globales;
- eventos append-only;
- semantic fingerprint;
- capability global;
- aplicación exacta y detección de drift;
- auditoría y optimistic locking;
- sin ML entrenado.

### Fase B — captura de etiquetas

- promoción sanitizada;
- snapshots de dataset;
- métricas de cobertura;
- sin clasificación automática por ML.

### Fase C — benchmark ML

- baseline TF-IDF/lineal;
- evaluación por identidad semántica y tiempo;
- calibración;
- registro de modelos;
- inferencia asistida.

### Fase D — producción asistida

- sugerencias explicables;
- abstención;
- revisión humana;
- active learning controlado.

### Fase E — automatización condicionada

Solo después de cumplir métricas, volumen, diversidad, controles de drift,
privacidad, rollback y aprobación de plataforma.

## 21. Criterios de aceptación futuros

La implementación deberá demostrar:

- universalidad sin `tenant_id`;
- aislamiento y ausencia de fuga entre tenants;
- precedencia correcta;
- no aplicación ante drift;
- abstención segura;
- reproducibilidad por hashes;
- auditoría completa;
- rollback;
- no entrenamiento con predicciones propias;
- preservación de evidencia;
- comportamiento seguro con modelo apagado o fallido;
- funcionamiento completo sin ML;
- severidad por ocurrencia;
- informativos sin severidad técnica;
- replay idempotente;
- control de concurrencia;
- protección contra IDOR y usuarios tenant sin capability global.

## 22. Matriz de pruebas futura

| Dimensión | Casos mínimos |
|---|---|
| Alcance | mismo tenant/fuente; mismo tenant/otra fuente; otro tenant; namespace distinto |
| Semántica | misma definición/huella; mismo código/huella distinta; código distinto/huella igual |
| Compatibilidad | contrato/parser/mapping compatible; versión incompatible |
| Estado | regla `DRAFT`, `ACTIVE`, `SUSPENDED`, `SUPERSEDED` |
| Flujo | replay; concurrencia; rollback; modelo no disponible |
| Seguridad | RLS/IDOR; usuario tenant sin capability; administrador de plataforma |
| Resultado | `ACTIONABLE`; `INFORMATIONAL`; abstención; severidad por ocurrencia |
| Datos | sin evidencia cruda; hash reproducible; retiro de ejemplo |
| Evaluación | split por identidad, contrato, tiempo y pseudónimo solo en manifest restringido |
| Auditoría | actor, motivo, versiones, correlation ID y eventos append-only |

## 23. Decisiones y pendientes

### Decisiones aprobadas

- reglas universales globales y sin `tenant_id`;
- resolución operacional separada de regla universal;
- precedencia fuente → contrato definitivo → regla universal exacta → ML
  asistido → revisión;
- ML no decide identidad, severidad, comparación ni publicación;
- `ACTIONABLE`/`INFORMATIONAL` como únicas decisiones aprendibles;
- capability global `imports.classification_rules.manage`;
- severidad por ocurrencia;
- primera etapa sin automatización de publicación;
- identidad exacta separada de features ML;
- las predicciones nunca se autoentrenan;
- tenant prohibido como feature;
- ML inicialmente asistido;
- funcionamiento seguro sin ML.

### Recomendaciones de este borrador

- semantic fingerprint canónica;
- canonicalización `NFKC`, JSON canónico, SHA-256 y versionado de fingerprint;
- baseline TF-IDF + clasificador lineal;
- niveles de procedencia de etiquetas;
- compatibilidad técnica conservadora;
- artifact ML fuera de PostgreSQL;
- entrenamiento manual y activación explícita;
- auditoría focalizada de IAM antes del diseño físico definitivo;
- `0031` limitada al catálogo universal y su auditoría.

### Pendientes de aprobación

- autoridad y `subject_type` definitivos por contrato;
- contrato de compatibilidad de parser/mapping;
- umbrales y política de abstención después del benchmark;
- criterios cuantitativos de volumen/diversidad;
- retención y revisión de ejemplos retirados;
- alcance final de capability read-only;
- política de reemplazo y rollback de modelos;
- mecanismo físico de capability global;
- política definitiva de fuentes confiables;
- selección definitiva de features;
- retención del manifest restringido para splits;
- reglas de compatibilidad entre versiones;
- umbrales separados por clase.
