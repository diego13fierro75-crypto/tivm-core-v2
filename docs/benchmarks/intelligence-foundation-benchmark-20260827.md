# Benchmark controlado — Fundación de Inteligencia

| Campo | Valor |
| --- | --- |
| Proyecto | `TIVM Core v2` |
| Contrato evaluado | `docs/design/intelligence-foundation-contract.md`, versión `0.2` |
| Fecha de ejecución | `2026-08-27` UTC |
| Tipo | Benchmark experimental; no constituye diseño físico productivo |
| Resultado | **GO condicionado para iniciar el diseño físico** |

## Clasificación de evidencia

### CONFIRMADO

- Las mediciones de descarga proceden de NVD, FIRST y CISA mediante HTTPS.
- Las muestras contienen 1.000 y 10.000 CVE reales; la segunda contiene a la
  primera.
- Los tamaños PostgreSQL, filas, índices, TOAST, WAL y tiempos se obtuvieron en
  PostgreSQL 18.4 disposable con `fsync=on` y `full_page_writes=on`.
- A 10.000 CVE, el índice mínimo ocupó 22.044.672 bytes; el híbrido totalmente
  enriquecido ocupó 76.455.936 bytes con CPE JSONB y 87.818.240 bytes con CPE
  relacional.
- La reingesta de los cuatro escenarios enriquecidos al 100 % insertó cero
  filas duplicadas y produjo crecimiento físico de cero bytes.
- Los artifacts descargados individualmente estuvieron por debajo de 100 MiB.

### INFERIDO

- Las cifras para 25.000 CVE son extrapolaciones afines ajustadas entre las
  mediciones de 1.000 y 10.000 por escenario. No se cargaron 25.000 CVE.
- La reserva de 90 días de NVD `modified` se estima con 90 veces el tamaño del
  artifact observado el 2026-08-27. El contenido diario futuro puede variar.
- El porcentaje enriquecido viable depende simultáneamente del historial EPSS
  activo y de la retención efectiva de artifacts.
- JSONB resulta preferible para fase 1 porque conserva el documento oficial y,
  en esta muestra, consume menos espacio y recupera el árbol más rápido.

### DESCONOCIDO

- Distribución real por año, complejidad y porcentaje enriquecido de los
  20.000–25.000 CVE que conocerá una instalación productiva.
- Número real de días con hash NVD distinto dentro de una ventana de 90 días.
- Retención definitiva de revisiones KEV, compresión del almacén privado y
  costo del mecanismo productivo de artifacts.
- Rendimiento concurrente, latencia de red en otras instalaciones y tasa real
  de crecimiento anual.
- Efecto exacto de RLS y proyecciones tenant-aware, fuera del esquema global
  autorizado para este benchmark.

## 1. Resumen ejecutivo

La capacidad de 25.000 CVE es realista, pero no para cualquier combinación de
retención, enriquecimiento e historial. PostgreSQL no es el factor limitante:
la proyección del híbrido JSONB es 86,59 MiB con 25 % enriquecido, 121,35 MiB
con 50 % y 177,15 MiB con 100 %. El factor dominante es la retención inicial de
90 artifacts NVD `modified`, estimada en 382,64 MiB con el único día medido.

La combinación recomendada para diseñar fase 1 es:

- 25.000 CVE indexados;
- híbrido con CPE/configurations JSONB validado;
- hasta 50 % enriquecido como guardrail inicial, no como descarte automático;
- historial EPSS de 90 días para hasta 25 % activos;
- artifacts steady-state estimados conforme al contrato 0.2.

Esta combinación proyecta **589,22 MiB**, deja **10,78 MiB** hasta el objetivo
de 600 MiB y 110,78 MiB hasta la revisión obligatoria de 700 MiB. El margen es
estrecho: para operación prudente se recomienda 25 % enriquecido y 25 % activo,
que proyecta **554,45 MiB** y deja 45,55 MiB hasta 600 MiB.

La decisión es **GO condicionado para iniciar el diseño físico**, y **NO-GO**
para aprobar todavía una configuración productiva con 100 % enriquecido o con
retención NVD no acotada por bytes.

## 2. Entorno

| Propiedad | Valor confirmado |
| --- | --- |
| Repositorio | `/home/dfierro/projects/tivm-core-v2` |
| Rama / HEAD | `main` / `22eed75` |
| Contrato | versión `0.2` |
| SHA-256 del contrato | `ecb3bddddbd07e8b7b76b5c303a4b0f9c56e3f6021f6a26ba03c98b21bc3db25` |
| PostgreSQL | 18.4, Debian |
| Base | `intelligence_benchmark_r3`, clúster disposable |
| Transporte PostgreSQL | socket Unix temporal; TCP deshabilitado |
| Puerto lógico | `55483` |
| Bloque | 8.192 bytes |
| `shared_buffers` | 16.384 bloques, 128 MiB |
| Durabilidad | `fsync=on`, `full_page_writes=on`, `wal_compression=off` |
| Python | 3.13.12 |
| RSS máximo del benchmark PostgreSQL | 272.008 KiB |
| Espacio libre inicial | 1.000.691.232.768 bytes |
| Memoria disponible inicial | 11.086.753.792 bytes |

No se usó Alembic. El clúster se inicializó vacío en un directorio `mktemp`.
Todos los DSN experimentales apuntaron expresamente a su socket temporal; no se
leyó `.env` ni se intentó conectar a `tivm_core_v2`.

## 3. Fuentes y hashes

| Artifact oficial | URL final | Tipo | Bytes | SHA-256 |
| --- | --- | --- | ---: | --- |
| FIRST EPSS 2026-08-26 | `https://epss.empiricalsecurity.com/epss_scores-2026-08-26.csv.gz` | `binary/octet-stream` | 2.577.312 | `abfb9adebd2103bcd49b3341b82e6a7b2cfbacb09034f2d6f1ba32649a138389` |
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | `application/json` | 1.612.589 | `976a7ed85f6654bb6b080822eb89c3a8980cf948f896fae8509178268461d44a` |
| NVD 2002 | `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2002.json.gz` | `application/x-gzip` | 2.176.229 | `f0dc5a0b5f1b0ef9e1d4d213e00d41a836f07cc1a993970afdf32b32940f579f` |
| NVD 2010 | `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2010.json.gz` | `application/x-gzip` | 4.359.767 | `3612ffd37b160446c1f75a67830ec7cd38f0baa75047c410cd0c3f67992e1ad8` |
| NVD 2020 | `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2020.json.gz` | `application/x-gzip` | 13.979.100 | `80163965d23d489ad514b51168f897bf1ba26d9fc633e0f66cb6d3940d95545c` |
| NVD 2024 | `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2024.json.gz` | `application/x-gzip` | 24.983.095 | `0a8cc360e44e6dff40fd4cfdaf4c3789048a59e826577ddeb20debfddb6b41dd` |
| NVD 2026 | `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz` | `application/x-gzip` | 25.455.922 | `06cda53e9692a95693402e2eda4e08c9e314d3ef4e2a1c82a0a0e3de76dcb6f0` |
| NVD modified | `https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz` | `application/x-gzip` | 4.458.051 | `13643507ebcf29ecc9534f26052197bfd8d5d7db7a9f701104b90a513771fb71` |
| NVD API CVE-2024-3094 | `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-3094` | `application/json` | 13.076 | `de54451afb3590c698bbb3f1cd4f699c5cc31afd9d80b8039eaf3d721dc05bc3` |

Se descargaron 79.615.141 bytes en total; 75.425.240 correspondieron a NVD.
El máximo artifact descargado fue NVD 2026: **25.455.922 bytes, 24,28 MiB**.
Las cabeceras NVD y EPSS declararon `Content-Length` coincidente con los bytes
finales; CISA no declaró `Content-Length` en la respuesta HEAD observada. La
ventana de descarga fue 2026-08-27 01:51–02:05 UTC.

## 4. Metodología

1. Se verificaron Git, contrato, herramientas, disco y memoria.
2. Cada descarga usó HTTPS, redirects HTTPS limitados a tres, timeout y límite
   duro de 104.857.600 bytes.
3. Se registraron URL final, media type, bytes, duración, RSS y SHA-256.
4. Los feeds NVD se recorrieron mediante un parser incremental del array
   `vulnerabilities`, sin materializar el feed descomprimido.
5. Se construyeron estratos 2002, 2010, 2020, 2024 y 2026.
6. Se cargaron schemas distintos para cada alternativa y escenario; no se
   truncaron ni reutilizaron tablas entre escenarios.
7. Se ejecutó `VACUUM (ANALYZE)` antes de medir tamaños y consultas.
8. La extrapolación a 25.000 ajustó una pendiente entre 1.000 y 10.000 para cada
   escenario, incorporando el crecimiento observado de tablas, índices y TOAST.

La muestra principal no contiene datos sintéticos. Solo la simulación
incremental y las 90 fechas históricas usan variaciones deterministas sobre la
forma de filas reales; estas mediciones están separadas.

## 5. Muestras

### 5.1 Selección reproducible

Algoritmo:

```text
estratos = [2002, 2010, 2020, 2024, 2026]
orden = SHA-256(CVE) ascendente dentro de cada estrato
reservas = mínimo hash por característica obligatoria
muestra A = 200 CVE por estrato
muestra B = 2.000 CVE por estrato, incluyendo A
```

| Muestra | CVE | SHA-256 del JSONL temporal |
| --- | ---: | --- |
| A | 1.000 | `247e06a78f43e9635fa434632294b55ddd41baec05401a2880cadc4f6917feda` |
| B | 10.000 | `d86a2f29afb5edb0cf9888f888a251b6f7ec8cd290c1a454f8f3d85c7af3f616` |

### 5.2 Cobertura efectiva

| Característica | A: 1.000 | B: 10.000 |
| --- | ---: | ---: |
| CVSS v4.0 | 86 | 858 |
| CVSS v3.1 | 581 | 5.683 |
| CVSS v3.0 | 31 | 321 |
| CVSS v2.0 | 599 | 5.922 |
| Sin CVSS | 36 | 397 |
| Varias autoridades | 392 | 3.859 |
| Con CWE | 958 | 9.552 |
| Sin CWE | 42 | 448 |
| Con CPE | 824 | 8.190 |
| Configuración compleja | 398 | 3.866 |
| CISA KEV | 3 | 30 |
| Sin EPSS | 30 | 337 |
| Estado especial/rechazado | 30 | 337 |

La muestra B contiene 63.936 referencias declaradas antes de deduplicar,
91.257 coincidencias CPE y hasta 1.321 coincidencias CPE en un CVE. La mayor
cantidad de referencias en un CVE fue 164.

Estados B: 6.366 `Modified`, 1.847 `Analyzed`, 1.049 `Deferred`, 337
`Rejected`, 268 `Received`, 103 `Awaiting Analysis` y 30
`Undergoing Analysis`.

## 6. Alternativas experimentales

### A — Índice mínimo

Identidad, identificador, resumen, CVSS preferido, EPSS actual, KEV, CWE,
fechas y procedencia mínima.

### B — Híbrido con CPE JSONB

Base A para todos; para el subconjunto enriquecido se conservaron descripciones,
todas las métricas CVSS, CWE, referencias y el documento completo
CPE/configurations como JSONB. Las relaciones principales permanecieron
normalizadas.

### C — Híbrido con CPE relacional

Base B, sustituyendo el documento CPE por revisiones, nodos con padre,
posición, operador y negación, y hojas con `vulnerable`, criterio y cuatro
límites de versión.

Ambas representaciones conservan la semántica observada. B conserva además el
documento fuente sin reconstrucción; C hace consultables sus partes con SQL.

## 7. Resultados de descarga

| Fuente | Comprimido/transferido | Descomprimido | Descarga | Parsing | RSS máximo de parsing |
| --- | ---: | ---: | ---: | ---: | ---: |
| NVD 2002 | 2.176.229 B | 26.364.247 B | 1,36 s | 1,21 s | 134.924 KiB acumulado |
| NVD 2010 | 4.359.767 B | 46.054.578 B | 3,11 s | 1,32 s | 152.972 KiB acumulado |
| NVD 2020 | 13.979.100 B | 161.267.380 B | 45,99 s | 6,48 s | 173.708 KiB acumulado |
| NVD 2024 | 24.983.095 B | 284.652.805 B | 44,25 s | 12,25 s | 187.456 KiB acumulado |
| NVD 2026 | 25.455.922 B | 295.083.288 B | 92,16 s | 15,77 s | 202.432 KiB acumulado |
| NVD modified | 4.458.051 B | 60.349.547 B | 8,13 s | 2,07 s | 39.204 KiB |
| EPSS | 2.577.312 B | 11.079.437 B | 2,42 s | 0,50 s filtrado | 40.720 KiB |
| KEV | 1.612.589 B | no comprimido | 5,18 s | 0,009 s | no material |

El RSS máximo de los procesos de descarga estuvo entre 16.832 y 17.180 KiB.

Los feeds anuales contenían 122.019 CVE y sumaban 70.954.113 bytes
comprimidos / 813.422.298 descomprimidos. El JSONL de los 10.000 seleccionados
ocupó 46.857.508 bytes: el filtrado evitó persistir 112.019 registros y redujo
la representación fuente conservada al 5,76 % de los bytes descomprimidos.

Advertencia de ejecución: el feed NVD 2026 tuvo un reintento de transferencia
por pérdida de seguimiento de una sesión; la primera transferencia completó y
renombró el mismo archivo mientras el reintento terminaba. Quedó una sola copia
final, validada por gzip, recuento y SHA-256. La duración informada corresponde
a la transferencia que produjo el artifact final.

## 8. Resultados PostgreSQL

### 8.1 Tamaño total por escenario

| Muestra | Alternativa | Enriquecido | Bytes | MiB | Carga |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1.000 | A | 0 % | 3.899.392 | 3,72 | 1,37 s |
| 1.000 | B | 0 % | 4.071.424 | 3,88 | 1,28 s |
| 1.000 | B | 10 % | 5.144.576 | 4,91 | 1,66 s |
| 1.000 | B | 25 % | 6.012.928 | 5,73 | 2,01 s |
| 1.000 | B | 50 % | 7.643.136 | 7,29 | 2,70 s |
| 1.000 | B | 100 % | 10.878.976 | 10,38 | 4,15 s |
| 1.000 | C | 0 % | 4.112.384 | 3,92 | 1,73 s |
| 1.000 | C | 10 % | 5.439.488 | 5,19 | 2,70 s |
| 1.000 | C | 25 % | 6.414.336 | 6,12 | 3,36 s |
| 1.000 | C | 50 % | 8.216.576 | 7,84 | 5,29 s |
| 1.000 | C | 100 % | 11.984.896 | 11,43 | 9,18 s |
| 10.000 | A | 0 % | 22.044.672 | 21,02 | 16,70 s |
| 10.000 | B | 0 % | 22.216.704 | 21,19 | 16,45 s |
| 10.000 | B | 10 % | 28.999.680 | 27,66 | 21,65 s |
| 10.000 | B | 25 % | 37.806.080 | 36,05 | 27,47 s |
| 10.000 | B | 50 % | 52.494.336 | 50,06 | 36,13 s |
| 10.000 | B | 100 % | 76.455.936 | 72,91 | 52,81 s |
| 10.000 | C | 0 % | 22.257.664 | 21,23 | 17,31 s |
| 10.000 | C | 10 % | 30.138.368 | 28,74 | 25,70 s |
| 10.000 | C | 25 % | 40.042.496 | 38,19 | 35,68 s |
| 10.000 | C | 50 % | 56.549.376 | 53,93 | 51,94 s |
| 10.000 | C | 100 % | 87.818.240 | 83,75 | 82,98 s |

### 8.2 Tablas dominantes, 10.000 y 100 % enriquecido

| Alternativa/tabla | Filas | Heap | Índices | TOAST | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| B `cpe_document` | 8.190 | 5.758.976 | 8.536.064 | 3.416.064 | 17.743.872 |
| C `configuration_revision` | 8.190 | 1.032.192 | 1.556.480 | 0 | 2.621.440 |
| C `configuration_node` | 39.814 | 2.334.720 | 2.465.792 | 8.192 | 4.841.472 |
| C `cpe_match` | 91.257 | 13.754.368 | 7.847.936 | 8.192 | 21.643.264 |
| B/C `cvss_metric` | 14.308 | 11.436.032 | 3.047.424 | 8.192 | 14.524.416 |
| B/C `description_revision` | 16.549 | 8.192.000 | 2.875.392 | 139.264 | 11.239.424 |
| B/C `reference` | 36.371 | 5.570.560 | 3.563.520 | 8.192 | 9.175.040 |
| Base `summary` | 10.000 | 5.169.152 | 7.823.360 | 106.496 | 13.131.776 |

Filas comunes a 10.000 CVE: 10.000 vulnerabilidades, 10.000 identificadores,
10.000 resúmenes, 10.000 registros de fuente, 9.663 EPSS actuales, 30 KEV,
6.922 CWE primarios y 9 manifests. B/C añadieron 16.549 descripciones, 14.308
métricas CVSS, 36.371 referencias y 11.152 asociaciones CWE detalladas.

En el índice mínimo, además de `summary`, los mayores objetos fueron
`source_record` (2.375.680 B heap, 1.056.768 B índices, 3.473.408 B total),
`epss_current` (1.368.064 B heap, 524.288 B índices, 1.933.312 B total) y
`vulnerability` (851.968 B heap, 581.632 B índices, 1.474.560 B total).

El costo CPE fue 17.743.872 bytes en B frente a 29.106.176 bytes en C. C
consumió 11.362.304 bytes más, 64,0 % sobre el costo CPE JSONB medido.

WAL inicial a 10.000 CVE: 40.478.552 bytes para A, 115.415.440 para B al
100 % y 154.286.272 para C al 100 %. El costo relacional también fue mayor en
escritura, no solo en almacenamiento final.

### 8.3 Percentiles lógicos

| Objeto | p50 | p95 | Máximo |
| --- | ---: | ---: | ---: |
| Fila resumen | 433 B | 961 B | 2.689 B |
| Documento CPE JSONB | 454 B | 2.480 B | 62.116 B |
| Árbol CPE relacional agregado por revisión | 518 B | 7.124,7 B | 231.939 B |

## 9. EPSS

Artifact: 365.017 filas; fecha efectiva `2026-08-26T12:03:02Z`; modelo
`v2026.06.15`. El filtro streaming de la muestra B tardó 0,497 s, usó 40.720
KiB RSS y encontró 9.663 coincidencias.

| Muestra | Activos | Puntos (90 días) | Total PostgreSQL | Índices incluidos | Carga |
| ---: | ---: | ---: | ---: | --- | ---: |
| 1.000 | 10 % | 9.000 | 1.425.408 B | sí | 0,28 s |
| 1.000 | 25 % | 22.500 | 3.391.488 B | sí | 0,83 s |
| 1.000 | 50 % | 45.000 | 6.717.440 B | sí | 1,68 s |
| 10.000 | 10 % | 90.000 | 13.246.464 B | sí | 2,81 s |
| 10.000 | 25 % | 225.000 | 32.489.472 B | sí | 7,08 s |
| 10.000 | 50 % | 450.000 | 64.954.368 B | sí | 14,84 s |

Para 10.000 CVE, heap/índices fueron respectivamente 6.897.664/6.307.840 B al
10 %, 17.227.776/15.220.736 B al 25 % y 34.455.552/30.449.664 B al 50 %.
`epss_current` ocupó 1.933.312 B, incluidos 524.288 B de índices.

Proyección 25.000: 31,42 MiB al 10 %, 77,23 MiB al 25 % y 154,51 MiB al
50 %. Noventa días son viables para 25 % activo dentro de la combinación
recomendada. A 50 % activo, el historial reduce demasiado el margen cuando se
suma la retención NVD.

## 10. CISA KEV

- JSON completo: 1.612.589 bytes, 1.682 entradas, parsing 0,009 s.
- Coincidencias: 3 en A y 30 en B.
- Normalización completa de una revisión: 1.056.768 bytes.
- Segunda revisión completa con hash distinto: 827.392 bytes adicionales,
  1.884.160 bytes acumulados.
- Una comprobación con el mismo hash no crea revisión en el modelo idempotente.

La segunda revisión fue una copia controlada para medir una cota superior. Un
modelo que comparta filas sin cambios puede consumir menos.

## 11. NVD

### Feed anual

Los cinco feeds anuales procesaron 122.019 CVE y 813.422.298 bytes
descomprimidos con RSS máximo acumulado de 202.432 KiB. El pipeline streaming
funcionó aunque tres feeds superaron 100 MiB descomprimidos; ninguno superó 100
MiB como artifact descargado.

Conclusión: feeds por año simplifican un bootstrap de miles de CVE distribuidos
en años, pero son desproporcionados para pocos CVE nuevos. Deben descargarse de
uno en uno y filtrar antes de insertar, como exige el contrato.

### Modified

El artifact `modified` tenía 4.458.051 bytes comprimidos, 60.349.547 bytes
descomprimidos y 8.241 CVE. Solo 279 coincidían con la muestra B. Procesarlo
completo tardó 2,07 s y evita 7.962 escrituras irrelevantes para esa instalación.

### Consulta puntual

La consulta única a CVE-2024-3094 devolvió un registro de 13.076 bytes en 0,415
s. Es apropiada para un CVE nuevo aislado, no para miles: no se ejecutaron
consultas masivas ni se midieron límites con API key.

## 12. Idempotencia

| Muestra | Alternativa | Segunda carga | Filas nuevas | Crecimiento | WAL |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1.000 | B | 3,70 s | 0 | 0 B | 127.992 B |
| 1.000 | C | 4,02 s | 0 | 0 B | 12.960 B |
| 10.000 | B | 42,89 s | 0 | 0 B | 494.760 B |
| 10.000 | C | 40,45 s | 0 | 0 B | 695.144 B |

No se duplicaron CVE, métricas, referencias, CPE, EPSS ni KEV. Aunque no hubo
crecimiento, los intentos `ON CONFLICT` y secuencias generaron WAL; idempotente
no significa costo de CPU/WAL cero.

Antes/después fueron idénticos: 10.878.976 B para B/1.000, 11.984.896 B para
C/1.000, 76.455.936 B para B/10.000 y 87.818.240 B para C/10.000.

## 13. Actualización incremental

Se seleccionó determinísticamente 1 % de cada muestra. Los cambios de
descripción, CVSS y CPE se insertaron como revisiones; el valor anterior se
conservó. Para 10.000 CVE:

| Alternativa | CVE | Descripción | CVSS | CPE | Tiempo | Crecimiento | WAL |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B | 100 | 100 | 97 | 89 documentos | 1,11 s | 262.144 B | 431.376 B |
| C | 100 | 100 | 97 | 89 revisiones / 297 nodos / 837 hojas | 1,36 s | 385.024 B | 2.881.616 B |

Una prueba suplementaria preservó antes de actualizar 100 valores EPSS y dos
revisiones del KEV afectado. Agregó 81.920 bytes y tardó 0,021 s por alternativa
en la muestra B. En 1.000 CVE preservó 10 valores EPSS y dos revisiones KEV por
32.768 bytes.

Los cambios son estructurales controlados, no nueva inteligencia oficial. Su
objetivo es medir versionado y ausencia de reescritura destructiva.

## 14. Consultas

Diez ejecuciones calientes por consulta sobre 10.000 CVE. Tiempos en ms:

| Consulta | A mediana/p95 | B mediana/p95 | C mediana/p95 | Índice principal observado |
| --- | ---: | ---: | ---: | --- |
| Listado | 0,091 / 0,123 | 0,095 / 0,186 | 0,098 / 0,209 | CVE + PK resumen |
| CVE exacto | 0,023 / 0,037 | 0,022 / 0,028 | 0,022 / 0,023 | único CVE |
| Texto | 2,532 / 2,846 | 2,660 / 2,730 | 2,625 / 3,436 | scan elegido por planner |
| CVSS ≥ 9 | 0,049 / 0,368 | 0,055 / 0,080 | 0,055 / 0,129 | score |
| KEV | 0,027 / 0,290 | 0,030 / 0,050 | 0,029 / 0,043 | KEV |
| Rango EPSS | 0,049 / 0,399 | 0,050 / 0,070 | 0,051 / 0,070 | EPSS |
| CWE-79 | 0,047 / 0,863 | 0,052 / 0,093 | 0,051 / 0,095 | scan elegido por planner |
| Detalle indexado | 0,031 / 0,122 | 0,030 / 0,037 | 0,030 / 0,053 | CVE + PK/FK |
| Detalle enriquecido | N/A | 0,062 / 0,172 | 0,059 / 0,138 | FK de detalles |
| Árbol CPE | N/A | 0,024 / 0,026 | 0,052 / 0,060 | CVE + FK CPE |
| Historial EPSS, 90 filas | 0,058 / 0,068 | igual | igual | PK `(cve, fecha, modelo)` |

Las lecturas fueron aceptables a 10.000 CVE. El planner prefirió scan para texto
y CWE por el tamaño/selectividad de la muestra; el índice existía pero no se
usó. Esto debe reevaluarse con 25.000 y consultas lingüísticas reales. No se
midió concurrencia.

Buffers medianos: listado 153, CVE exacto 6, texto 11, CPE JSONB 6, CPE
relacional 19 e historial EPSS 5. Los resultados serializados midieron 5.800 B
para el listado, 410 B para CVE exacto, 527 B para el árbol JSONB, 329 B para
el árbol relacional del CVE elegido y 4.771 B para 90 puntos EPSS.

## 15. Proyección a 25.000 CVE

### 15.1 PostgreSQL sin historial EPSS

| Alternativa | Enriquecido | Proyección | Bytes marginales/CVE |
| --- | ---: | ---: | ---: |
| A | 0 % | 49,86 MiB | 2.016 |
| B | 0 % | 50,03 MiB | 2.016 |
| B | 10 % | 65,57 MiB | 2.651 |
| B | 25 % | 86,59 MiB | 3.533 |
| B | 50 % | 121,35 MiB | 4.983 |
| B | 100 % | 177,15 MiB | 7.286 |
| C | 0 % | 50,07 MiB | 2.016 |
| C | 10 % | 68,00 MiB | 2.744 |
| C | 25 % | 91,64 MiB | 3.736 |
| C | 50 % | 130,75 MiB | 5.370 |
| C | 100 % | 204,28 MiB | 8.426 |

### 15.2 Artifacts steady-state evaluados

| Retención | Bytes | MiB | Naturaleza |
| --- | ---: | ---: | --- |
| NVD modified × 90 | 401.224.590 | 382,64 | inferida desde un día |
| EPSS actual + anterior | 5.154.624 | 4,92 | dos artifacts medidos equivalentes |
| KEV dos revisiones distintas | 3.225.178 | 3,08 | dos artifacts completos |
| **Total** | **409.604.392** | **390,63** | mixto confirmado/inferido |

Los feeds NVD de bootstrap se excluyen del steady-state porque el contrato
permite purgarlos después de validación, reconciliación y benchmark.

## 16. Comparación con presupuesto

| Alternativa | Enriquecido | EPSS activo | Total proyectado | Margen a 600 MiB | Margen a 700 MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| A | 0 % | 25 % | 517,73 MiB | 82,27 MiB | 182,27 MiB |
| B | 25 % | 25 % | 554,45 MiB | 45,55 MiB | 145,55 MiB |
| **B** | **50 %** | **25 %** | **589,22 MiB** | **10,78 MiB** | **110,78 MiB** |
| B | 100 % | 10 % | 599,20 MiB | 0,80 MiB | 100,80 MiB |
| C | 25 % | 25 % | 559,50 MiB | 40,50 MiB | 140,50 MiB |
| C | 50 % | 25 % | 598,62 MiB | 1,38 MiB | 101,38 MiB |

Sí cabe 25.000 bajo 600 MiB, pero 100 % enriquecido carece de margen operativo.
La alerta de 450 MiB se activaría por la combinación de artifacts más base aun
con poco enriquecimiento; debe interpretarse como señal operacional, no fallo.

## 17. Riesgos y límites

- Retener 90 `modified` diarios domina el presupuesto. El hash evita artifacts
  sin cambios, pero un solo día no demuestra cuántos hashes distintos habrá.
- El límite de 100 MiB debe aclarar si aplica al archivo transferido comprimido.
  El NVD 2026 medido fue 24,28 MiB comprimido y 281,41 MiB descomprimido; el
  streaming mantiene viable esta expansión.
- El índice GIN JSONB consumió una parte relevante del costo B. Si fase 1 no
  filtra por contenido CPE, debe evaluarse eliminarlo y conservar solo el índice
  por vulnerabilidad.
- La muestra está equilibrada por cinco años deliberadamente; no representa una
  distribución productiva todavía desconocida.
- La prueba no incluyó tenants, Findings, RLS, concurrencia o UI.
- Los tiempos de descarga dependen de la red de esta ejecución.
- El esquema experimental priorizó comparabilidad y no es una propuesta DDL.

## 18. Recomendación

1. Diseñar la alternativa B: relaciones principales normalizadas y árbol
   CPE/configurations como JSONB validado, versionado y ligado al snapshot.
2. Adoptar 25 % enriquecido / 25 % activo como punto operativo inicial y 50 %
   enriquecido como guardrail de revisión temprana.
3. No imponer el porcentaje descartando datos; al acercarse al guardrail,
   compactar primero artifacts, cobertura CPE e historial conforme al contrato.
4. Hacer la retención NVD simultáneamente temporal y basada en bytes. Noventa
   días no deben equivaler automáticamente a 90 copias completas.
5. Conservar el feed anual para bootstrap masivo y `modified` para operación;
   usar API puntual solo para CVE nuevos aislados.
6. Mantener EPSS 90 días hasta 25 % activo. Para porcentajes mayores, medir una
   compactación auditable antes de aprobar producción.
7. No normalizar CPE relacional en fase 1 salvo que aparezcan consultas que
   necesiten atravesar operadores/rangos en SQL.

## 19. Decisión GO/NO-GO

**GO condicionado para comenzar el diseño físico revisable.** La evidencia
demuestra que 25.000 CVE caben y que JSONB preserva semántica con menor costo.

Condiciones antes de aprobar el diseño físico definitivo:

- formalizar el presupuesto de artifacts por bytes y no solo por días;
- definir si el GIN CPE es necesario;
- incorporar versionado temporal de EPSS y KEV como comportamiento atómico;
- repetir la proyección con la distribución real cuando exista una importación
  representativa de producción;
- mantener medición mediante `pg_total_relation_size` y alertas 450/700 MiB.

**NO-GO** para declarar viable 100 % enriquecido como configuración inicial,
para conservar NVD incremental sin guardrail de bytes o para avanzar
directamente a producción.

## 20. Comandos y scripts temporales

Resumen, sin secretos:

- `curl` con HTTPS, redirects limitados, timeout y `--max-filesize 104857600`;
- `initdb`, `pg_ctl`, `createdb`, `pg_isready` y `psql` contra socket temporal;
- `prepare_samples.py`: streaming NVD y selección determinista;
- `benchmark_pg.py`: schemas A/B/C, cargas, tamaños, WAL y consultas;
- `measure_artifacts.py`: `modified` y API puntual;
- `extra_metrics.py`: filtro EPSS y revisiones KEV;
- `project_results.py`: extrapolación afín a 25.000;
- `incremental_temporal.py`: preservación previa EPSS/KEV.

Hubo dos ejecuciones PostgreSQL parciales por incompatibilidades del harness:
transición a `autocommit` con transacción abierta y uso de `executemany` en la
conexión en vez del cursor. Ambas se detuvieron con error explícito; la medición
reportada procede exclusivamente de la tercera base vacía `r3`. Todo el clúster,
las tres bases, datasets y scripts son disposable y deben eliminarse al cerrar
el benchmark.

## Supuestos del contrato 0.2 que requieren revisión posterior

Sin modificar el contrato durante este encargo, la futura versión debe revisar:

- retención NVD de 90 días junto con un límite de bytes;
- significado del límite de 100 MiB para comprimido versus descomprimido;
- guardrail de porcentaje enriquecido y su condición observable;
- necesidad del índice GIN sobre CPE JSONB;
- atomicidad obligatoria al mover EPSS/KEV a una nueva revisión;
- margen mínimo por debajo de 600 MiB, no solo cumplimiento nominal.
