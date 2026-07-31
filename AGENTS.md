# VulnPlatform — Core v2 — Agent Instructions

## 1. Identidad del proyecto

Este repositorio contiene la nueva implementación de **VulnPlatform** sobre la
arquitectura **Core v2**.

- Producto: VulnPlatform
- Nueva implementación: VulnPlatform sobre arquitectura Core v2
- Ruta local: `/home/dfierro/projects/tivm-core-v2`
- Repositorio: `diego13fierro75-crypto/tivm-core-v2`
- Backend objetivo: FastAPI, Python y SQLAlchemy
- Frontend objetivo: React y Vite
- Persistencia objetivo: PostgreSQL
- Arquitectura: monolito modular
- Sistema legacy: implementación anterior de VulnPlatform ubicada en
  `/home/dfierro/projects/vulnplatform`

Core v2 no es el nombre comercial del producto. Los identificadores técnicos
`tivm_core_*` se conservan por decisión arquitectónica y no deben interpretarse
como otro proyecto. Esta implementación no es una refactorización dentro del
repositorio de la implementación legacy.

## 2. Frontera absoluta con VulnPlatform

El sistema legacy está ubicado en:

`/home/dfierro/projects/vulnplatform`

No modificar ningún archivo, configuración, entorno virtual, base de datos,
rama o commit de VulnPlatform.

No escribir en sus bases SQLite.

No utilizar su entorno virtual Python.

No copiar código o modelos de VulnPlatform sin una tarea específica de revisión.

El acceso futuro al legacy solamente podrá realizarse en modo de lectura y
mediante tareas explícitas del framework de migración.

## 3. Verificación previa obligatoria

Antes de cualquier modificación:

1. Verificar `pwd`.
2. Verificar la raíz Git.
3. Verificar el remoto.
4. Verificar la rama.
5. Verificar el commit actual.
6. Mostrar `git status --short`.
7. Verificar las tecnologías realmente instaladas.
8. Confirmar el alcance exacto de la tarea.
9. Confirmar si la tarea permite modificaciones.
10. Inspeccionar los archivos existentes antes de editarlos.

Detenerse si la ruta, repositorio, rama o alcance no coinciden.

## 4. Seguridad Git

Trabajar en la rama que indique la tarea.

No crear ramas por iniciativa propia.

No hacer commit, push, merge, rebase, amend, reset o clean salvo autorización
expresa de la tarea.

No descartar cambios locales existentes.

No sobrescribir archivos sin inspeccionarlos.

No modificar commits anteriores.

Al finalizar, mostrar:

- `git status --short`
- `git diff --stat`
- lista de archivos creados y modificados

## 5. Seguridad de datos

Están prohibidos salvo autorización explícita:

- `DROP DATABASE`
- `DROP SCHEMA`
- `DROP TABLE`
- `TRUNCATE`
- borrado masivo
- migraciones destructivas
- escritura en SQLite legacy
- eliminación de artefactos o evidencias
- creación de identidades basadas en suposiciones

Toda operación de base de datos debe ser segura, repetible y verificable.

Los scripts de aprovisionamiento deben:

- ser idempotentes;
- rechazar estados incompatibles;
- no destruir objetos existentes;
- ocultar contraseñas;
- utilizar `ON_ERROR_STOP`;
- detenerse ante errores.

## 6. Secretos

No almacenar secretos en Git.

`.env` debe estar ignorado y tener permisos `600`.

`.env.example` solo puede contener valores ficticios.

No imprimir contraseñas, tokens, cadenas de conexión completas ni claves.

Separar siempre:

- rol de migraciones o DDL;
- rol de aplicación o DML.

La aplicación no debe conectarse como `postgres`, superusuario ni propietaria
de las tablas.

## 7. Arquitectura obligatoria

La solución será un monolito modular.

Módulos previstos:

- `core_identity`
- `source_management`
- `ingestion`
- `asset_identity`
- `technical_knowledge`
- `detections`
- `findings`
- `risk_treatment`
- `governance`
- `migration`

Los módulos no deben depender de acceso arbitrario a las tablas de otros
módulos. La comunicación futura deberá hacerse mediante interfaces de
aplicación, comandos, eventos e identificadores.

## 8. PostgreSQL

Schemas canónicos previstos:

- `iam`
- `source`
- `ingestion`
- `asset`
- `knowledge`
- `detection`
- `finding`
- `risk`
- `governance`
- `ops`
- `migration`

Reglas:

- UUID opacos e inmutables.
- UUIDv7 cuando esté disponible y validado.
- Fechas internas con `timestamptz` y UTC.
- Estados explícitos con restricciones.
- Claves foráneas y restricciones en base de datos.
- `ON DELETE RESTRICT` para entidades operativas e históricas.
- JSONB solo para metadatos extensibles, no para relaciones críticas.
- Tablas tenant-aware con `tenant_id`.
- Relaciones tenant-aware mediante claves compuestas.
- RLS para aislamiento tenant cuando se implementen tablas tenant-aware.
- La aplicación no debe ser propietaria ni tener `BYPASSRLS`.
- Los roles PostgreSQL dedicados no pueden pertenecer a otros roles.
- Ningún usuario o rol puede heredar `tivm_core_app` o
  `tivm_core_migrator` sin una tarea expresamente autorizada.

## 9. Reglas canónicas de datos

Nunca inventar:

- tenant;
- activo;
- identidad;
- fecha;
- cobertura;
- remediación;
- validación;
- cierre;
- CVE;
- relación entre entidades.

La ausencia de una detección no demuestra remediación.

Los informativos deben conservarse y mantenerse separados de los findings
accionables. No deben afectar riesgo, SLA ni MTTR.

Los datos ambiguos deben quedar explícitamente como provisionales,
no resueltos o en cuarentena.

No existe migración válida mediante copia directa de tablas legacy.

## 10. Ingesta y migración futuras

El flujo futuro será:

SQLite legacy de solo lectura
→ extracción
→ staging PostgreSQL
→ clasificación
→ transformación
→ validación
→ publicación canónica
→ conciliación

Los adaptadores no escribirán directamente en activos, findings ni
vulnerabilidades canónicas.

Toda exclusión futura deberá conservar motivo y trazabilidad.

## 11. Calidad obligatoria

Todo cambio Python debe ejecutar, según corresponda:

- `python -m pytest`
- `python -m ruff check .`
- `python -m ruff format --check .`

Todo cambio de modelos debe incluir una migración Alembic revisable.

Toda migración debe:

- tener identificador estable;
- declarar `upgrade`;
- declarar `downgrade`;
- utilizar nombres explícitos;
- ser revisable;
- evitar pérdida silenciosa;
- ejecutarse primero en entorno local o de pruebas.

Los downgrades deben ser funcionales cuando exista una reversión segura.
Nunca deben usar `CASCADE`. La eliminación de schemas debe usar `RESTRICT` y
fallar si contienen objetos. Un downgrade no debe ocultar pérdida de datos ni
eliminar objetos que no pertenezcan a su propia revisión.

No ocultar warnings ni errores para obtener una ejecución verde.

## 12. Alcance mínimo

Implementar solamente lo pedido.

No adelantar módulos.

No agregar microservicios, brokers, caches, Kubernetes, Docker ni nuevas
dependencias sin una necesidad aprobada.

No introducir reglas de negocio no aprobadas.

## 13. Protocolo de entrega

La respuesta final de cada tarea debe incluir:

1. Verificación inicial.
2. Archivos inspeccionados.
3. Archivos creados.
4. Archivos modificados.
5. Decisiones adoptadas.
6. Comandos ejecutados.
7. Resultados de pruebas.
8. Warnings existentes.
9. Riesgos o pendientes.
10. `git status --short`.
11. `git diff --stat`.
12. Confirmación de que no se modificó VulnPlatform.
13. Confirmación de que no se hizo commit ni push, salvo autorización.

## 14. Condiciones de detención

Detenerse y pedir una decisión cuando exista:

- ambigüedad de negocio;
- riesgo de pérdida de datos;
- operación destructiva;
- conflicto con estas instrucciones;
- necesidad de modificar VulnPlatform;
- necesidad de migrar datos reales;
- necesidad de cambiar de rama;
- secreto expuesto;
- estado inesperado de la base;
- cambios locales no reconocidos;
- fallo de integridad;
- prueba crítica que no pueda corregirse dentro del alcance.
