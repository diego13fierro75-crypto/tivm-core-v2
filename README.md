# VulnPlatform

Nueva implementación de VulnPlatform sobre la arquitectura Core v2.

Core v2 identifica la arquitectura técnica de esta nueva implementación, no un
producto distinto ni un estado de completitud funcional.

## Separación absoluta del sistema legacy

- La implementación legacy de VulnPlatform está en `~/projects/vulnplatform`.
- La nueva implementación está en `~/projects/tivm-core-v2`.
- Ambos repositorios permanecen separados.
- Las bases SQLite legacy no se modifican desde este repositorio.
- PostgreSQL es la persistencia de la nueva implementación.

Todavía no existe migración de datos. Una tarea futura y explícita definirá el
flujo de lectura de solo lectura, staging, transformación y conciliación.

## Requisitos locales

- Kali GNU/Linux Rolling 2026.1
- Python 3.13
- PostgreSQL 18, con el cluster local en el puerto 5432
- `psql`, `openssl` y acceso administrativo local a PostgreSQL

Docker no forma parte de esta fundación.

## Entorno virtual y dependencias

Desde la raíz del repositorio:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e 'backend[dev]'
```

El archivo `.env` contiene secretos locales, está ignorado por Git y debe
mantener permisos `600`. `.env.example` solo documenta valores ficticios.

## Aprovisionamiento PostgreSQL

El script crea o valida los roles separados `tivm_core_migrator` (DDL) y
`tivm_core_app` (DML), la base `tivm_core_v2`, UTC y las restricciones sobre
`public`. Es idempotente, no contiene operaciones `DROP` y rechaza propietarios
o atributos de rol incompatibles.

```bash
sudo -v
scripts/bootstrap_postgres.sh
```

El script genera contraseñas aleatorias solo cuando aún no existe `.env`, no
las muestra y valida al final la conexión de ambos roles.

## Migraciones

Con el entorno virtual activo y PostgreSQL aprovisionado:

```bash
cd backend
alembic upgrade head
alembic current
alembic check
```

La primera revisión crea únicamente los once schemas canónicos y configura los
privilegios predeterminados para objetos futuros. Su downgrade usa `RESTRICT` y
solo puede eliminar schemas vacíos; no debe ejecutarse sin una tarea explícita.

## API y health checks

- `GET /health`: liveness del proceso, sin consultar la base.
- `GET /ready`: ejecuta `SELECT 1` con el rol de aplicación y responde `503`
  sin detalles sensibles cuando PostgreSQL no está disponible.

## Pruebas y calidad

Desde `backend/`, con el entorno virtual activo:

```bash
python -m pytest -q
python -m ruff check .
python -m ruff format --check .
```

Las pruebas marcadas `integration` requieren `.env`, PostgreSQL aprovisionado y
`alembic upgrade head`. Sin esas condiciones se distinguen de las unitarias y
se reportan como omitidas.

## Estado de I0

I0 corresponde solamente a la fundación técnica: guardrails del repositorio,
configuración segura, conexiones DDL y DML separadas, health/readiness,
Alembic, aprovisionamiento local y pruebas de infraestructura. VulnPlatform —
Core v2 todavía no estaba funcionalmente implementada. Al finalizar I0 no
existían frontend, tenants, usuarios, activos, scanners, findings, informativos,
riesgo, SLA, RLS ni importadores.

## Estado de I1A

I1A incorpora la entidad `iam.tenants` y aislamiento PostgreSQL Row Level
Security para el rol de aplicación. El contexto tenant se establece de forma
local a cada transacción mediante un UUID validado; sin contexto no se exponen
filas.

Actualmente existen principals, autenticación y memberships base. I1C.2 prepara
roles tenant y capabilities internos, pero todavía no existe autorización HTTP
ni una API administrativa expuesta a la aplicación. Los privilegios
predeterminados conceden `INSERT` a
`tivm_core_app`, pero la ausencia deliberada de una política RLS de inserción
impide crear tenants desde la aplicación. No se han migrado datos desde la
implementación legacy.

## Estado de I1B.1

I1B.1 está completado e incorpora el directorio global `iam.principals`,
credenciales separadas en `iam.password_credentials` y hashing de contraseñas
mediante Argon2id. Estas tablas de autenticación no son tenant-scoped y no usan
RLS.

## Estado de I1B.2A

I1B.2A está completado e incorpora sesiones opacas persistidas server-side.
Los tokens originales de sesión y CSRF se entregan una sola vez y nunca se
almacenan: PostgreSQL conserva exclusivamente sus digests SHA-256.
El rol de aplicación no accede directamente a la tabla: emisión, resolución,
touch y revocación pasan por funciones PostgreSQL endurecidas que usan el reloj
del servidor y limitan la vigencia idle a 30 minutos y la absoluta a 12 horas.

## Estado de I1B.2B

I1B.2B está completado e incorpora `POST /api/v1/auth/login`,
`POST /api/v1/auth/logout` y `GET /api/v1/auth/me`. La autenticación usa
sesiones opacas en cookies `Secure` y una cookie CSRF separada, sincronizada con
la cabecera HTTP y validada server-side. No se utilizan JWT ni tokens bearer.

## Estado de I1B.2C.1

I1B.2C.1 está completado como fase expand. La política aplica cinco fallos
consecutivos y un bloqueo temporal de quince minutos usando el reloj de
PostgreSQL. Los éxitos restablecen el contador, registran el último acceso y
pueden actualizar técnicamente un hash Argon2id sin alterar la fecha de cambio
de contraseña.

El ledger `iam.authentication_attempts` conserva resultados exclusivamente para
principals existentes y excluye correos introducidos, contraseñas, hashes,
tokens, cookies e información HTTP.

## Estado de I1B.2C.2

I1B.2C.2 está completado como una migración exclusivamente de privilegios.
El rol de aplicación ya no lee directamente `iam.password_credentials`:
login, bloqueo y rehash continuarán usando las funciones controladas
`iam.begin_password_authentication` e `iam.finish_password_authentication`.
Esto evita el `SELECT` masivo directo de credenciales, aunque `begin` todavía
entrega el hash individual de una identidad concreta para verificar Argon2id en
Python. La revisión `20260731_0007` está completada y precede a I1C.1 en la
cadena Alembic.

## Estado de I1C.1

I1C.1 se cerró con la revisión `20260801_0008`. Esta fase incorpora memberships
durables y únicas por principal/tenant, junto con el ledger append-only
`iam.authorization_events` para auditar atómicamente su lifecycle.

Las mutaciones iniciales son primitivas internas exclusivas del migrator; el
rol de aplicación no recibe acceso directo a las nuevas tablas ni ejecución de
esas funciones. Las sesiones continúan siendo globales. Roles, capabilities y
autorización HTTP pertenecen a fases posteriores.

## Estado de I1C.2

I1C.2 está cerrado e integrado. La revisión `20260801_0009` incorpora el
catálogo global de capabilities, roles de sistema por tenant, mappings
inmutables, asignaciones durables y un ledger separado de eventos de roles.
También conserva las primitivas de mutación como funciones internas exclusivas
del migrator y proporciona un comando administrativo offline para el bootstrap
transaccional del primer OWNER.

## Estado de I1C.3

I1C.3 está cerrado e integrado. La revisión `20260801_0010` introdujo funciones
mínimas para listar tenants accesibles y comenzar acceso tenant derivando
principal y membership desde una sesión válida. La aplicación no obtiene
lectura directa de memberships, roles o capabilities, y el contexto RLS
continúa siendo local a cada transacción.

La API incorpora listado explícito de tenants y consulta del acceso efectivo
propio. La selección tenant no se persiste en la sesión ni se considera prueba
de autorización; cada request vuelve a resolver sesión, principal, membership y
capabilities antes de establecer el contexto tenant.

## Estado actual de IAM/Core

IAM/Core está cerrado, endurecido y promovido hasta la revisión
`20260809_0012`. Las sesiones siguen siendo globales y el acceso tenant se
resuelve de nuevo por petición. El lifecycle de credenciales y sesiones usa
funciones controladas sin restaurar lectura directa de credenciales al rol de
aplicación. La migración de datos legacy no se ha iniciado.

## Contrato canónico Cliente/Tenant

En TIVM Core v2, un Cliente operativo corresponde exactamente a un Tenant
canónico en una relación 1:1. Cliente es el término funcional del producto y
tenant es el término técnico de aislamiento. La identidad estable y de
seguridad es `iam.tenants.id`, referenciada como `tenant_id`.

No se creará una tabla paralela `clients` o `customers`. `slug`, `display_name`
y `legal_name` son atributos descriptivos y nunca sustituyen al UUID como FK o
identidad de seguridad. Si en el futuro se necesita agrupar varios tenants, la
agrupación será una entidad superior explícita y no reemplazará `tenant_id`.

## Contrato tenant-aware para módulos futuros

Toda tabla tenant-aware debe declarar `tenant_id UUID NOT NULL`, FK a
`iam.tenants(id)` con `ON DELETE RESTRICT`, restricciones únicas con alcance
tenant y FKs compuestas que incluyan `tenant_id` cuando eviten relaciones entre
tenants. Debe habilitar RLS usando el contexto autorizado, pertenecer a
`tivm_core_migrator`, negar privilegios a `PUBLIC` y conceder a
`tivm_core_app` únicamente los privilegios mínimos del módulo.

Las rutas tenant-aware usan `/api/v1/tenants/{tenant_id}/...`, dependen de
`get_tenant_access_context`, declaran un capability explícito y aplican CSRF en
mutaciones. El `tenant_id` autorizado proviene del path y no se reemplaza con
valores de body, query, slug, nombre visible o estado del frontend.

Los servicios llamados desde HTTP reciben `TenantAccessContext` y reutilizan la
misma `Session`, conexión y transacción que estableció el contexto PostgreSQL.
No abren otra conexión ni aceptan un `tenant_id` alternativo.

Los jobs e importadores no pueden escribir tablas tenant-aware hasta contar con
una frontera controlada de ejecución. `set_tenant_context` no es autorización y
no debe llamarse directamente. El trabajo futuro conservará al menos el UUID
`tenant_id` y un `correlation_id`; si nace de una acción humana, conservará el
`actor_principal_id` como iniciador sin inventar identidades técnicas.

## Onboarding inicial y administración diferida

El alta inicial de tenant y OWNER se realiza mediante el comando offline
`python -m tivm_core.admin.bootstrap_tenant`, ejecutado con el rol migrator y el
head exacto. El comando crea o valida atómicamente principal, credencial,
tenant, roles, membership activa y asignación OWNER. La contraseña se solicita
de forma interactiva o se lee desde una sola línea de stdin mediante
`--initial-password-stdin`; nunca se acepta como argumento de línea de comandos
ni se imprime en la salida.

Este bootstrap no es un endpoint administrativo, no debe llamarse desde la web
y no habilita al rol de aplicación para modificar credenciales. La edición,
suspensión, archivado y administración runtime de tenants, memberships y roles
quedan diferidos a un bloque futuro. El primer módulo de negocio no debe crear
ni modificar tenants ni conectarse como migrator.
