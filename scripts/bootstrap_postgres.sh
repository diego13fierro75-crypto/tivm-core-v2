#!/usr/bin/env bash
set -Eeuo pipefail

readonly EXPECTED_ROOT="/home/dfierro/projects/tivm-core-v2"
readonly DATABASE_NAME="tivm_core_v2"
readonly MIGRATOR_ROLE="tivm_core_migrator"
readonly APP_ROLE="tivm_core_app"
readonly ENV_FILE="${EXPECTED_ROOT}/.env"
readonly CANONICAL_SCHEMAS="iam,source,ingestion,asset,knowledge,detection,finding,risk,governance,ops,migration"

die() {
    printf 'ERROR: %s\n' "$1" >&2
    exit 1
}

if [[ "$(pwd -P)" != "${EXPECTED_ROOT}" ]]; then
    die "ejecute este script desde ${EXPECTED_ROOT}"
fi

command -v psql >/dev/null 2>&1 || die "psql no está instalado"
command -v openssl >/dev/null 2>&1 || die "openssl no está instalado"
command -v python >/dev/null 2>&1 || die "python no está instalado"

ADMIN_PSQL=()
if [[ "$(psql -X --dbname=postgres --no-password --tuples-only --no-align --quiet \
    --command="SELECT rolsuper FROM pg_roles WHERE rolname = current_user" \
    2>/dev/null || true)" == "t" ]]; then
    ADMIN_PSQL=(psql)
elif command -v sudo >/dev/null 2>&1 && \
    [[ "$(sudo -n -u postgres psql -X --dbname=postgres --tuples-only --no-align \
        --quiet --command="SELECT rolsuper FROM pg_roles WHERE rolname = current_user" \
        2>/dev/null || true)" == "t" ]]; then
    ADMIN_PSQL=(sudo -n -u postgres psql)
else
    die "se requiere acceso administrativo; ejecute: sudo -v && scripts/bootstrap_postgres.sh"
fi

admin_psql() {
    "${ADMIN_PSQL[@]}" -X --set=ON_ERROR_STOP=1 "$@"
}

role_state() {
    local role_name="$1"
    admin_psql --dbname=postgres --tuples-only --no-align --quiet \
        --command="SELECT rolcanlogin, rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls FROM pg_roles WHERE rolname = '${role_name}'"
}

validate_role_if_present() {
    local role_name="$1"
    local state
    local memberships_as_member
    local memberships_as_role

    state="$(role_state "${role_name}")"
    if [[ -n "${state}" && "${state}" != "t|f|f|f|f|f" ]]; then
        die "el rol ${role_name} existe con atributos incompatibles"
    fi

    memberships_as_member="$(admin_psql --dbname=postgres --tuples-only --no-align --quiet \
        --command="SELECT count(*) FROM pg_auth_members WHERE member = (SELECT oid FROM pg_roles WHERE rolname = '${role_name}')")"
    if [[ "${memberships_as_member}" != "0" ]]; then
        die "el rol ${role_name} pertenece a otros roles; estado incompatible"
    fi

    memberships_as_role="$(admin_psql --dbname=postgres --tuples-only --no-align --quiet \
        --command="SELECT count(*) FROM pg_auth_members WHERE roleid = (SELECT oid FROM pg_roles WHERE rolname = '${role_name}')")"
    if [[ "${memberships_as_role}" != "0" ]]; then
        die "otros roles heredan ${role_name}; estado incompatible"
    fi
}

validate_role_if_present "${MIGRATOR_ROLE}"
validate_role_if_present "${APP_ROLE}"

migrator_role_state="$(role_state "${MIGRATOR_ROLE}")"
app_role_state="$(role_state "${APP_ROLE}")"
if [[ ( -n "${migrator_role_state}" && -z "${app_role_state}" ) || \
    ( -z "${migrator_role_state}" && -n "${app_role_state}" ) ]]; then
    die "solo uno de los roles dedicados existe; estado incompatible"
fi

database_owner="$(admin_psql --dbname=postgres --tuples-only --no-align --quiet \
    --command="SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = '${DATABASE_NAME}'")"
if [[ -n "${database_owner}" && "${database_owner}" != "${MIGRATOR_ROLE}" ]]; then
    die "la base ${DATABASE_NAME} existe con propietario incompatible"
fi

if [[ -n "${database_owner}" ]]; then
    incompatible_schemas="$(admin_psql --dbname="${DATABASE_NAME}" --tuples-only --no-align --quiet \
        --command="SELECT string_agg(nspname || ':' || pg_get_userbyid(nspowner), ',') FROM pg_namespace WHERE nspname = ANY (string_to_array('${CANONICAL_SCHEMAS}', ',')) AND pg_get_userbyid(nspowner) <> '${MIGRATOR_ROLE}'")"
    if [[ -n "${incompatible_schemas}" ]]; then
        die "existen schemas canónicos con propietarios incompatibles: ${incompatible_schemas}"
    fi
fi

migrator_password=""
app_password=""

if [[ -e "${ENV_FILE}" ]]; then
    [[ ! -L "${ENV_FILE}" ]] || die ".env no puede ser un enlace simbólico"
    mapfile -t parsed_credentials < <(
        python - "${ENV_FILE}" <<'PY'
import pathlib
import sys
import urllib.parse

values = {}
for raw_line in pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines():
    line = raw_line.strip()
    if not line or line.startswith("#"):
        continue
    key, separator, value = line.partition("=")
    if separator:
        values[key.strip()] = value.strip()

expected = (
    ("TIVM_MIGRATION_DATABASE_URL", "tivm_core_migrator"),
    ("TIVM_APP_DATABASE_URL", "tivm_core_app"),
)
for key, username in expected:
    url = urllib.parse.urlsplit(values.get(key, ""))
    if (
        url.scheme != "postgresql+psycopg"
        or url.username != username
        or not url.password
        or url.hostname not in {"127.0.0.1", "localhost"}
        or (url.port or 5432) != 5432
        or url.path != "/tivm_core_v2"
    ):
        raise SystemExit(f"{key} no tiene la configuración local esperada")
    print(urllib.parse.unquote(url.password))
PY
    ) || die ".env contiene conexiones incompatibles"

    [[ "${#parsed_credentials[@]}" -eq 2 ]] || die ".env no contiene ambas conexiones"
    migrator_password="${parsed_credentials[0]}"
    app_password="${parsed_credentials[1]}"
    chmod 600 "${ENV_FILE}"
else
    if [[ -n "$(role_state "${MIGRATOR_ROLE}")" || -n "$(role_state "${APP_ROLE}")" ]]; then
        die "los roles ya existen pero .env no; no se reemplazarán credenciales desconocidas"
    fi

    migrator_password="$(openssl rand -hex 32)"
    app_password="$(openssl rand -hex 32)"
    umask 077
    printf '%s\n' \
        'TIVM_ENVIRONMENT=development' \
        'TIVM_LOG_LEVEL=INFO' \
        "TIVM_APP_DATABASE_URL=postgresql+psycopg://${APP_ROLE}:${app_password}@127.0.0.1:5432/${DATABASE_NAME}" \
        "TIVM_MIGRATION_DATABASE_URL=postgresql+psycopg://${MIGRATOR_ROLE}:${migrator_password}@127.0.0.1:5432/${DATABASE_NAME}" \
        'TIVM_DATABASE_POOL_SIZE=5' \
        'TIVM_DATABASE_MAX_OVERFLOW=10' \
        'TIVM_DATABASE_POOL_TIMEOUT_SECONDS=30' \
        'TIVM_DATABASE_CONNECT_TIMEOUT_SECONDS=5' >"${ENV_FILE}"
    chmod 600 "${ENV_FILE}"
fi

validate_password() {
    local password="$1"
    [[ "${password}" =~ ^[0-9a-f]{64}$ ]] || \
        die "una credencial PostgreSQL no cumple el formato seguro esperado"
}

validate_password "${migrator_password}"
validate_password "${app_password}"

{
    printf "\\set migrator_password '%s'\n" "${migrator_password}"
    printf "\\set app_password '%s'\n" "${app_password}"
    cat <<'SQL'

SELECT format(
    'CREATE ROLE tivm_core_migrator WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
    :'migrator_password'
)
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tivm_core_migrator')
\gexec

SELECT format(
    'CREATE ROLE tivm_core_app WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
    :'app_password'
)
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tivm_core_app')
\gexec

ALTER ROLE tivm_core_migrator WITH LOGIN PASSWORD :'migrator_password'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE tivm_core_app WITH LOGIN PASSWORD :'app_password'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

SELECT 'CREATE DATABASE tivm_core_v2 OWNER tivm_core_migrator'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'tivm_core_v2')
\gexec

ALTER DATABASE tivm_core_v2 OWNER TO tivm_core_migrator;
ALTER DATABASE tivm_core_v2 SET timezone TO 'UTC';
REVOKE ALL ON DATABASE tivm_core_v2 FROM PUBLIC;
REVOKE ALL ON DATABASE tivm_core_v2 FROM tivm_core_app;
GRANT CONNECT ON DATABASE tivm_core_v2 TO tivm_core_migrator;
GRANT CONNECT ON DATABASE tivm_core_v2 TO tivm_core_app;
SQL
} | admin_psql --dbname=postgres --quiet

admin_psql --dbname="${DATABASE_NAME}" --quiet <<'SQL'
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM tivm_core_app;
SQL

verify_role_connection() {
    local role_name="$1"
    local password="$2"

    {
        printf "\\connect -reuse-previous=off 'host=127.0.0.1 port=5432 dbname=%s user=%s password=%s'\n" \
            "${DATABASE_NAME}" "${role_name}" "${password}"
        printf 'SELECT 1;\n'
    } | admin_psql --dbname=postgres --quiet >/dev/null
}

verify_role_connection "${MIGRATOR_ROLE}" "${migrator_password}"
verify_role_connection "${APP_ROLE}" "${app_password}"

final_state="$(role_state "${MIGRATOR_ROLE}")|$(role_state "${APP_ROLE}")"
[[ "${final_state}" == "t|f|f|f|f|f|t|f|f|f|f|f" ]] || \
    die "la verificación final de atributos de roles falló"

printf 'PostgreSQL preparado de forma segura para VulnPlatform — Core v2.\n'
printf '.env creado o validado con permisos 600; no se mostraron credenciales.\n'
