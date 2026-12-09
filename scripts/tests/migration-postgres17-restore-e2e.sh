#!/usr/bin/env bash
# Disposable PostgreSQL 17 custom-archive + role-export restore rehearsal.
# Never connects to, reads from, or modifies a production database.
set -Eeuo pipefail
umask 077
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"

command -v docker >/dev/null 2>&1 || { echo "Docker is required" >&2; exit 1; }
docker info >/dev/null

tmp="$(mktemp -d)"
suffix="${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$$"
source_name="s5m-pg17-source-$suffix"
target_name="s5m-pg17-target-$suffix"
source_password="$(openssl rand -hex 24)"
target_password="$(openssl rand -hex 24)"
source_user=postgres
target_user=postgres
database=s5m_agent_smartdns
app_role=s5m_agent_smartdns_app
cleanup() {
  status=$?
  if (( status != 0 )); then
    docker logs "$source_name" >&2 2>/dev/null || true
    docker logs "$target_name" >&2 2>/dev/null || true
  fi
  docker rm -f "$source_name" "$target_name" >/dev/null 2>&1 || true
  rm -rf "$tmp"
  return "$status"
}
trap cleanup EXIT

wait_pg() {
  local name="$1" user="$2"
  for _ in $(seq 1 60); do
    if docker exec "$name" pg_isready -U "$user" -d postgres >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  echo "PostgreSQL 17 container did not become ready: $name" >&2
  return 1
}

echo "[Migration PostgreSQL E2E] Start isolated source and target PostgreSQL 17 instances."
docker run -d --name "$source_name" -e POSTGRES_PASSWORD="$source_password" postgres:17 >/dev/null
docker run -d --name "$target_name" -p 127.0.0.1::5432 -e POSTGRES_PASSWORD="$target_password" postgres:17 >/dev/null
wait_pg "$source_name" "$source_user"
wait_pg "$target_name" "$target_user"

cat >"$tmp/source.sql" <<SQL
CREATE ROLE $app_role LOGIN;
CREATE ROLE s5m_agent_smartdns_maintenance LOGIN;
CREATE ROLE s5m_agent_smartdns_readonly NOLOGIN;
GRANT s5m_agent_smartdns_readonly TO s5m_agent_smartdns_maintenance;
CREATE DATABASE $database OWNER $app_role;
\connect $database
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE public.migration_fixture (
  id bigint PRIMARY KEY,
  payload text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.migration_fixture OWNER TO $app_role;
GRANT SELECT ON public.migration_fixture TO s5m_agent_smartdns_readonly;
INSERT INTO public.migration_fixture (id, payload) VALUES
  (1, 'native-to-compose-migration'),
  (2, 'preserve-utf8-数据'),
  (3, 'preserve-transaction-boundary');
GRANT CONNECT ON DATABASE $database TO s5m_agent_smartdns_maintenance;
SQL
docker exec -i "$source_name" psql -v ON_ERROR_STOP=1 -U "$source_user" -d postgres <"$tmp/source.sql"

echo "[Migration PostgreSQL E2E] Create custom-format DB archive and role export."
docker exec "$source_name" pg_dump -U "$source_user" -Fc -d "$database" >"$tmp/database.dump"
docker exec "$source_name" pg_dumpall -U "$source_user" --globals-only >"$tmp/roles.sql"
# The target cluster already has its built-in postgres bootstrap superuser.
# Keep its ALTER/ownership statements, but avoid replaying CREATE ROLE postgres.
sed -i '/^CREATE ROLE postgres;$/d' "$tmp/roles.sql"
[[ -s "$tmp/database.dump" && -s "$tmp/roles.sql" ]]
chmod 0600 "$tmp/database.dump" "$tmp/roles.sql"

echo "[Migration PostgreSQL E2E] Build protected artifact directory and invoke the production restore executor."
artifact_dir="$tmp/artifacts"
mkdir -m 0700 "$artifact_dir"
cp "$tmp/database.dump" "$artifact_dir/database.dump"
cp "$tmp/roles.sql" "$artifact_dir/roles.sql"
source_version="$(docker exec "$source_name" psql -At -U "$source_user" -d postgres -c 'SHOW server_version_num')"
cat >"$artifact_dir/inventory.json" <<JSON
{"schema":1,"server_version_num":$source_version,"database":"$database","database_owner":"$app_role","roles":[{"name":"postgres"},{"name":"$app_role"},{"name":"s5m_agent_smartdns_maintenance"},{"name":"s5m_agent_smartdns_readonly"}]}
JSON
chown root:root "$artifact_dir" "$artifact_dir/"*
chmod 0700 "$artifact_dir"
chmod 0600 "$artifact_dir/"*

target_port="$(docker port "$target_name" 5432/tcp | sed 's/.*://')"
pgpass="$tmp/target.pgpass"
# The executor connects to both the maintenance database and the restored
# application database; wildcard the database field while keeping host/user exact.
printf '127.0.0.1:%s:*:%s:%s\n' "$target_port" "$target_user" "$target_password" >"$pgpass"
chmod 0600 "$pgpass"
export PGPASSFILE="$pgpass" PGHOST=127.0.0.1 PGPORT="$target_port" PGUSER="$target_user"
if ! bash "$ROOT/scripts/s5m-migration-postgres-restore.sh" --artifact-dir "$artifact_dir" --database "$database"; then
  # This test uses synthetic fixture rows only; surface the isolated restore
  # error so CI failures are actionable. Production executor logs remain 0700.
  for log_dir in /var/tmp/s5m-postgres-restore.*; do
    [[ -d "$log_dir" && -f "$log_dir/restore.log" ]] || continue
    echo "[Migration PostgreSQL E2E] Isolated pg_restore diagnostic:"
    tail -n 40 "$log_dir/restore.log"
  done
  exit 1
fi

count="$(docker exec "$target_name" psql -At -U "$target_user" -d "$database" -c 'SELECT count(*) FROM public.migration_fixture')"
[[ "$count" == 3 ]]
payload="$(docker exec "$target_name" psql -At -U "$target_user" -d "$database" -c "SELECT payload FROM public.migration_fixture WHERE id = 2")"
[[ "$payload" == "preserve-utf8-数据" ]]
owner="$(docker exec "$target_name" psql -At -U "$target_user" -d postgres -c "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = '$database'")"
[[ "$owner" == "$app_role" ]]
roles="$(docker exec "$target_name" psql -At -U "$target_user" -d postgres -c "SELECT count(*) FROM pg_roles WHERE rolname IN ('$app_role','s5m_agent_smartdns_maintenance') AND rolcanlogin")"
[[ "$roles" == 2 ]]
readonly_role="$(docker exec "$target_name" psql -At -U "$target_user" -d postgres -c "SELECT count(*) FROM pg_roles WHERE rolname = 's5m_agent_smartdns_readonly' AND NOT rolcanlogin")"
[[ "$readonly_role" == 1 ]]
membership="$(docker exec "$target_name" psql -At -U "$target_user" -d postgres -c "SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid JOIN pg_roles u ON u.oid=m.member WHERE r.rolname='s5m_agent_smartdns_readonly' AND u.rolname='s5m_agent_smartdns_maintenance'")"
[[ "$membership" == 1 ]]
extension="$(docker exec "$target_name" psql -At -U "$target_user" -d "$database" -c "SELECT count(*) FROM pg_extension WHERE extname='pgcrypto'")"
[[ "$extension" == 1 ]]
acl="$(docker exec "$target_name" psql -At -U "$target_user" -d "$database" -c "SELECT has_table_privilege('s5m_agent_smartdns_maintenance','public.migration_fixture','SELECT')")"
[[ "$acl" == t ]]

echo "PostgreSQL 17 globals, role membership, ownership, ACL, extension, UTF-8 data restore rehearsal passed."
