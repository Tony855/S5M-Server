#!/usr/bin/env bash
# Disposable PostgreSQL 17 custom-archive + role-export restore rehearsal.
# Never connects to, reads from, or modifies a production database.
set -Eeuo pipefail
umask 077

command -v docker >/dev/null 2>&1 || { echo "Docker is required" >&2; exit 1; }
docker info >/dev/null

tmp="$(mktemp -d)"
suffix="${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$$"
source_name="s5m-pg17-source-$suffix"
target_name="s5m-pg17-target-$suffix"
source_password="$(openssl rand -hex 24)"
target_password="$(openssl rand -hex 24)"
source_user=postgres
target_user=s5m_restore_admin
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
docker run -d --name "$target_name" -e POSTGRES_USER="$target_user" -e POSTGRES_PASSWORD="$target_password" postgres:17 >/dev/null
wait_pg "$source_name" "$source_user"
wait_pg "$target_name" "$target_user"

cat >"$tmp/source.sql" <<SQL
CREATE ROLE $app_role LOGIN;
CREATE ROLE s5m_agent_smartdns_maintenance LOGIN;
CREATE DATABASE $database OWNER $app_role;
\connect $database
CREATE TABLE public.migration_fixture (
  id bigint PRIMARY KEY,
  payload text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.migration_fixture OWNER TO $app_role;
INSERT INTO public.migration_fixture (id, payload) VALUES
  (1, 'native-to-compose-migration'),
  (2, 'preserve-utf8-数据'),
  (3, 'preserve-transaction-boundary');
GRANT CONNECT ON DATABASE $database TO s5m_agent_smartdns_maintenance;
SQL
docker exec -i "$source_name" psql -v ON_ERROR_STOP=1 -U "$source_user" -d postgres <"$tmp/source.sql"

echo "[Migration PostgreSQL E2E] Create custom-format DB archive and role export."
docker exec "$source_name" pg_dump -U "$source_user" -Fc -d "$database" >"$tmp/database.dump"
docker exec "$source_name" pg_dumpall -U "$source_user" --roles-only >"$tmp/roles.sql"
[[ -s "$tmp/database.dump" && -s "$tmp/roles.sql" ]]
chmod 0600 "$tmp/database.dump" "$tmp/roles.sql"

docker cp "$tmp/database.dump" "$target_name:/tmp/database.dump"
docker cp "$tmp/roles.sql" "$target_name:/tmp/roles.sql"
docker exec "$target_name" pg_restore --list /tmp/database.dump >/dev/null

echo "[Migration PostgreSQL E2E] Restore roles first, then restore database with ownership."
docker exec "$target_name" psql -v ON_ERROR_STOP=1 -U "$target_user" -d postgres -f /tmp/roles.sql
docker exec "$target_name" pg_restore --exit-on-error --create -U "$target_user" -d postgres /tmp/database.dump

count="$(docker exec "$target_name" psql -At -U "$target_user" -d "$database" -c 'SELECT count(*) FROM public.migration_fixture')"
[[ "$count" == 3 ]]
payload="$(docker exec "$target_name" psql -At -U "$target_user" -d "$database" -c "SELECT payload FROM public.migration_fixture WHERE id = 2")"
[[ "$payload" == "preserve-utf8-数据" ]]
owner="$(docker exec "$target_name" psql -At -U "$target_user" -d postgres -c "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = '$database'")"
[[ "$owner" == "$app_role" ]]
roles="$(docker exec "$target_name" psql -At -U "$target_user" -d postgres -c "SELECT count(*) FROM pg_roles WHERE rolname IN ('$app_role','s5m_agent_smartdns_maintenance') AND rolcanlogin")"
[[ "$roles" == 2 ]]

echo "PostgreSQL 17 custom archive + role export restore rehearsal passed."
