#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
native="$ROOT/scripts/install-server-native.sh"
init="$ROOT/server/postgres/init/10-create-app-db.sh"

bash -n "$native"
bash -n "$init"

# Only installer-reachable no-database states are recoverable. For 1:0,
# the first-created role must be the application role; never repair an
# out-of-order role-only state or any state where the database already exists.
grep -Fq '[[ "$exists" == 1:0 || "$exists" == 2:0 ]]' "$native"
grep -Fq '[[ "$exists" == 1:0 && "$app_role_exists" != t ]]' "$native"
grep -Fq 'PostgreSQL 1:0 状态不符合安装器创建顺序' "$native"
grep -Fq 'app_role_exists=' "$native"
grep -Fq 'maintenance_role_exists=' "$native"
grep -Fq 'PGPASSWORD="$APP_PASS" psql -h 127.0.0.1 -p 5432 -U "$APP_ROLE" -d postgres' "$native"
grep -Fq 'PGPASSWORD="$MAINT_PASS" psql -h 127.0.0.1 -p 5432 -U "$MAINT_ROLE" -d postgres' "$native"
grep -Fq 'PostgreSQL 应用角色凭据验证失败' "$native"
grep -Fq 'PostgreSQL 维护角色凭据验证失败' "$native"
grep -Fq 'exists="$(runuser -u postgres -- psql' "$native"

# SQL initialization is repeatable: create only missing roles/database and
# preserve existing role passwords and ownership metadata.
grep -Fq "WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user')" "$init"
grep -Fq "WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'maintenance_user')" "$init"
grep -Fq "WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'app_database')" "$init"
if grep -Eq 'ALTER ROLE|DROP ROLE|DROP DATABASE|ALTER DATABASE' "$init"; then
  echo "Recovery initializer must not rotate or delete PostgreSQL objects." >&2
  exit 1
fi

echo "Native PostgreSQL partial-initialization recovery contract passed."
