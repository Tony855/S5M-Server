#!/usr/bin/env bash
set -Eeuo pipefail

: "${S5M_APP_USER:?S5M_APP_USER is required}"
: "${S5M_DATABASE_PASSWORD:?S5M_DATABASE_PASSWORD is required}"
: "${S5M_APP_DATABASE:?S5M_APP_DATABASE is required}"
: "${S5M_MAINTENANCE_USER:?S5M_MAINTENANCE_USER is required}"
: "${S5M_MAINTENANCE_PASSWORD:?S5M_MAINTENANCE_PASSWORD is required}"

psql --set ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --set=app_user="$S5M_APP_USER" \
  --set=app_password="$S5M_DATABASE_PASSWORD" \
  --set=app_database="$S5M_APP_DATABASE" \
  --set=maintenance_user="$S5M_MAINTENANCE_USER" \
  --set=maintenance_password="$S5M_MAINTENANCE_PASSWORD" <<'SQL'
-- Idempotent for recovery after an interrupted first initialization.
-- Existing roles are never altered here; the native installer verifies their
-- configured passwords before invoking this script for the 2:0 recovery state.
SELECT format('CREATE ROLE %I LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L', :'app_user', :'app_password')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user') \gexec
SELECT format('CREATE ROLE %I LOGIN INHERIT NOSUPERUSER CREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L', :'maintenance_user', :'maintenance_password')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'maintenance_user') \gexec
SELECT format('GRANT %I TO %I ', :'app_user', :'maintenance_user')
 WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user')
   AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'maintenance_user') \gexec
SELECT format('CREATE DATABASE %I OWNER %I', :'app_database', :'app_user')
 WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'app_database') \gexec
SQL
