#!/bin/sh
set -eu

echo "[db-bootstrap] Running SQL migrations and RLS policy setup..."
for migration in /opt/migrations/*.sql; do
  echo "[db-bootstrap] Applying $migration"
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -f "$migration"
done

APP_PW="${APP_DB_PASSWORD:-app_user_local_dev_password}"
echo "[db-bootstrap] Rotating restricted app_user credentials (NOSUPERUSER, NOBYPASSRLS)..."
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -c "ALTER ROLE app_user WITH PASSWORD '${APP_PW}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;"

echo "[db-bootstrap] Database schema, RLS policies, and app_user ready."
