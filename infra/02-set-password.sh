#!/usr/bin/env bash
set -euo pipefail

if [ -z "${APP_USER_PASSWORD:-}" ]; then
  echo "ERROR: APP_USER_PASSWORD is not set" >&2
  exit 1
fi

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_pw="$APP_USER_PASSWORD" <<'EOSQL'
SELECT format('ALTER ROLE roast_app WITH PASSWORD %L', :'app_pw') \gexec
EOSQL
