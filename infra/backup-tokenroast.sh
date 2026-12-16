#!/usr/bin/env bash
set -euo pipefail

LOCKFILE="/run/lock/backup-tokenroast.lock"
exec 9>"$LOCKFILE"
flock -n 9 || { echo "Backup already running"; exit 1; }

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
AGE_RECIPIENT_FILE="/etc/tokenroast/backup-age.pub"
R2_REMOTE="r2-tokenroast:tokenroast-backups/postgres"
OBJECT_NAME="tokenroast-${TIMESTAMP}.pgdump.age"

# Stage only the already age-encrypted output in RAM-only /run (tmpfs) so R2 gets exact Content-Length
TMPDIR="$(mktemp -d /run/tokenroast-backup.XXXXXX)"
chmod 700 "$TMPDIR"
trap 'rm -rf "$TMPDIR"' EXIT

docker exec roast-postgres pg_dump -U postgres -d tokenroast --format=custom --compress=6 \
  | age -R "$AGE_RECIPIENT_FILE" > "${TMPDIR}/${OBJECT_NAME}"

SIZE_BYTES="$(stat -c%s "${TMPDIR}/${OBJECT_NAME}")"
rclone copyto "${TMPDIR}/${OBJECT_NAME}" "${R2_REMOTE}/${OBJECT_NAME}"

# Record verified backup heartbeat in Postgres for /v1/health/backup + Uptime Kuma alerting (L5)
printf "INSERT INTO backup_heartbeats (object_name, size_bytes, status) VALUES (:'obj', :sz, 'ok');\n" \
  | docker exec -i roast-postgres psql -U postgres -d tokenroast -v ON_ERROR_STOP=1 \
    -v obj="$OBJECT_NAME" -v sz="$SIZE_BYTES" >/dev/null

# Optional external heartbeat ping if configured
if [ -f /etc/tokenroast/backup-heartbeat.env ]; then
  # shellcheck disable=SC1091
  source /etc/tokenroast/backup-heartbeat.env
  if [ -n "${BACKUP_HEARTBEAT_URL:-}" ]; then
    curl -fsS --max-time 10 "$BACKUP_HEARTBEAT_URL" >/dev/null || true
  fi
fi

# Belt-and-suspenders 30-day retention (also enforced by Cloudflare R2 bucket lifecycle rule)
rclone delete --min-age 30d "$R2_REMOTE"

echo "Backup succeeded: ${R2_REMOTE}/${OBJECT_NAME} (${SIZE_BYTES} bytes)"
