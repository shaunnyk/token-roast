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

rclone copyto "${TMPDIR}/${OBJECT_NAME}" "${R2_REMOTE}/${OBJECT_NAME}"

# Belt-and-suspenders 30-day retention (also enforced by Cloudflare R2 bucket lifecycle rule)
rclone delete --min-age 30d "$R2_REMOTE"

echo "Backup succeeded: ${R2_REMOTE}/${OBJECT_NAME}"
