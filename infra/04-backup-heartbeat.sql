-- L5: Nightly R2 Backup Heartbeat table (read-only for roast_app; written by backup-tokenroast.sh as postgres)

CREATE TABLE IF NOT EXISTS backup_heartbeats (
    id          BIGSERIAL PRIMARY KEY,
    object_name TEXT NOT NULL,
    size_bytes  BIGINT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('ok', 'error')) DEFAULT 'ok',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_backup_heartbeats_created ON backup_heartbeats(created_at DESC);

GRANT SELECT ON backup_heartbeats TO roast_app;
