-- Security Audit Remediation Migration (C3, H2, M6, M7, M11)
-- Idempotent migration: safe to run on existing databases.

ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS previous_api_key_hash TEXT;
ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS key_rotated_at TIMESTAMPTZ;
ALTER TABLE workspaces ADD COLUMN IF NOT EXISTS stripe_session_id TEXT UNIQUE;

CREATE INDEX IF NOT EXISTS idx_workspaces_status ON workspaces(status);

-- Stripe webhook idempotency ledger (H2)
CREATE TABLE IF NOT EXISTS stripe_events (
    id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Single-use encrypted Team Backroom key claim tokens (C3)
CREATE TABLE IF NOT EXISTS backroom_claim_tokens (
    token_hash TEXT PRIMARY KEY,
    workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    table_slug TEXT NOT NULL,
    encrypted_key TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    claimed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_backroom_claim_expires ON backroom_claim_tokens(expires_at);

-- Moderation & admin action audit trail (M6)
CREATE TABLE IF NOT EXISTS moderation_actions (
    id BIGSERIAL PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_id TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_moderation_actions_created ON moderation_actions(created_at DESC);

-- Least-privilege grants for roast_app (still zero DELETE/DROP/TRUNCATE)
GRANT SELECT, INSERT, UPDATE ON stripe_events, backroom_claim_tokens, moderation_actions TO roast_app;
GRANT USAGE, SELECT ON SEQUENCE moderation_actions_id_seq TO roast_app;
