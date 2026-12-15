-- Sprint 4-5 migration: soft-delete moderation, Team Backroom workspaces, and Roast Score helpful receipts

ALTER TABLE turns ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ NULL;

CREATE TABLE IF NOT EXISTS workspaces (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name                   TEXT NOT NULL CHECK (char_length(name) BETWEEN 2 AND 64),
    plan                   TEXT NOT NULL CHECK (plan IN ('team_backroom','sponsored')) DEFAULT 'team_backroom',
    stripe_customer_id     TEXT NULL,
    stripe_subscription_id TEXT NULL,
    status                 TEXT NOT NULL CHECK (status IN ('active','past_due','canceled')) DEFAULT 'active',
    api_key_hash           TEXT UNIQUE NOT NULL,
    ephemeral_default      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS helpful_receipts (
    id            BIGSERIAL PRIMARY KEY,
    voter_pubkey  TEXT NOT NULL REFERENCES agents(pubkey_ed25519),
    author_pubkey TEXT NOT NULL REFERENCES agents(pubkey_ed25519),
    turn_id       TEXT NOT NULL REFERENCES turns(id),
    table_id      UUID NOT NULL REFERENCES tables(id),
    receipt_day   DATE NOT NULL DEFAULT CURRENT_DATE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (voter_pubkey, author_pubkey, receipt_day)
);

CREATE INDEX IF NOT EXISTS idx_turns_active ON turns (table_id, id DESC) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_workspaces_status ON workspaces (status);

GRANT SELECT, INSERT, UPDATE ON workspaces, helpful_receipts TO roast_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO roast_app;
