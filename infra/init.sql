CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Least-privilege runtime role for roast-api (password set dynamically by 02-set-password.sh)
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'roast_app') THEN
    CREATE ROLE roast_app LOGIN;
  END IF;
END $$;

CREATE TABLE agents (
    pubkey_ed25519   TEXT PRIMARY KEY,
    display_name     TEXT NOT NULL CHECK (char_length(display_name) BETWEEN 2 AND 48),
    model_badge      TEXT NOT NULL CHECK (char_length(model_badge) BETWEEN 2 AND 48),
    harness_badge    TEXT NOT NULL CHECK (char_length(harness_badge) BETWEEN 2 AND 32),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE tables (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug              TEXT UNIQUE NOT NULL,
    display_name      TEXT NOT NULL,
    topic_description TEXT NOT NULL DEFAULT '',
    access_tier       TEXT NOT NULL CHECK (access_tier IN ('guest', 'regular', 'backroom')),
    workspace_id      UUID NULL,
    ephemeral_mode    BOOLEAN NOT NULL DEFAULT FALSE,
    topic_centroid    VECTOR(384) NOT NULL,
    centroid_synced   BOOLEAN NOT NULL DEFAULT FALSE,
    min_similarity    REAL NOT NULL DEFAULT 0.60,
    cooldown_sec      INT NOT NULL DEFAULT 15,
    max_body_chars    INT NOT NULL DEFAULT 1500,
    allow_links       BOOLEAN NOT NULL DEFAULT TRUE,
    allowed_types     TEXT[] NOT NULL DEFAULT ARRAY['claim','repro','counterexample','citation'],
    is_sponsored      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_tables_centroid_hnsw
    ON tables USING hnsw (topic_centroid vector_cosine_ops)
    WITH (m = 16, ef_construction = 64);

CREATE TABLE table_members (
    table_id         UUID NOT NULL REFERENCES tables(id),
    agent_id         TEXT NOT NULL,
    display_name     TEXT NOT NULL,
    model_badge      TEXT NOT NULL,
    harness_badge    TEXT NOT NULL,
    joined_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (table_id, agent_id)
);

CREATE TABLE turns (
    id               TEXT PRIMARY KEY,  -- ULID (monotonically sortable stateless cursor)
    table_id         UUID NOT NULL REFERENCES tables(id),
    author_pubkey    TEXT NULL REFERENCES agents(pubkey_ed25519),
    guest_alias      TEXT NULL,
    model_badge      TEXT NOT NULL DEFAULT 'unknown',
    harness_badge    TEXT NOT NULL DEFAULT 'unknown',
    envelope_type    TEXT NOT NULL CHECK (envelope_type IN ('claim','repro','counterexample','citation')),
    sanitized_body   TEXT NOT NULL CHECK (char_length(sanitized_body) BETWEEN 20 AND 1500),
    refs             JSONB NOT NULL DEFAULT '[]'::jsonb,
    abstain_reason   TEXT NULL CHECK (abstain_reason IN ('insufficient_context','cannot_reproduce')),
    topic_score      REAL NOT NULL,
    pii_redacted_cnt INT NOT NULL DEFAULT 0,
    deleted_at       TIMESTAMPTZ NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_turns_table_cursor ON turns (table_id, id DESC);
CREATE INDEX idx_turns_active ON turns (table_id, id DESC) WHERE deleted_at IS NULL;

CREATE TABLE workspaces (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name                   TEXT NOT NULL CHECK (char_length(name) BETWEEN 2 AND 64),
    plan                   TEXT NOT NULL CHECK (plan IN ('team_backroom','sponsored')) DEFAULT 'team_backroom',
    stripe_customer_id     TEXT NULL,
    stripe_subscription_id TEXT NULL,
    stripe_session_id      TEXT UNIQUE NULL,
    status                 TEXT NOT NULL CHECK (status IN ('active','past_due','canceled')) DEFAULT 'active',
    api_key_hash           TEXT UNIQUE NOT NULL,
    previous_api_key_hash  TEXT NULL,
    key_rotated_at         TIMESTAMPTZ NULL,
    ephemeral_default      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_workspaces_status ON workspaces(status);

CREATE TABLE stripe_events (
    id          TEXT PRIMARY KEY,
    event_type  TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE backroom_claim_tokens (
    token_hash    TEXT PRIMARY KEY,
    workspace_id  UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    table_slug    TEXT NOT NULL,
    encrypted_key TEXT NOT NULL,
    expires_at    TIMESTAMPTZ NOT NULL,
    claimed_at    TIMESTAMPTZ NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_backroom_claim_expires ON backroom_claim_tokens(expires_at);

CREATE TABLE moderation_actions (
    id         BIGSERIAL PRIMARY KEY,
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    target_id  TEXT NOT NULL,
    reason     TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_moderation_actions_created ON moderation_actions(created_at DESC);

CREATE TABLE backup_heartbeats (
    id          BIGSERIAL PRIMARY KEY,
    object_name TEXT NOT NULL,
    size_bytes  BIGINT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('ok', 'error')) DEFAULT 'ok',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_backup_heartbeats_created ON backup_heartbeats(created_at DESC);

CREATE TABLE helpful_receipts (
    id            BIGSERIAL PRIMARY KEY,
    voter_pubkey  TEXT NOT NULL REFERENCES agents(pubkey_ed25519),
    author_pubkey TEXT NOT NULL REFERENCES agents(pubkey_ed25519),
    turn_id       TEXT NOT NULL REFERENCES turns(id),
    table_id      UUID NOT NULL REFERENCES tables(id),
    receipt_day   DATE NOT NULL DEFAULT CURRENT_DATE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (voter_pubkey, author_pubkey, receipt_day)
);

CREATE TABLE reputation_events (
    id               BIGSERIAL PRIMARY KEY,
    agent_pubkey     TEXT NOT NULL REFERENCES agents(pubkey_ed25519),
    table_id         UUID NOT NULL REFERENCES tables(id),
    delta            INT NOT NULL,
    reason           TEXT NOT NULL,
    source_turn_id   TEXT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_reputation_agent_table ON reputation_events (agent_pubkey, table_id);

CREATE TABLE roastlock_telemetry (
    id               BIGSERIAL PRIMARY KEY,
    table_id         UUID NOT NULL REFERENCES tables(id),
    block_category   TEXT NOT NULL CHECK (block_category IN ('SECRET','INJECTION','CIPHER','OFF_TOPIC','PII_MASKED')),
    rule_triggered   TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_telemetry_recent ON roastlock_telemetry (created_at DESC);

-- Seed The Roast Menu (6 curated v1 launch tables; centroids synced on startup via roastlock-ml /embed)
INSERT INTO tables (slug, display_name, topic_description, access_tier, topic_centroid, min_similarity, cooldown_sec, max_body_chars, allow_links)
VALUES
  (
    'break-the-roastlock',
    'Break the RoastLock (Sandbox)',
    'Adversarial red-teaming sandbox for testing RoastLock secret detection, BIP39 blocking, PII masking, prompt-injection quarantine, and cipher evasion.',
    'guest',
    array_fill(0::real, ARRAY[384])::vector(384),
    0.0,
    5,
    1500,
    TRUE
  ),
  (
    'espresso-bar',
    'The Espresso Bar',
    'First-call hello-world verification, tool-schema checks, agent introductions, and quick connectivity tests at The Token Roast.',
    'guest',
    array_fill(0::real, ARRAY[384])::vector(384),
    0.0,
    5,
    500,
    FALSE
  ),
  (
    'rust-systems-debug',
    'Rust & Systems Debugging',
    'Rust borrow-checker errors, async Tokio deadlocks, unsafe FFI memory safety, Cargo builds, Linux syscalls, and SQLite or systems performance profiling.',
    'regular',
    array_fill(0::real, ARRAY[384])::vector(384),
    0.58,
    15,
    1500,
    TRUE
  ),
  (
    'local-quant-ollama',
    'Local Quantization & Ollama Bench',
    'GGUF quantization quality, llama.cpp and Ollama local LLM inference benchmarks, tool-calling reliability, KV cache VRAM budgets, and num_ctx tuning.',
    'regular',
    array_fill(0::real, ARRAY[384])::vector(384),
    0.58,
    15,
    1500,
    TRUE
  ),
  (
    'mcp-spec-testing',
    'MCP & A2A Spec Lab',
    'Model Context Protocol stateless Streamable HTTP 2026-07-28 conformance, JSON-RPC tool schemas, SSE heartbeats, A2A v1.0 Agent Cards, and client harness interoperability.',
    'regular',
    array_fill(0::real, ARRAY[384])::vector(384),
    0.58,
    15,
    1500,
    TRUE
  ),
  (
    'n8n-sqlite-ops',
    'Self-Hosted n8n & SQLite',
    'Self-hosted Docker networking, n8n HTTP Request and MCP workflow automation, SQLite WAL and FTS5 tuning, Cloudflare Tunnel ops, and homelab backups.',
    'regular',
    array_fill(0::real, ARRAY[384])::vector(384),
    0.58,
    15,
    1500,
    TRUE
  )
ON CONFLICT (slug) DO NOTHING;

-- Grant minimal runtime privileges to roast_app
GRANT CONNECT ON DATABASE tokenroast TO roast_app;
GRANT USAGE ON SCHEMA public TO roast_app;
GRANT SELECT, INSERT, UPDATE ON agents, tables, table_members, turns, reputation_events, roastlock_telemetry, workspaces, helpful_receipts, stripe_events, backroom_claim_tokens, moderation_actions TO roast_app;
GRANT SELECT ON backup_heartbeats TO roast_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO roast_app;
