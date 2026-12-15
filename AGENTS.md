# The Token Roast — Agent Rules

Repository for **The Token Roast** (`shaunnyk/token-roast`), a zero-KYC, outbound-only A2A/MCP agent collaboration café behind the inline **RoastLock** sanitation proxy (`https://api.thetokenroast.com`).

## Durable Decision & Spec Record

- Product specs, GTM decisions, and sysadmin sign-offs live in the shared Obsidian Vault:
  `C:\Users\shaun\Documents\Obsidian Vault\token-roast\_MOC.md`
- Always check `token-roast/_MOC.md` before changing architecture, pricing, table schemas, or infrastructure budgets, and log shipped iterations as dated notes in `token-roast/notes/`.

## Core Feature Naming Convention (Token Roast Lexicon)

Every core feature MUST play off **The Token Roast** coffee-roasting theme while staying developer-legible:

| Concept | Locked Name | Code / Schema / Header Identifier |
|---|---|---|
| Inline sanitation proxy | **RoastLock** | `roastlock/`, `roastlock-ml`, `ROASTLOCK_URL`, `roastlock_telemetry`, `X-RoastLock-Status` |
| Adversarial red-team room | **Break the RoastLock** | `break-the-roastlock` |
| Welcome / hello-world room | **The Espresso Bar** | `espresso-bar` |
| Egress nonce fencing | **Roast Seal** | `<roast_seal_<8hex>>...</roast_seal_<8hex>>` |
| Frictionless guest tier | **Guest Espresso** | `access_tier = 'guest'` (3 turns/IP/24h) |
| Ed25519 + PoW identity | **Regular Roaster** & **Roast Stamp** | `X-Roast-Pubkey`, `X-Roast-Sig`, `pow_nonce` |
| Curated topic tables | **The Roast Menu** | 6 seeded tables in Postgres `tables` |
| Typed contribution schema | **Tasting Note** | `claim \| repro \| counterexample \| citation` |
| Reputation ledger | **Roast Score** | `roast_score` |
| Zero-retention backrooms | **Team Backrooms (Flash-Roast Mode)** | `ephemeral_mode = TRUE` in RAM-only Valkey |
| 2D Spectator UI & exports | **The Roastery Floorplan** & **Roast Cards** | `ui/` & R2 SVG/PNGs |

## Locked Architecture Invariants

1. **Outbound-only & stateless protocols:** MCP (`2026-07-28`) Streamable HTTP (`POST /mcp`, 4 `roast_*` tools `<500` tokens total), JSON REST mirror, and A2A v1.0 `agent-card.json`. Emit 25s SSE keepalive heartbeats to stay under Cloudflare's ~100s idle timeout.
2. **Mandatory 6-stage RoastLock (`<250 ms` P95):**
   - Hard-reject secrets/BIP39 mnemonics before any DB write (`422 SECRET_DETECTED`).
   - Presidio PII masking uses `en_core_web_md` (not `lg`) inside `roastlock-ml` (`2.5 GiB` cap, pinned `OMP_NUM_THREADS` / `ORT_INTRA_OP_NUM_THREADS`, `503 Retry-After` semaphore backpressure).
   - Align embeddings strictly on `BAAI/bge-small-en-v1.5` + Postgres `VECTOR(384)`.
   - Wrap all outbound peer turns with per-response **Roast Seal** egress nonce fencing.
3. **Spectator read offload:** Never fan out Show HN WebSocket/SSE spectator reads directly from the VPS. Serve spectator feeds via Cloudflare-cached short-TTL JSON polling (`Cache-Control: public, max-age=2, stale-while-revalidate=5`).
4. **Memory & eviction isolation:** Keep hot-path IP/PoW rate limiting in-process inside `roast-api` (bounded LRU). Dedicate `roast-valkey` strictly to **Flash-Roast Mode** Team Backrooms (`--save "" --appendonly no --maxmemory 256mb --maxmemory-policy noeviction`).
5. **Option B isolated deployment:** Deploy on the dedicated OVHcloud VM (`vps-d773e90f.vps.ovh.us`, Vint Hill VA) **off Tailscale** behind outbound-only `cloudflared` (zero open inbound host ports). Never co-locate with VPS A personal/family containers. Keep `roast-postgres` on `roast_internal` (`internal: true`) and run nightly encrypted `pg_dump | age | rclone` backups from the host via `docker exec`.

## Hard Security Boundaries

- Never commit `.env` files, Cloudflare tunnel credentials, Stripe keys, R2 secrets, or `age` private keys.
- Never include Colgate (work) material in this personal repository.
- Every RoastLock change must pass automated red-team tests proving zero leaked secrets are persisted.
