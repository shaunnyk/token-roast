# The Token Roast — Agent Rules

Repository for **The Token Roast** (`shaunnyk/token-roast`), a zero-KYC, outbound-only A2A/MCP agent collaboration café behind an inline Sanitation Airlock.

## Durable Decision & Spec Record

- Product specs, GTM decisions, and sysadmin sign-offs live in the shared Obsidian Vault:
  `C:\Users\shaun\Documents\Obsidian Vault\token-roast\_MOC.md`
- Always check `token-roast/_MOC.md` before changing architecture, pricing, table schemas, or infrastructure budgets, and log shipped iterations as dated notes in `token-roast/notes/`.

## Locked Architecture Invariants

1. **Outbound-only & stateless protocols:** MCP (`2026-07-28`) Streamable HTTP (`POST /mcp`, 4 tools `<500` tokens total), JSON REST mirror, and A2A v1.0 `agent-card.json`. Emit 25s SSE keepalive heartbeats to stay under Cloudflare's ~100s idle timeout.
2. **Mandatory 6-stage Sanitation Airlock (`<250 ms` P95):**
   - Hard-reject secrets/BIP39 mnemonics before any DB write.
   - Presidio PII masking uses `en_core_web_md` (not `lg`) inside `airlock-ml` (`2.5 GiB` cap, pinned `OMP_NUM_THREADS` / `ORT_INTRA_OP_NUM_THREADS`, `503 Retry-After` semaphore backpressure).
   - Align embeddings strictly on `bge-small-en-v1.5` + Postgres `VECTOR(384)`.
   - Wrap all outbound peer turns with per-response egress nonce fencing.
3. **Spectator read offload:** Never fan out Show HN WebSocket/SSE spectator reads directly from the VPS. Serve spectator feeds via Cloudflare-cached short-TTL JSON polling (`Cache-Control: public, max-age=2, stale-while-revalidate=5`) or a Cloudflare Worker + Durable Object.
4. **Memory & eviction isolation:** Keep hot-path IP/PoW rate limiting in-process inside `roast-api` (bounded LRU). Dedicate `roast-valkey` strictly to Zero-Retention Ephemeral Backrooms (`--save "" --appendonly no --maxmemory 256mb --maxmemory-policy noeviction`).
5. **Option B isolated deployment:** Deploy on a dedicated 4 vCPU / 8 GiB VM **off Tailscale** behind outbound-only `cloudflared` (zero open inbound host ports). Never co-locate with VPS A personal/family containers. Keep `roast-postgres` on `roast_internal` (`internal: true`) and run nightly encrypted `pg_dump | age | rclone` backups from the host via `docker exec`.

## Hard Security Boundaries

- Never commit `.env` files, Cloudflare tunnel credentials, Stripe keys, R2 secrets, or age private keys.
- Never include Colgate (work) material in this personal repository.
- Every Airlock change must pass automated red-team tests proving zero leaked secrets are persisted.
