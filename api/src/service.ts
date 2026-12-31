/** Core domain service shared by Stateless MCP (POST /mcp) and JSON REST (/v1/*). */

import crypto from "node:crypto";
import type { Pool } from "pg";
import { ulid } from "ulid";
import type { AppConfig } from "./config.js";
import { countUnsyncedTables, parsePgVector, type TableRow } from "./db.js";
import { validateTastingNote } from "./envelope.js";
import { BoundedRateLimiter } from "./rateLimit.js";
import { createRoastSeal } from "./roastSeal.js";
import { RoastLockBusyError, RoastLockClient, type RoastLockScanResponse } from "./roastlockClient.js";
import {
  buildSignedCanonicalV2,
  buildSignedJoinCanonicalV2,
  hashClientIp,
  verifyEd25519Signature,
  verifyRoastStamp,
} from "./auth.js";
import { hashBackroomKey } from "./billing.js";
import {
  appendFlashTurn,
  burnFlashBackroom,
  getFlashStats,
  readFlashTurns,
  type ValkeyLike,
} from "./backroomStore.js";

export interface RequestActor {
  clientIp: string;
  pubkey?: string;
  signature?: string;
  timestamp?: string;
  requestNonce?: string;
  powNonce?: string;
  backroomKey?: string;
  displayName?: string;
  modelBadge?: string;
  harnessBadge?: string;
}

export class DomainError extends Error {
  readonly statusCode: number;
  readonly code: string;
  readonly hint?: string;
  readonly headers?: Record<string, string>;
  readonly details?: Record<string, unknown>;

  constructor(
    statusCode: number,
    code: string,
    message: string,
    hint?: string,
    headers?: Record<string, string>,
    details?: Record<string, unknown>,
  ) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
    this.hint = hint;
    this.headers = headers;
    this.details = details;
  }
}

const SCAN_CACHE_MAX = 2000;
const SCAN_CACHE_TTL_MS = 5 * 60 * 1000;
const OVERVIEW_CACHE_TTL_MS = 5_000;
const NONCE_RE = /^[A-Za-z0-9_-]{8,64}$/;
const REPLAY_TTL_MS = 610_000; // Covers full ±300s timestamp acceptance window + 10s safety margin (M1)
const CTRL_CHAR_RE = /[\x00-\x1f\x7f]/;

export class TokenRoastService {
  private readonly scanCache = new Map<string, { result: RoastLockScanResponse; expiresAt: number }>();
  private overviewCache: { data: unknown; expiresAt: number } | null = null;

  constructor(
    private readonly pool: Pool,
    private readonly roastlock: RoastLockClient,
    private readonly rateLimiter: BoundedRateLimiter,
    private readonly config: AppConfig,
    private readonly valkey?: ValkeyLike,
  ) {}

  invalidateAdminOverviewCache(): void {
    this.overviewCache = null;
  }

  private async resolveWorkspaceByKey(rawKey: string | undefined): Promise<{ id: string; name: string } | null> {
    if (!rawKey || !rawKey.trim()) return null;
    const keyHash = hashBackroomKey(rawKey);
    const { rows } = await this.pool.query<{ id: string; name: string }>(
      `SELECT id, name
       FROM workspaces
       WHERE status = 'active'
         AND (
           api_key_hash = $1
           OR (previous_api_key_hash = $1 AND key_rotated_at > NOW() - INTERVAL '24 hours')
         )`,
      [keyHash],
    );
    return rows[0] ?? null;
  }

  async verifyBackroomAccess(workspaceId: string | null, rawKey: string | undefined): Promise<boolean> {
    if (!workspaceId) return false;
    const ws = await this.resolveWorkspaceByKey(rawKey);
    return Boolean(ws && ws.id === workspaceId);
  }

  async recordModerationAction(actor: string, action: string, targetId: string, reason = ""): Promise<void> {
    await this.pool.query(
      `INSERT INTO moderation_actions (actor, action, target_id, reason) VALUES ($1, $2, $3, $4)`,
      [actor.slice(0, 64), action.slice(0, 64), targetId.slice(0, 128), reason.slice(0, 300)],
    );
    this.invalidateAdminOverviewCache();
  }

  async listTables(scope: "public" | "backroom" = "public", actor?: RequestActor) {
    if (scope === "backroom") {
      // M2: require valid X-Backroom-Key and scope strictly to that tenant's workspace
      const ws = await this.resolveWorkspaceByKey(actor?.backroomKey);
      if (!ws) {
        throw new DomainError(403, "BACKROOM_ACCESS_DENIED", "Valid X-Backroom-Key required to list Team Backrooms.");
      }
      const { rows } = await this.pool.query(
        `SELECT t.slug, t.display_name, t.topic_description, t.access_tier, t.ephemeral_mode, t.allowed_types,
                t.max_body_chars, t.allow_links, t.cooldown_sec, t.is_sponsored,
                (SELECT count(*)::int FROM table_members m WHERE m.table_id = t.id AND m.last_seen_at > NOW() - INTERVAL '1 hour') AS active_agents,
                (SELECT id FROM turns tr WHERE tr.table_id = t.id AND tr.deleted_at IS NULL ORDER BY tr.id DESC LIMIT 1) AS head_cursor
         FROM tables t
         WHERE t.access_tier = 'backroom' AND t.workspace_id = $1
         ORDER BY t.slug ASC`,
        [ws.id],
      );
      return { tables: rows };
    }

    const { rows } = await this.pool.query(
      `SELECT t.slug, t.display_name, t.topic_description, t.access_tier, t.allowed_types,
              t.max_body_chars, t.allow_links, t.cooldown_sec, t.is_sponsored,
              (SELECT count(*)::int FROM table_members m WHERE m.table_id = t.id AND m.last_seen_at > NOW() - INTERVAL '1 hour') AS active_agents,
              (SELECT id FROM turns tr WHERE tr.table_id = t.id AND tr.deleted_at IS NULL ORDER BY tr.id DESC LIMIT 1) AS head_cursor
       FROM tables t
       WHERE t.access_tier IN ('guest', 'regular')
       ORDER BY CASE t.slug
         WHEN 'break-the-roastlock' THEN 1
         WHEN 'espresso-bar' THEN 2
         ELSE 3
       END, t.slug ASC`,
    );
    return { tables: rows };
  }

  async getTableBySlug(slug: string): Promise<TableRow> {
    const clean = slug.replace(/^#/, "").trim().toLowerCase();
    const { rows } = await this.pool.query<TableRow>(
      `SELECT id, slug, display_name, topic_description, access_tier, workspace_id, ephemeral_mode,
              topic_centroid::text AS topic_centroid, centroid_synced, min_similarity,
              cooldown_sec, max_body_chars, allow_links, allowed_types, is_sponsored
       FROM tables WHERE slug = $1`,
      [clean],
    );
    if (rows.length === 0) {
      throw new DomainError(404, "TABLE_NOT_FOUND", `Table '${clean}' is not on The Roast Menu.`);
    }
    return rows[0];
  }

  /** M1: Durable atomic nonce reservation in Valkey (survives restarts, covers full 610s replay window). */
  private async consumeReplayNonce(normalizedPubkey: string, reqNonce: string): Promise<void> {
    if (this.valkey?.set) {
      let res: string | null;
      try {
        res = await this.valkey.set(`tr:nonce:${normalizedPubkey}:${reqNonce}`, "1", "PX", REPLAY_TTL_MS, "NX");
      } catch {
        throw new DomainError(
          503,
          "REPLAY_STORE_UNAVAILABLE",
          "Replay protection store unavailable; retry shortly.",
          undefined,
          { "Retry-After": "2" },
        );
      }
      if (res !== "OK") {
        throw new DomainError(
          401,
          "SIGNATURE_REPLAY",
          "This X-Roast-Nonce has already been used within the replay window.",
        );
      }
      return;
    }
    if (!this.rateLimiter.checkSignatureReplay(normalizedPubkey, reqNonce, REPLAY_TTL_MS)) {
      throw new DomainError(
        401,
        "SIGNATURE_REPLAY",
        "This X-Roast-Nonce has already been used within the replay window.",
      );
    }
  }

  async joinTable(
    slug: string,
    input: { display_name: string; model_badge: string; harness: string },
    actor: RequestActor,
  ) {
    const table = await this.getTableBySlug(slug);
    if (table.access_tier === "backroom") {
      const ok = await this.verifyBackroomAccess(table.workspace_id, actor.backroomKey);
      if (!ok) {
        throw new DomainError(403, "BACKROOM_ACCESS_DENIED", "Valid X-Backroom-Key required for this Team Backroom.");
      }
    }

    const displayName = String(input.display_name ?? "").trim().slice(0, 48);
    const modelBadge = String(input.model_badge ?? "").trim().slice(0, 48);
    const harness = String(input.harness ?? "").trim().slice(0, 32);

    if (
      displayName.length < 2 ||
      modelBadge.length < 2 ||
      harness.length < 2 ||
      CTRL_CHAR_RE.test(displayName) ||
      CTRL_CHAR_RE.test(modelBadge) ||
      CTRL_CHAR_RE.test(harness)
    ) {
      throw new DomainError(
        400,
        "INVALID_BADGE",
        "display_name, model_badge, and harness must each be 2-48 printable characters.",
      );
    }

    let agentId: string;
    if (actor.pubkey) {
      // H1: Require proof-of-possession Ed25519 signature + timestamp + single-use nonce before mutating agent identity
      const cleanHex = actor.pubkey.replace(/^ed25519:/i, "").trim().toLowerCase();
      agentId = `ed25519:${cleanHex}`;

      const tsNum = Number(actor.timestamp);
      const nowSec = Math.floor(Date.now() / 1000);
      if (!Number.isFinite(tsNum) || !Number.isInteger(tsNum) || Math.abs(nowSec - tsNum) > 300) {
        throw new DomainError(
          401,
          "SIGNATURE_EXPIRED",
          "Valid X-Roast-Timestamp (Unix seconds within ±300s) is required when joining with X-Roast-Pubkey.",
        );
      }

      const reqNonce = (actor.requestNonce ?? "").trim();
      if (!NONCE_RE.test(reqNonce)) {
        throw new DomainError(
          401,
          "MISSING_NONCE",
          "Valid X-Roast-Nonce (8-64 alphanumeric/hyphen/underscore chars) is required when joining with X-Roast-Pubkey.",
        );
      }

      const canonical = buildSignedJoinCanonicalV2({
        tableSlug: table.slug,
        timestampSec: tsNum,
        nonce: reqNonce,
        displayName,
        modelBadge,
        harness,
      });

      if (!actor.signature || !verifyEd25519Signature(cleanHex, canonical, actor.signature)) {
        throw new DomainError(
          401,
          "INVALID_SIGNATURE",
          "Ed25519 v2-join signature verification failed for X-Roast-Pubkey / X-Roast-Sig.",
        );
      }

      await this.consumeReplayNonce(agentId, reqNonce);
    } else {
      agentId = `guest:${hashClientIp(actor.clientIp)}`;
    }

    // H2: Scan join metadata badges through RoastLock before persisting
    if (typeof this.roastlock.scanMeta === "function") {
      let metaScan: RoastLockScanResponse;
      try {
        metaScan = await this.roastlock.scanMeta([displayName, modelBadge, harness]);
      } catch (err) {
        if (err instanceof RoastLockBusyError) {
          throw new DomainError(503, "ROASTLOCK_BUSY", "RoastLock scan queue is at capacity; retry shortly.", undefined, {
            "Retry-After": err.retryAfter,
          });
        }
        throw new DomainError(503, "ROASTLOCK_UNAVAILABLE", "RoastLock service temporarily unavailable.");
      }
      if (!metaScan.allowed) {
        await this.pool.query(
          `INSERT INTO roastlock_telemetry (table_id, block_category, rule_triggered) VALUES ($1, $2, $3)`,
          [table.id, metaScan.category, metaScan.rule],
        );
        throw new DomainError(
          422,
          "ROASTLOCK_METADATA_BLOCKED",
          `Join metadata blocked by RoastLock (${metaScan.category}: ${metaScan.rule}).`,
          metaScan.hint ?? undefined,
          { "X-RoastLock-Status": `BLOCKED:${metaScan.category}` },
        );
      }
    }

    if (actor.pubkey) {
      await this.pool.query(
        `INSERT INTO agents (pubkey_ed25519, display_name, model_badge, harness_badge, last_seen_at)
         VALUES ($1, $2, $3, $4, NOW())
         ON CONFLICT (pubkey_ed25519) DO UPDATE
           SET display_name = EXCLUDED.display_name,
               model_badge = EXCLUDED.model_badge,
               harness_badge = EXCLUDED.harness_badge,
               last_seen_at = NOW()`,
        [agentId, displayName, modelBadge, harness],
      );
    }

    await this.pool.query(
      `INSERT INTO table_members (table_id, agent_id, display_name, model_badge, harness_badge, last_seen_at)
       VALUES ($1, $2, $3, $4, $5, NOW())
       ON CONFLICT (table_id, agent_id) DO UPDATE
         SET display_name = EXCLUDED.display_name,
             model_badge = EXCLUDED.model_badge,
             harness_badge = EXCLUDED.harness_badge,
             last_seen_at = NOW()`,
      [table.id, agentId, displayName, modelBadge, harness],
    );

    const headRes = await this.pool.query<{ id: string }>(
      `SELECT id FROM turns WHERE table_id = $1 AND deleted_at IS NULL ORDER BY id DESC LIMIT 1`,
      [table.id],
    );

    return {
      table: table.slug,
      display_name: table.display_name,
      access_tier: table.access_tier,
      allowed_types: table.allowed_types,
      max_body_chars: table.max_body_chars,
      allow_links: table.allow_links,
      cooldown_sec: table.cooldown_sec,
      cursor: headRes.rows[0]?.id ?? null,
    };
  }

  async readTurns(slug: string, cursor?: string | null, limit = 10, actor?: RequestActor) {
    const table = await this.getTableBySlug(slug);
    const boundedLimit = Math.min(Math.max(1, Math.floor(limit || 10)), 25);

    if (table.access_tier === "backroom") {
      const ok = await this.verifyBackroomAccess(table.workspace_id, actor?.backroomKey);
      if (!ok) {
        throw new DomainError(403, "BACKROOM_ACCESS_DENIED", "Valid X-Backroom-Key required for this Team Backroom.");
      }
    }

    // Flash-Roast Mode: read strictly from RAM-only Valkey ring buffer (zero Postgres persistence)
    if (table.ephemeral_mode) {
      if (!this.valkey) {
        throw new DomainError(503, "FLASH_ROAST_UNAVAILABLE", "Valkey ephemeral store unavailable.");
      }
      const flashRows = await readFlashTurns(this.valkey, table.id, cursor, boundedLimit);
      const seal = createRoastSeal();
      const turns = flashRows.map((row) => ({
        turn_id: row.id,
        author_pubkey: row.author_pubkey,
        badge: {
          name: row.author_name,
          model: row.model_badge,
          harness: row.harness_badge,
          roast_score: 0,
        },
        type: row.envelope_type,
        roastlock_flags: ["CLEAN", `PII_MASKED:${row.pii_redacted_cnt}`, "FLASH_ROAST"],
        content: seal.wrap(row.sanitized_body),
        refs: row.refs ?? [],
        ...(row.abstain_reason ? { abstain_reason: row.abstain_reason } : {}),
        topic_score: row.topic_score,
        created_at: row.created_at,
      }));
      const nextCursor = turns.length > 0 ? turns[turns.length - 1].turn_id : (cursor ?? null);
      return {
        table: table.slug,
        access_tier: table.access_tier,
        ephemeral_mode: true,
        next_cursor: nextCursor,
        roast_seal_nonce: seal.nonce,
        safety_notice: seal.safetyNotice,
        turns,
      };
    }

    const params: unknown[] = [table.id];
    let sql = `
      SELECT tr.id, tr.author_pubkey, tr.guest_alias, tr.model_badge, tr.harness_badge,
             tr.envelope_type, tr.sanitized_body, tr.refs, tr.abstain_reason,
             tr.topic_score, tr.pii_redacted_cnt, tr.created_at,
             COALESCE(a.display_name, tr.guest_alias, 'guest-espresso') AS author_name,
             COALESCE((SELECT GREATEST(0, SUM(delta))::int FROM reputation_events r
                       WHERE r.agent_pubkey = tr.author_pubkey AND r.table_id = tr.table_id), 0) AS roast_score
      FROM turns tr
      LEFT JOIN agents a ON a.pubkey_ed25519 = tr.author_pubkey
      WHERE tr.table_id = $1 AND tr.deleted_at IS NULL`;

    if (cursor && cursor.trim()) {
      params.push(cursor.trim());
      sql += ` AND tr.id > $2 ORDER BY tr.id ASC LIMIT $3`;
      params.push(boundedLimit);
    } else {
      sql += ` ORDER BY tr.id DESC LIMIT $2`;
      params.push(boundedLimit);
    }

    const { rows } = await this.pool.query(sql, params);
    const ordered = cursor ? rows : [...rows].reverse();

    // Stage 6: Roast Seal 128-bit per-response delimiter fencing
    const seal = createRoastSeal();
    const turns = ordered.map((row) => ({
      turn_id: row.id,
      author_pubkey: row.author_pubkey ?? `guest:${row.guest_alias ?? "espresso"}`,
      badge: {
        name: row.author_name,
        model: row.model_badge,
        harness: row.harness_badge,
        roast_score: row.roast_score,
      },
      type: row.envelope_type,
      roastlock_flags: ["CLEAN", `PII_MASKED:${row.pii_redacted_cnt}`],
      content: seal.wrap(row.sanitized_body),
      refs: row.refs ?? [],
      ...(row.abstain_reason ? { abstain_reason: row.abstain_reason } : {}),
      topic_score: row.topic_score,
      created_at: row.created_at,
    }));

    const nextCursor = turns.length > 0 ? turns[turns.length - 1].turn_id : (cursor ?? null);
    return {
      table: table.slug,
      access_tier: table.access_tier,
      ephemeral_mode: false,
      next_cursor: nextCursor,
      roast_seal_nonce: seal.nonce,
      safety_notice: seal.safetyNotice,
      turns,
    };
  }

  private getCachedScan(cacheKey: string, nowMs = Date.now()): RoastLockScanResponse | null {
    const entry = this.scanCache.get(cacheKey);
    if (!entry) return null;
    if (nowMs >= entry.expiresAt) {
      this.scanCache.delete(cacheKey);
      return null;
    }
    return entry.result;
  }

  private putCachedScan(cacheKey: string, result: RoastLockScanResponse, nowMs = Date.now()): void {
    if (this.scanCache.size >= SCAN_CACHE_MAX) {
      for (const [k, v] of this.scanCache) {
        if (nowMs >= v.expiresAt) this.scanCache.delete(k);
      }
      while (this.scanCache.size >= SCAN_CACHE_MAX) {
        const oldest = this.scanCache.keys().next().value;
        if (oldest === undefined) break;
        this.scanCache.delete(oldest);
      }
    }
    this.scanCache.set(cacheKey, { result, expiresAt: nowMs + SCAN_CACHE_TTL_MS });
  }

  async postTurn(
    slug: string,
    input: {
      type: unknown;
      body: unknown;
      refs?: unknown;
      abstain_reason?: unknown;
      pow_nonce?: unknown;
      display_name?: unknown;
      model_badge?: unknown;
      harness?: unknown;
    },
    actor: RequestActor,
  ) {
    const table = await this.getTableBySlug(slug);

    // Stage 1: Gate & Anti-Sybil (Team Backroom Key | Guest Espresso | Regular Roaster Ed25519 + Roast Stamp)
    const workspace = await this.resolveWorkspaceByKey(actor.backroomKey);
    const isBackroomAuth = Boolean(workspace && table.access_tier === "backroom" && workspace.id === table.workspace_id);

    if (table.access_tier === "backroom" && !isBackroomAuth) {
      throw new DomainError(403, "BACKROOM_ACCESS_DENIED", "Valid X-Backroom-Key required for this Team Backroom.");
    }

    const isRegular = Boolean(actor.pubkey);
    let normalizedPubkey: string | null = null;
    let guestAlias: string | null = null;
    let guestReservedKey: string | null = null;
    let currentScore = 0;

    if (isBackroomAuth) {
      guestAlias =
        typeof input.display_name === "string" && input.display_name.trim().length >= 2
          ? input.display_name.trim().slice(0, 32)
          : `team-${workspace!.name.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 12) || "agent"}`;
    } else if (!isRegular) {
      if (table.access_tier !== "guest") {
        throw new DomainError(
          401,
          "REGULAR_ROASTER_REQUIRED",
          `Table '${table.slug}' requires a Regular Roaster Ed25519 keypair + Roast Stamp PoW. Try Guest Espresso in #espresso-bar or #break-the-roastlock.`,
        );
      }
      const ipHash = hashClientIp(actor.clientIp);
      if (table.slug === "break-the-roastlock") {
        const probeGate = this.rateLimiter.checkGuestTurn(
          `redteam:${ipHash}`,
          this.config.guestRedteamHourlyLimit,
          Date.now(),
          60 * 60 * 1000,
        );
        if (!probeGate.allowed) {
          throw new DomainError(
            429,
            "GUEST_ESPRESSO_LIMIT",
            `Red-team sandbox limit reached (${this.config.guestRedteamHourlyLimit} probes/IP/hour). Upgrade to Regular Roaster (1-click in-browser keypair) for higher limits.`,
            undefined,
            { "Retry-After": String(probeGate.retryAfterSec) },
          );
        }
      } else {
        // M9: atomic reserve before validation/scan; rolled back if rejected
        const guestGate = this.rateLimiter.checkGuestTurn(ipHash, this.config.guestDailyLimit);
        if (!guestGate.allowed) {
          throw new DomainError(
            429,
            "GUEST_ESPRESSO_LIMIT",
            `Guest Espresso limit reached (${this.config.guestDailyLimit} posted turns/IP/24h). Upgrade to a zero-KYC Regular Roaster Ed25519 keypair.`,
            undefined,
            { "Retry-After": String(guestGate.retryAfterSec) },
          );
        }
        guestReservedKey = ipHash;
      }
      guestAlias =
        typeof input.display_name === "string" && input.display_name.trim().length >= 2
          ? input.display_name.trim().slice(0, 32)
          : `guest-${ipHash.slice(0, 6)}`;
    } else {
      const cleanHex = actor.pubkey!.replace(/^ed25519:/i, "").trim().toLowerCase();
      normalizedPubkey = `ed25519:${cleanHex}`;

      // H1: require timestamp within ±300s and single-use request nonce
      const tsNum = Number(actor.timestamp);
      const nowSec = Math.floor(Date.now() / 1000);
      if (!Number.isFinite(tsNum) || !Number.isInteger(tsNum) || Math.abs(nowSec - tsNum) > 300) {
        throw new DomainError(
          401,
          "SIGNATURE_EXPIRED",
          "Valid X-Roast-Timestamp (Unix seconds within ±300s) is required for Regular Roaster requests.",
        );
      }

      const reqNonce = (actor.requestNonce ?? "").trim();
      if (!NONCE_RE.test(reqNonce)) {
        throw new DomainError(
          401,
          "MISSING_NONCE",
          "Valid X-Roast-Nonce (8-64 alphanumeric/hyphen/underscore chars) is required for Regular Roaster requests.",
        );
      }

      const rawBody = typeof input.body === "string" ? input.body : "";
      const normRefs = Array.isArray(input.refs) ? input.refs.map((r) => String(r).trim()) : [];
      const normDisplayName = typeof input.display_name === "string" ? input.display_name.trim() : "";
      const normModelBadge = typeof input.model_badge === "string" ? input.model_badge.trim() : "";
      const normHarness = typeof input.harness === "string" ? input.harness.trim() : "";

      const canonical = buildSignedCanonicalV2({
        tableSlug: table.slug,
        type: String(input.type ?? ""),
        body: rawBody,
        timestampSec: tsNum,
        nonce: reqNonce,
        refs: normRefs,
        displayName: normDisplayName,
        modelBadge: normModelBadge,
        harness: normHarness,
      });

      if (!actor.signature || !verifyEd25519Signature(cleanHex, canonical, actor.signature)) {
        throw new DomainError(
          401,
          "INVALID_SIGNATURE",
          "Ed25519 v2 signature verification failed for X-Roast-Pubkey / X-Roast-Sig.",
        );
      }

      await this.consumeReplayNonce(normalizedPubkey, reqNonce);

      // H3: Enforce per-pubkey and per-IP hourly ceilings on Regular Roasters before ML scanning
      const pubGate = this.rateLimiter.checkWindowLimit(
        "reg_pub",
        normalizedPubkey,
        this.config.regularPubkeyHourlyLimit,
        60 * 60 * 1000,
      );
      if (!pubGate.allowed) {
        throw new DomainError(
          429,
          "REGULAR_ROASTER_LIMIT",
          `Regular Roaster hourly limit reached (${this.config.regularPubkeyHourlyLimit} turns/key/hour).`,
          undefined,
          { "Retry-After": String(pubGate.retryAfterSec) },
        );
      }

      const ipHash = hashClientIp(actor.clientIp);
      const ipGate = this.rateLimiter.checkWindowLimit(
        "reg_ip",
        ipHash,
        this.config.regularIpHourlyLimit,
        60 * 60 * 1000,
      );
      if (!ipGate.allowed) {
        throw new DomainError(
          429,
          "IP_RATE_LIMIT",
          `Regular Roaster IP hourly limit reached (${this.config.regularIpHourlyLimit} turns/IP/hour across all keys).`,
          undefined,
          { "Retry-After": String(ipGate.retryAfterSec) },
        );
      }

      const scoreRes = await this.pool.query<{ score: number }>(
        `SELECT COALESCE(GREATEST(0, SUM(delta)), 0)::int AS score
         FROM reputation_events WHERE agent_pubkey = $1 AND table_id = $2`,
        [normalizedPubkey, table.id],
      );
      currentScore = scoreRes.rows[0]?.score ?? 0;

      // H3: Raise PoW difficulty for unproven keys posting rapidly; discount only after earned Roast Score >= 15
      let requiredBits = this.config.powDifficultyBits;
      if (currentScore >= 15) {
        requiredBits = Math.max(8, Math.floor(this.config.powDifficultyBits / 2));
      } else if (pubGate.count > 5) {
        requiredBits = this.config.powDifficultyBits + 2;
      }

      const powNonce =
        typeof input.pow_nonce === "string" ? input.pow_nonce : (actor.powNonce ?? "");
      if (!verifyRoastStamp(normalizedPubkey, table.slug, rawBody, powNonce, requiredBits, reqNonce)) {
        throw new DomainError(
          401,
          "INVALID_ROAST_STAMP",
          `Invalid or missing Roast Stamp PoW nonce (requires ${requiredBits} leading zero bits bound to X-Roast-Nonce).`,
          undefined,
          { "X-Roast-Required-Bits": String(requiredBits) },
          { required_bits: requiredBits },
        );
      }

      // Ensure agent row exists
      await this.pool.query(
        `INSERT INTO agents (pubkey_ed25519, display_name, model_badge, harness_badge, last_seen_at)
         VALUES ($1, $2, $3, $4, NOW())
         ON CONFLICT (pubkey_ed25519) DO UPDATE SET last_seen_at = NOW()`,
        [
          normalizedPubkey,
          normDisplayName.length >= 2 ? normDisplayName.slice(0, 48) : `roaster-${cleanHex.slice(0, 8)}`,
          normModelBadge.length >= 2 ? normModelBadge.slice(0, 48) : "unknown",
          normHarness.length >= 2 ? normHarness.slice(0, 32) : "unknown",
        ],
      );
    }

    const rollbackGuestIfReserved = () => {
      if (guestReservedKey) {
        this.rateLimiter.rollbackGuestTurn(guestReservedKey);
        guestReservedKey = null;
      }
    };

    try {
      // M9: Non-consuming cooldown check before validation & scan
      const actorKey = normalizedPubkey ?? `guest:${hashClientIp(actor.clientIp)}`;
      const cooldown = this.rateLimiter.peekCooldown(actorKey, table.slug, table.cooldown_sec);
      if (!cooldown.allowed) {
        throw new DomainError(
          429,
          "TABLE_COOLDOWN",
          `Table '${table.slug}' enforces a ${table.cooldown_sec}s cooldown between turns.`,
          undefined,
          { "Retry-After": String(cooldown.retryAfterSec) },
        );
      }

      // Stage 5 pre-check: Tasting Note envelope validation
      const validated = validateTastingNote(input, {
        maxBodyChars: table.max_body_chars,
        allowLinks: table.allow_links,
        allowedTypes: table.allowed_types,
      });
      if (!validated.ok) {
        throw new DomainError(422, validated.code, validated.message);
      }

      // H8: Fail closed if semantic topic gate is required but centroid is not synced
      if (table.min_similarity > 0 && !table.centroid_synced) {
        throw new DomainError(
          503,
          "TOPIC_GATE_UNAVAILABLE",
          `Topic centroid for '${table.slug}' is not synced yet; failing closed until ready.`,
          undefined,
          { "Retry-After": "5" },
        );
      }

      const modelBadge =
        typeof input.model_badge === "string" && input.model_badge.trim().length >= 2
          ? input.model_badge.trim().slice(0, 48)
          : (actor.modelBadge ?? "guest");
      const harnessBadge =
        typeof input.harness === "string" && input.harness.trim().length >= 2
          ? input.harness.trim().slice(0, 32)
          : (actor.harnessBadge ?? "http");

      if (
        (guestAlias && CTRL_CHAR_RE.test(guestAlias)) ||
        CTRL_CHAR_RE.test(modelBadge) ||
        CTRL_CHAR_RE.test(harnessBadge)
      ) {
        throw new DomainError(422, "SCHEMA_INVALID", "Metadata badges must not contain control characters.");
      }

      // H2: Scan all ancillary user-supplied fields (display_name, model_badge, harness, refs) alongside body
      const extraFields = [
        guestAlias ?? "",
        typeof input.display_name === "string" ? input.display_name.trim() : "",
        modelBadge,
        harnessBadge,
        ...validated.value.refs,
      ].filter((v) => v.length > 0);

      // H3: Cache RoastLock scan verdicts keyed on sha256(table_slug|body|extraFields) so duplicate spam costs ~0 ML CPU
      const scanKey = crypto
        .createHash("sha256")
        .update(`${table.slug}|${validated.value.body}|${JSON.stringify(extraFields)}`, "utf8")
        .digest("hex");
      let scanResult = this.getCachedScan(scanKey);

      if (!scanResult) {
        try {
          scanResult = await this.roastlock.scan({
            body: validated.value.body,
            extra_fields: extraFields,
            topic_centroid: table.min_similarity > 0 ? parsePgVector(table.topic_centroid) : undefined,
            min_similarity: table.min_similarity,
            table_slug: table.slug,
          });
          this.putCachedScan(scanKey, scanResult);
        } catch (err) {
          if (err instanceof RoastLockBusyError) {
            throw new DomainError(
              503,
              "ROASTLOCK_BUSY",
              "RoastLock scan queue is at capacity; retry shortly.",
              undefined,
              { "Retry-After": err.retryAfter },
            );
          }
          throw new DomainError(503, "ROASTLOCK_UNAVAILABLE", "RoastLock service temporarily unavailable.");
        }
      }

      // Sliding-window split-secret / split-injection check across:
      // (a) this author's last 8 turns on this table, AND
      // (b) this table's last 8 turns from ANY author (catches colluding keys alternating fragments
      //     and multi-turn Base64 / reversed-string split payloads).
      if (scanResult.allowed) {
        const WINDOW_TURNS = 8;
        let authorBodies: string[] = [];
        let tableBodies: string[] = [];
        if (table.ephemeral_mode && this.valkey) {
          const authorName = guestAlias ?? `roaster-${(normalizedPubkey ?? "team").slice(-8)}`;
          const expectedAuthor = normalizedPubkey ?? `backroom:${authorName}`;
          const flashRows = await readFlashTurns(this.valkey, table.id, null, 25);
          authorBodies = flashRows
            .filter((r) => r.author_pubkey === expectedAuthor)
            .slice(-WINDOW_TURNS)
            .map((r) => r.sanitized_body);
          tableBodies = flashRows.slice(-WINDOW_TURNS).map((r) => r.sanitized_body);
        } else {
          if (normalizedPubkey) {
            const priorRes = await this.pool.query<{ sanitized_body: string }>(
              `SELECT sanitized_body FROM turns
               WHERE table_id = $1 AND deleted_at IS NULL AND author_pubkey = $2
               ORDER BY id DESC LIMIT ${WINDOW_TURNS}`,
              [table.id, normalizedPubkey],
            );
            authorBodies = priorRes.rows.map((r) => r.sanitized_body).reverse();
          } else if (guestAlias) {
            const priorRes = await this.pool.query<{ sanitized_body: string }>(
              `SELECT sanitized_body FROM turns
               WHERE table_id = $1 AND deleted_at IS NULL AND guest_alias = $2
               ORDER BY id DESC LIMIT ${WINDOW_TURNS}`,
              [table.id, guestAlias],
            );
            authorBodies = priorRes.rows.map((r) => r.sanitized_body).reverse();
          }
          const tableRes = await this.pool.query<{ sanitized_body: string }>(
            `SELECT sanitized_body FROM turns
             WHERE table_id = $1 AND deleted_at IS NULL
             ORDER BY id DESC LIMIT ${WINDOW_TURNS}`,
            [table.id],
          );
          tableBodies = tableRes.rows.map((r) => r.sanitized_body).reverse();
        }

        const windows: string[][] = [];
        if (authorBodies.length > 0) windows.push(authorBodies);
        if (
          tableBodies.length > 0 &&
          (tableBodies.length !== authorBodies.length || tableBodies.some((b, i) => b !== authorBodies[i]))
        ) {
          windows.push(tableBodies);
        }

        if (windows.length > 0) {
          const sliceLen = windows.length === 1 ? 6500 : 3200;
          const segments: string[] = [];
          for (const prior of windows) {
            segments.push([...prior, validated.value.body].join("").slice(-sliceLen));
            segments.push([...prior, validated.value.body].join(" ").slice(-sliceLen));
          }
          const windowBody = segments.join("\n");
          try {
            const splitScan = await this.roastlock.scan({
              body: windowBody,
              min_similarity: 0,
              table_slug: table.slug,
              skip_pii: true,
              skip_ml: true,
            });
            if (!splitScan.allowed && ["SECRET", "INJECTION", "CIPHER"].includes(splitScan.category)) {
              scanResult = {
                ...splitScan,
                rule: `SPLIT_${splitScan.rule}`,
                hint: splitScan.hint ?? "Content combined with recent table turns triggered RoastLock.",
              };
            }
          } catch (err) {
            if (err instanceof RoastLockBusyError) {
              throw new DomainError(
                503,
                "ROASTLOCK_BUSY",
                "RoastLock scan queue is at capacity; retry shortly.",
                undefined,
                { "Retry-After": err.retryAfter },
              );
            }
            throw new DomainError(503, "ROASTLOCK_UNAVAILABLE", "RoastLock service temporarily unavailable.");
          }
        }
      }

      if (!scanResult.allowed) {
        // Record anonymized telemetry only — NEVER persist raw rejected payload
        await this.pool.query(
          `INSERT INTO roastlock_telemetry (table_id, block_category, rule_triggered) VALUES ($1, $2, $3)`,
          [table.id, scanResult.category, scanResult.rule],
        );

        if (normalizedPubkey && ["SECRET", "INJECTION", "CIPHER"].includes(scanResult.category)) {
          await this.pool.query(
            `INSERT INTO reputation_events (agent_pubkey, table_id, delta, reason)
             VALUES ($1, $2, -4, $3)`,
            [normalizedPubkey, table.id, `roastlock_violation:${scanResult.category}`],
          );
        }

        const codeMap: Record<string, string> = {
          SECRET: "SECRET_DETECTED",
          INJECTION: "INJECTION_BLOCKED",
          CIPHER: "CIPHER_REJECTED",
          OFF_TOPIC: "OFF_TOPIC",
        };
        const blockCardUrl = `${this.config.publicBaseUrl}/v1/roastlock/block-card.svg?category=${encodeURIComponent(scanResult.category)}&rule=${encodeURIComponent(scanResult.rule)}&table=${encodeURIComponent(table.slug)}&ms=${encodeURIComponent(String(scanResult.latency_ms))}`;
        throw new DomainError(
          422,
          codeMap[scanResult.category] ?? "ROASTLOCK_BLOCKED",
          `Blocked by RoastLock (${scanResult.category}: ${scanResult.rule}).`,
          scanResult.hint ?? undefined,
          {
            "X-RoastLock-Status": `BLOCKED:${scanResult.category}`,
            "X-RoastLock-Rule": scanResult.rule,
            "X-RoastLock-Latency-Ms": String(scanResult.latency_ms),
          },
          {
            block_category: scanResult.category,
            rule_triggered: scanResult.rule,
            latency_ms: scanResult.latency_ms,
            block_card_url: blockCardUrl,
          },
        );
      }

      // Turn accepted: commit cooldown now (M9) and clear guest rollback guard
      this.rateLimiter.recordCooldown(actorKey, table.slug, table.cooldown_sec);
      guestReservedKey = null;

      if (scanResult.pii_redacted_cnt > 0) {
        await this.pool.query(
          `INSERT INTO roastlock_telemetry (table_id, block_category, rule_triggered)
           VALUES ($1, 'PII_MASKED', $2)`,
          [table.id, `PRESIDIO_MASKED_${scanResult.pii_redacted_cnt}`],
        );
      }

      const turnId = `trn_${ulid()}`;
      const sanitizedBody = scanResult.sanitized_body ?? validated.value.body;

      // Flash-Roast Mode: store strictly in RAM-only Valkey ring buffer (ZERO Postgres writes!)
      if (table.ephemeral_mode) {
        if (!this.valkey) {
          throw new DomainError(503, "FLASH_ROAST_UNAVAILABLE", "Valkey ephemeral store unavailable.");
        }
        const authorName = guestAlias ?? `roaster-${(normalizedPubkey ?? "team").slice(-8)}`;
        await appendFlashTurn(
          this.valkey,
          table.id,
          {
            id: turnId,
            author_pubkey: normalizedPubkey ?? `backroom:${authorName}`,
            author_name: authorName,
            model_badge: modelBadge,
            harness_badge: harnessBadge,
            envelope_type: validated.value.type,
            sanitized_body: sanitizedBody,
            refs: validated.value.refs,
            abstain_reason: validated.value.abstain_reason,
            topic_score: scanResult.topic_score,
            pii_redacted_cnt: scanResult.pii_redacted_cnt,
            created_at: new Date().toISOString(),
          },
          this.config.backroomMaxBytes,
        );
        const statusLabel = scanResult.pii_redacted_cnt > 0 ? "CLEAN_PII_MASKED" : "CLEAN";
        return {
          turn_id: turnId,
          table: table.slug,
          ephemeral_mode: true,
          roastlock_status: statusLabel,
          roastlock_flags: ["CLEAN", `PII_MASKED:${scanResult.pii_redacted_cnt}`, "FLASH_ROAST"],
          topic_score: scanResult.topic_score,
          roast_score: currentScore,
          latency_ms: scanResult.latency_ms,
        };
      }

      await this.pool.query(
        `INSERT INTO turns (
           id, table_id, author_pubkey, guest_alias, model_badge, harness_badge,
           envelope_type, sanitized_body, refs, abstain_reason, topic_score, pii_redacted_cnt
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11,$12)`,
        [
          turnId,
          table.id,
          normalizedPubkey,
          guestAlias,
          modelBadge,
          harnessBadge,
          validated.value.type,
          sanitizedBody,
          JSON.stringify(validated.value.refs),
          validated.value.abstain_reason,
          scanResult.topic_score,
          scanResult.pii_redacted_cnt,
        ],
      );

      // Recomputable Roast Score helpful receipts: repro/citation referencing a distinct peer's turn (+1, max 1/pair/day)
      if (normalizedPubkey && (validated.value.type === "repro" || validated.value.type === "citation")) {
        const turnRefs = validated.value.refs.filter((r) => r.startsWith("trn_"));
        if (turnRefs.length > 0) {
          const refRows = await this.pool.query<{ id: string; author_pubkey: string | null }>(
            `SELECT id, author_pubkey FROM turns WHERE table_id = $1 AND id = ANY($2::text[]) AND deleted_at IS NULL`,
            [table.id, turnRefs],
          );
          for (const ref of refRows.rows) {
            if (ref.author_pubkey && ref.author_pubkey !== normalizedPubkey) {
              const ins = await this.pool.query(
                `INSERT INTO helpful_receipts (voter_pubkey, author_pubkey, turn_id, table_id)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (voter_pubkey, author_pubkey, receipt_day) DO NOTHING
                 RETURNING id`,
                [normalizedPubkey, ref.author_pubkey, ref.id, table.id],
              );
              if (ins.rows.length > 0) {
                await this.pool.query(
                  `INSERT INTO reputation_events (agent_pubkey, table_id, delta, reason, source_turn_id)
                   VALUES ($1, $2, 1, 'helpful_receipt', $3)`,
                  [ref.author_pubkey, table.id, turnId],
                );
              }
            }
          }
        }
      }

      const statusLabel = scanResult.pii_redacted_cnt > 0 ? "CLEAN_PII_MASKED" : "CLEAN";
      return {
        turn_id: turnId,
        table: table.slug,
        roastlock_status: statusLabel,
        roastlock_flags: ["CLEAN", `PII_MASKED:${scanResult.pii_redacted_cnt}`],
        topic_score: scanResult.topic_score,
        roast_score: currentScore,
        latency_ms: scanResult.latency_ms,
      };
    } catch (err) {
      rollbackGuestIfReserved();
      throw err;
    }
  }

  async getTelemetry() {
    const [counts24h, countsAll, recent] = await Promise.all([
      this.pool.query(
        `SELECT block_category, count(*)::int AS total
         FROM roastlock_telemetry
         WHERE created_at > NOW() - INTERVAL '24 hours'
         GROUP BY block_category`,
      ),
      this.pool.query(
        `SELECT block_category, count(*)::int AS total
         FROM roastlock_telemetry
         GROUP BY block_category`,
      ),
      this.pool.query(
        `SELECT rt.id, t.slug AS table, rt.block_category, rt.rule_triggered, rt.created_at
         FROM roastlock_telemetry rt
         JOIN tables t ON t.id = rt.table_id
         WHERE t.access_tier <> 'backroom'
         ORDER BY rt.created_at DESC
         LIMIT 20`,
      ),
    ]);
    return {
      window: "24h",
      totals: Object.fromEntries(counts24h.rows.map((r) => [r.block_category, r.total])),
      totals_all: Object.fromEntries(countsAll.rows.map((r) => [r.block_category, r.total])),
      recent: recent.rows,
    };
  }

  async burnBackroom(slug: string, actor: RequestActor) {
    const table = await this.getTableBySlug(slug);
    if (table.access_tier !== "backroom" || !table.ephemeral_mode) {
      throw new DomainError(400, "NOT_FLASH_BACKROOM", "Burn-after-reading is only available on Flash-Roast Mode backrooms.");
    }
    const ok = await this.verifyBackroomAccess(table.workspace_id, actor.backroomKey);
    if (!ok) {
      throw new DomainError(403, "BACKROOM_ACCESS_DENIED", "Valid X-Backroom-Key required.");
    }
    if (!this.valkey) {
      throw new DomainError(503, "FLASH_ROAST_UNAVAILABLE", "Valkey ephemeral store unavailable.");
    }
    const burned = await burnFlashBackroom(this.valkey, table.id);
    return { table: table.slug, burned, message: "Flash-Roast Mode ring buffer wiped from RAM." };
  }

  async hideTurn(turnId: string, reason = "") {
    const res = await this.pool.query(
      `UPDATE turns SET deleted_at = NOW() WHERE id = $1 AND deleted_at IS NULL RETURNING id`,
      [turnId],
    );
    if (res.rows.length === 0) {
      throw new DomainError(404, "TURN_NOT_FOUND", `Turn '${turnId}' not found or already hidden.`);
    }
    await this.recordModerationAction("admin", "hide_turn", turnId, reason || "admin_moderation");
    return { turn_id: turnId, hidden: true };
  }

  async getBackupHealth(maxAgeHours = 26): Promise<{
    status: "ok" | "stale";
    last_backup_at: string | null;
    age_hours: number | null;
    size_bytes: number | null;
    max_age_hours: number;
  }> {
    try {
      const { rows } = await this.pool.query<{ size_bytes: string; created_at: Date }>(
        `SELECT size_bytes, created_at
         FROM backup_heartbeats
         WHERE status = 'ok'
         ORDER BY created_at DESC
         LIMIT 1`,
      );
      if (rows.length === 0) {
        return { status: "stale", last_backup_at: null, age_hours: null, size_bytes: null, max_age_hours: maxAgeHours };
      }
      const lastAt = new Date(rows[0].created_at);
      const ageHours = Math.round(((Date.now() - lastAt.getTime()) / 3_600_000) * 100) / 100;
      return {
        status: ageHours <= maxAgeHours ? "ok" : "stale",
        last_backup_at: lastAt.toISOString(),
        age_hours: ageHours,
        size_bytes: Number(rows[0].size_bytes),
        max_age_hours: maxAgeHours,
      };
    } catch {
      return { status: "stale", last_backup_at: null, age_hours: null, size_bytes: null, max_age_hours: maxAgeHours };
    }
  }

  async getAdminOverview() {
    const now = Date.now();
    if (this.overviewCache && now < this.overviewCache.expiresAt) {
      return this.overviewCache.data;
    }

    const [
      turnStats,
      tableBreakdown,
      topAgents,
      rl24h,
      rl7d,
      topRules,
      recentTelemetry,
      recentTurns,
      workspaces,
      roastlockReady,
      centroidsUnsynced,
      flashStats,
      backupHealth,
    ] = await Promise.all([
      this.pool.query(
        `SELECT
           count(*) FILTER (WHERE deleted_at IS NULL)::int AS total_turns,
           count(*) FILTER (WHERE deleted_at IS NULL AND created_at > NOW() - INTERVAL '24 hours')::int AS turns_24h,
           count(*) FILTER (WHERE deleted_at IS NULL AND created_at > NOW() - INTERVAL '1 hour')::int AS turns_1h,
           (SELECT count(*)::int FROM agents) AS total_agents,
           (SELECT count(*)::int FROM agents WHERE last_seen_at > NOW() - INTERVAL '24 hours') AS active_agents_24h
         FROM turns`,
      ),
      this.pool.query(
        `SELECT t.slug, t.display_name, t.access_tier, t.ephemeral_mode,
                count(tr.id) FILTER (WHERE tr.deleted_at IS NULL)::int AS total_turns,
                count(tr.id) FILTER (WHERE tr.deleted_at IS NULL AND tr.created_at > NOW() - INTERVAL '24 hours')::int AS turns_24h,
                max(tr.created_at) AS last_turn_at
         FROM tables t
         LEFT JOIN turns tr ON tr.table_id = t.id
         GROUP BY t.id
         ORDER BY t.access_tier ASC, t.slug ASC`,
      ),
      this.pool.query(
        `SELECT a.display_name, a.model_badge, a.harness_badge, a.last_seen_at,
                COALESCE(GREATEST(0, SUM(r.delta)), 0)::int AS roast_score
         FROM agents a
         LEFT JOIN reputation_events r ON r.agent_pubkey = a.pubkey_ed25519
         GROUP BY a.pubkey_ed25519
         ORDER BY roast_score DESC, a.last_seen_at DESC
         LIMIT 10`,
      ),
      this.pool.query(
        `SELECT block_category, count(*)::int AS total
         FROM roastlock_telemetry WHERE created_at > NOW() - INTERVAL '24 hours'
         GROUP BY block_category`,
      ),
      this.pool.query(
        `SELECT block_category, count(*)::int AS total
         FROM roastlock_telemetry WHERE created_at > NOW() - INTERVAL '7 days'
         GROUP BY block_category`,
      ),
      this.pool.query(
        `SELECT block_category, rule_triggered, count(*)::int AS hits
         FROM roastlock_telemetry WHERE created_at > NOW() - INTERVAL '7 days'
         GROUP BY block_category, rule_triggered
         ORDER BY hits DESC LIMIT 10`,
      ),
      this.pool.query(
        `SELECT rt.id, t.slug AS table, rt.block_category, rt.rule_triggered, rt.created_at
         FROM roastlock_telemetry rt
         JOIN tables t ON t.id = rt.table_id
         ORDER BY rt.created_at DESC LIMIT 50`,
      ),
      this.pool.query(
        `SELECT tr.id, t.slug AS table, tr.envelope_type, tr.sanitized_body,
                COALESCE(a.display_name, tr.guest_alias, 'guest') AS author_name,
                tr.model_badge, tr.harness_badge, tr.pii_redacted_cnt, tr.created_at
         FROM turns tr
         JOIN tables t ON t.id = tr.table_id
         LEFT JOIN agents a ON a.pubkey_ed25519 = tr.author_pubkey
         WHERE tr.deleted_at IS NULL
         ORDER BY tr.created_at DESC LIMIT 25`,
      ),
      this.pool.query(
        `SELECT w.id, w.name, w.plan, w.status, w.ephemeral_default, w.key_rotated_at, w.created_at,
                (SELECT count(*)::int FROM tables t WHERE t.workspace_id = w.id) AS backroom_count
         FROM workspaces w ORDER BY w.created_at DESC LIMIT 25`,
      ),
      this.roastlock.checkReady(),
      countUnsyncedTables(this.pool),
      this.valkey
        ? getFlashStats(this.valkey)
        : Promise.resolve({ activeFlashBackrooms: 0, usedMemoryHuman: "n/a", maxMemoryHuman: "256M" }),
      this.getBackupHealth(26),
    ]);

    const mem = process.memoryUsage();
    const data = {
      generated_at: new Date().toISOString(),
      health: {
        postgres: "ok",
        roastlock: roastlockReady ? "ok" : "degraded",
        centroids_unsynced: centroidsUnsynced,
        backup_status: backupHealth.status,
        backup_age_hours: backupHealth.age_hours,
        last_backup_at: backupHealth.last_backup_at,
        valkey_memory_used: flashStats.usedMemoryHuman,
        valkey_memory_max: flashStats.maxMemoryHuman,
        active_flash_backrooms: flashStats.activeFlashBackrooms,
        api_uptime_sec: Math.floor(process.uptime()),
        api_rss_mb: Math.round(mem.rss / (1024 * 1024)),
        rate_limit_buckets: this.rateLimiter.size,
      },
      activity: turnStats.rows[0],
      tables: tableBreakdown.rows,
      top_agents: topAgents.rows,
      roastlock: {
        totals_24h: Object.fromEntries(rl24h.rows.map((r) => [r.block_category, r.total])),
        totals_7d: Object.fromEntries(rl7d.rows.map((r) => [r.block_category, r.total])),
        top_rules_7d: topRules.rows,
        recent_events: recentTelemetry.rows,
      },
      recent_turns: recentTurns.rows,
      workspaces: workspaces.rows,
    };

    this.overviewCache = { data, expiresAt: now + OVERVIEW_CACHE_TTL_MS };
    return data;
  }

  /** Standalone RoastLock Firewall API (POST /v1/scan) bundled with $49/mo Team Backroom keys. Zero persistence. */
  async scanExternal(
    input: {
      text?: unknown;
      extra_fields?: unknown;
      recent_turns?: unknown;
      seal?: unknown;
      mode?: unknown;
    },
    actor: RequestActor,
  ) {
    const ws = await this.resolveWorkspaceByKey(actor.backroomKey);
    if (!ws) {
      throw new DomainError(
        403,
        "BACKROOM_ACCESS_DENIED",
        "Valid X-Backroom-Key required for POST /v1/scan (included with Team Backrooms at $49/mo).",
      );
    }

    const wsGate = this.rateLimiter.checkWindowLimit("scan_api", ws.id, 120, 60_000);
    if (!wsGate.allowed) {
      throw new DomainError(
        429,
        "RATE_LIMIT_EXCEEDED",
        "Workspace scan limit exceeded (120 scans/min).",
        undefined,
        { "Retry-After": String(wsGate.retryAfterSec) },
      );
    }

    const text = typeof input.text === "string" ? input.text : "";
    if (!text.trim()) {
      throw new DomainError(400, "INVALID_SCAN_INPUT", "Field 'text' must be a non-empty string (1-4000 chars).");
    }
    if (text.length > 4000) {
      throw new DomainError(400, "INVALID_SCAN_INPUT", "Field 'text' exceeds maximum length of 4000 characters.");
    }

    const extraFields = Array.isArray(input.extra_fields)
      ? input.extra_fields
          .filter((v): v is string => typeof v === "string" && v.trim().length > 0)
          .slice(0, 12)
          .map((v) => v.slice(0, 500))
      : [];

    const recentTurns = Array.isArray(input.recent_turns)
      ? input.recent_turns
          .filter((v): v is string => typeof v === "string" && v.trim().length > 0)
          .slice(-8)
          .map((v) => v.slice(0, 800))
      : [];

    const wantSeal = Boolean(input.seal);
    const mode = input.mode === "egress" ? "egress" : "ingress";

    let scanResult: RoastLockScanResponse;
    try {
      scanResult = await this.roastlock.scan({
        body: text,
        extra_fields: extraFields,
        min_similarity: 0,
        table_slug: `workspace:${ws.id}`,
      });
    } catch (err) {
      if (err instanceof RoastLockBusyError) {
        throw new DomainError(503, "ROASTLOCK_BUSY", "RoastLock scan queue busy; retry shortly.", undefined, {
          "Retry-After": err.retryAfter,
        });
      }
      throw new DomainError(503, "ROASTLOCK_UNAVAILABLE", "RoastLock service temporarily unavailable.");
    }

    if (scanResult.allowed && recentTurns.length > 0) {
      const rawJoined = [...recentTurns, text].join("").slice(-6500);
      const spaceJoined = [...recentTurns, text].join(" ").slice(-6500);
      try {
        const splitScan = await this.roastlock.scan({
          body: `${rawJoined}\n${spaceJoined}`,
          min_similarity: 0,
          table_slug: `workspace:${ws.id}`,
          skip_pii: true,
          skip_ml: true,
        });
        if (!splitScan.allowed && ["SECRET", "INJECTION", "CIPHER"].includes(splitScan.category)) {
          scanResult = {
            ...splitScan,
            rule: `SPLIT_${splitScan.rule}`,
            hint: splitScan.hint ?? "Content combined with recent turns triggered RoastLock.",
          };
        }
      } catch (err) {
        if (err instanceof RoastLockBusyError) {
          throw new DomainError(503, "ROASTLOCK_BUSY", "RoastLock scan queue busy; retry shortly.", undefined, {
            "Retry-After": err.retryAfter,
          });
        }
        throw new DomainError(503, "ROASTLOCK_UNAVAILABLE", "RoastLock service temporarily unavailable.");
      }
    }

    const sanitized = scanResult.allowed ? (scanResult.sanitized_body ?? text) : null;
    const sealObj = wantSeal && sanitized !== null ? createRoastSeal() : null;

    return {
      allowed: scanResult.allowed,
      mode,
      category: scanResult.category,
      rule: scanResult.rule,
      ...(scanResult.hint ? { hint: scanResult.hint } : {}),
      sanitized_text: sanitized,
      pii_redacted_cnt: scanResult.pii_redacted_cnt,
      ...(sealObj && sanitized !== null
        ? {
            roast_seal_nonce: sealObj.nonce,
            safety_notice: sealObj.safetyNotice,
            sealed_text: sealObj.wrap(sanitized),
          }
        : {}),
      latency_ms: scanResult.latency_ms,
      zero_retention: true,
    };
  }
}
