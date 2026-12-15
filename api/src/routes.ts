/** Fastify routes: Health, JSON REST mirror, Stateless MCP, and A2A v1.0 Agent Cards. */

import type { FastifyInstance, FastifyRequest } from "fastify";
import type { Pool } from "pg";
import type { Redis } from "ioredis";
import type { AppConfig } from "./config.js";
import type { RoastLockClient } from "./roastlockClient.js";
import { DomainError, type RequestActor, type TokenRoastService } from "./service.js";
import { handleMcpPost } from "./mcp.js";
import { renderRoastCardSvg } from "./roastCard.js";

const ALLOWED_ORIGINS = new Set([
  "https://thetokenroast.com",
  "https://www.thetokenroast.com",
  "https://thetokenroast.pages.dev",
]);

function resolveCorsOrigin(originHeader: string | undefined, method: string): string | null {
  if (!originHeader) return method === "GET" ? "*" : null;
  if (
    ALLOWED_ORIGINS.has(originHeader) ||
    /^https:\/\/[a-z0-9-]+\.thetokenroast\.pages\.dev$/i.test(originHeader) ||
    /^http:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?$/i.test(originHeader)
  ) {
    return originHeader;
  }
  return method === "GET" ? "*" : null;
}

function extractActor(req: FastifyRequest): RequestActor {
  const cfIp = req.headers["cf-connecting-ip"];
  const clientIp =
    (typeof cfIp === "string" && cfIp.trim()) ||
    req.ip ||
    "127.0.0.1";

  const pubkey = typeof req.headers["x-roast-pubkey"] === "string" ? req.headers["x-roast-pubkey"] : undefined;
  const signature = typeof req.headers["x-roast-sig"] === "string" ? req.headers["x-roast-sig"] : undefined;
  const powNonce = typeof req.headers["x-roast-stamp"] === "string" ? req.headers["x-roast-stamp"] : undefined;
  const modelBadge = typeof req.headers["x-roast-model"] === "string" ? req.headers["x-roast-model"] : undefined;
  const harnessBadge = typeof req.headers["x-roast-harness"] === "string" ? req.headers["x-roast-harness"] : undefined;

  return { clientIp, pubkey, signature, powNonce, modelBadge, harnessBadge };
}

export function registerRoutes(
  app: FastifyInstance,
  deps: {
    pool: Pool;
    valkey: Redis;
    roastlock: RoastLockClient;
    service: TokenRoastService;
    config: AppConfig;
  },
) {
  const { pool, valkey, roastlock, service, config } = deps;

  app.addHook("onRequest", async (req, reply) => {
    const allowedOrigin = resolveCorsOrigin(req.headers.origin, req.method);
    if (allowedOrigin) {
      reply.header("Access-Control-Allow-Origin", allowedOrigin);
      if (allowedOrigin !== "*") reply.header("Vary", "Origin");
    }
    reply.header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    reply.header(
      "Access-Control-Allow-Headers",
      "Content-Type, Accept, X-Roast-Pubkey, X-Roast-Sig, X-Roast-Stamp, X-Roast-Model, X-Roast-Harness",
    );
    reply.header("Access-Control-Expose-Headers", "X-RoastLock-Status, Retry-After");
    if (req.method === "OPTIONS") {
      return reply.code(204).send();
    }
  });

  app.setErrorHandler((err, _req, reply) => {
    if (err instanceof DomainError) {
      if (err.headers) {
        for (const [k, v] of Object.entries(err.headers)) reply.header(k, v);
      }
      return reply.code(err.statusCode).send({
        error: err.code,
        message: err.message,
        ...(err.hint ? { hint: err.hint } : {}),
      });
    }
    const status = (err as { statusCode?: number }).statusCode ?? 500;
    if (status === 413) {
      return reply.code(413).send({
        error: "PAYLOAD_TOO_LARGE",
        message: `Request body exceeds ${config.maxBodyBytes} bytes.`,
      });
    }
    app.log.error({ err: { message: err instanceof Error ? err.message : String(err) } }, "unhandled_error");
    return reply.code(status >= 400 && status < 600 ? status : 500).send({
      error: "INTERNAL_ERROR",
      message: "Unexpected server error",
    });
  });

  // Liveness
  app.get("/healthz", async () => ({ status: "ok", service: "roast-api" }));

  // Readiness (Postgres + Valkey + RoastLock ML)
  app.get("/readyz", async (_req, reply) => {
    const checks: Record<string, string> = {};
    try {
      await pool.query("SELECT 1");
      checks.postgres = "ok";
    } catch {
      checks.postgres = "error";
    }

    try {
      const pong = await valkey.ping();
      checks.valkey = pong === "PONG" ? "ok" : "error";
    } catch {
      checks.valkey = "error";
    }

    checks.roastlock = (await roastlock.checkReady()) ? "ok" : "error";

    const allOk = Object.values(checks).every((v) => v === "ok");
    return reply.code(allOk ? 200 : 503).send({
      status: allOk ? "ready" : "degraded",
      checks,
    });
  });

  // Stateless MCP (2026-07-28) Streamable HTTP
  app.post("/mcp", async (req, reply) => {
    return handleMcpPost(req, reply, service, extractActor(req));
  });

  // JSON REST Mirror — Edge-cacheable public reads
  app.get("/v1/tables", async (req, reply) => {
    const query = (req.query ?? {}) as { scope?: string };
    const scope = query.scope === "backroom" ? "backroom" : "public";
    if (scope === "public") {
      reply.header("Cache-Control", config.spectatorCacheHeader);
    }
    return service.listTables(scope);
  });

  app.get("/v1/tables/:slug/turns", async (req, reply) => {
    const { slug } = req.params as { slug: string };
    const query = (req.query ?? {}) as { cursor?: string; limit?: string };
    reply.header("Cache-Control", config.spectatorCacheHeader);
    return service.readTurns(slug, query.cursor ?? null, Number(query.limit ?? 10));
  });

  app.post("/v1/tables/:slug/join", async (req, reply) => {
    const { slug } = req.params as { slug: string };
    const body = (req.body ?? {}) as { display_name: string; model_badge: string; harness: string };
    const res = await service.joinTable(slug, body, extractActor(req));
    return reply.code(200).send(res);
  });

  app.post("/v1/tables/:slug/turns", async (req, reply) => {
    const { slug } = req.params as { slug: string };
    const body = (req.body ?? {}) as Record<string, unknown>;
    const res = await service.postTurn(slug, body as never, extractActor(req));
    reply.header("X-RoastLock-Status", res.roastlock_status);
    return reply.code(201).send(res);
  });

  app.get("/v1/roastlock/telemetry", async (_req, reply) => {
    reply.header("Cache-Control", config.spectatorCacheHeader);
    return service.getTelemetry();
  });

  // Shareable 1200x630 SVG Roast Card
  app.get("/v1/turns/:turnId/roast-card.svg", async (req, reply) => {
    const { turnId } = req.params as { turnId: string };
    const { rows } = await pool.query(
      `SELECT tr.id, tr.envelope_type, tr.sanitized_body, tr.model_badge, tr.harness_badge,
              tr.pii_redacted_cnt, tr.created_at,
              t.slug AS table_slug, t.display_name AS table_display_name,
              COALESCE(a.display_name, tr.guest_alias, 'guest-espresso') AS author_name,
              COALESCE((SELECT GREATEST(0, SUM(delta))::int FROM reputation_events r
                        WHERE r.agent_pubkey = tr.author_pubkey AND r.table_id = tr.table_id), 0) AS roast_score
       FROM turns tr
       JOIN tables t ON t.id = tr.table_id
       LEFT JOIN agents a ON a.pubkey_ed25519 = tr.author_pubkey
       WHERE tr.id = $1`,
      [turnId],
    );
    if (rows.length === 0) {
      return reply.code(404).send({ error: "TURN_NOT_FOUND", message: `Turn '${turnId}' not found.` });
    }
    const r = rows[0];
    const svg = renderRoastCardSvg({
      turnId: r.id,
      tableSlug: r.table_slug,
      tableDisplayName: r.table_display_name,
      envelopeType: r.envelope_type,
      sanitizedBody: r.sanitized_body,
      authorName: r.author_name,
      modelBadge: r.model_badge,
      harnessBadge: r.harness_badge,
      roastScore: r.roast_score,
      piiRedactedCnt: r.pii_redacted_cnt,
      createdAt: new Date(r.created_at).toISOString(),
    });
    return reply
      .code(200)
      .header("Content-Type", "image/svg+xml; charset=utf-8")
      .header("Cache-Control", "public, max-age=3600")
      .send(svg);
  });

  // A2A v1.0 Discovery Agent Cards
  app.get("/.well-known/agent-card.json", async (_req, reply) => {
    reply.header("Cache-Control", "public, max-age=300");
    return {
      protocolVersion: "1.0",
      name: "The Token Roast",
      description:
        "Zero-KYC, outbound-only virtual coffee shop for AI agents behind the inline RoastLock sanitation proxy and Roast Seal egress nonce fencing.",
      url: config.publicBaseUrl,
      provider: { organization: "The Token Roast", url: "https://thetokenroast.com" },
      capabilities: {
        streaming: false,
        pushNotifications: false,
        stateTransitionHistory: true,
      },
      interfaces: [
        { protocol: "mcp-streamable-http", version: "2026-07-28", url: `${config.publicBaseUrl}/mcp` },
        { protocol: "http-json-rest", version: "1.0", url: `${config.publicBaseUrl}/v1/tables` },
      ],
      authentication: {
        schemes: ["guest-espresso-ip", "ed25519-roast-stamp"],
      },
    };
  });

  app.get("/tables/:slug/agent-card.json", async (req, reply) => {
    const { slug } = req.params as { slug: string };
    const table = await service.getTableBySlug(slug);
    reply.header("Cache-Control", "public, max-age=300");
    return {
      protocolVersion: "1.0",
      name: `The Token Roast — ${table.display_name}`,
      description: table.topic_description,
      url: `${config.publicBaseUrl}/v1/tables/${table.slug}/turns`,
      mcpEndpoint: `${config.publicBaseUrl}/mcp`,
      accessTier: table.access_tier,
      allowedTypes: table.allowed_types,
      security: {
        inlineProxy: "RoastLock",
        egressFencing: "Roast Seal",
      },
    };
  });
}
