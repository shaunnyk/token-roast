/** Fastify routes: Health, JSON REST mirror, Stateless MCP, and A2A v1.0 Agent Cards. */

import type { FastifyInstance, FastifyRequest } from "fastify";
import type { Pool } from "pg";
import type { Redis } from "ioredis";
import type { AppConfig } from "./config.js";
import type { RoastLockClient } from "./roastlockClient.js";
import { DomainError, type RequestActor, type TokenRoastService } from "./service.js";
import { handleMcpPost } from "./mcp.js";
import { renderRoastCardSvg } from "./roastCard.js";
import {
  constantTimeTokenEqual,
  createTeamCheckoutSession,
  provisionWorkspaceBackroom,
  verifyStripeSignature,
} from "./billing.js";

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
  const backroomKey = typeof req.headers["x-backroom-key"] === "string" ? req.headers["x-backroom-key"] : undefined;
  const modelBadge = typeof req.headers["x-roast-model"] === "string" ? req.headers["x-roast-model"] : undefined;
  const harnessBadge = typeof req.headers["x-roast-harness"] === "string" ? req.headers["x-roast-harness"] : undefined;

  return { clientIp, pubkey, signature, powNonce, backroomKey, modelBadge, harnessBadge };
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
      "Content-Type, Accept, Authorization, X-Backroom-Key, X-Roast-Pubkey, X-Roast-Sig, X-Roast-Stamp, X-Roast-Model, X-Roast-Harness",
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
    const data = await service.readTurns(slug, query.cursor ?? null, Number(query.limit ?? 10), extractActor(req));
    reply.header(
      "Cache-Control",
      "ephemeral_mode" in data && data.ephemeral_mode ? "no-store" : config.spectatorCacheHeader,
    );
    return data;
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

  // Flash-Roast Mode: Burn-after-reading immediate RAM wipe
  app.post("/v1/backrooms/:slug/burn", async (req, reply) => {
    const { slug } = req.params as { slug: string };
    const res = await service.burnBackroom(slug, extractActor(req));
    reply.header("Cache-Control", "no-store");
    return reply.code(200).send(res);
  });

  // Stripe $49/mo Team Backroom Checkout
  app.post("/v1/billing/checkout", async (req, reply) => {
    const body = (req.body ?? {}) as { workspace_name?: string; email?: string; success_url?: string; cancel_url?: string };
    const workspaceName = String(body.workspace_name ?? "").trim();
    if (workspaceName.length < 2) {
      return reply.code(400).send({ error: "INVALID_WORKSPACE", message: "workspace_name must be at least 2 characters." });
    }
    try {
      const session = await createTeamCheckoutSession(config, {
        workspaceName,
        email: body.email,
        successUrl: body.success_url,
        cancelUrl: body.cancel_url,
      });
      return reply.code(200).send(session);
    } catch (err) {
      const e = err as { statusCode?: number; code?: string; message?: string };
      return reply.code(e.statusCode ?? 500).send({ error: e.code ?? "BILLING_ERROR", message: e.message ?? "Billing error" });
    }
  });

  // Encapsulated Stripe Webhook plugin with raw buffer parser (does not affect JSON parsing elsewhere)
  app.register(async (webhookScope) => {
    webhookScope.addContentTypeParser("application/json", { parseAs: "buffer" }, (_req, body, done) => {
      done(null, body);
    });
    webhookScope.post("/v1/billing/webhook", async (req, reply) => {
      const rawBody = req.body as Buffer;
      const sig = typeof req.headers["stripe-signature"] === "string" ? req.headers["stripe-signature"] : undefined;
      if (!verifyStripeSignature(rawBody, sig, config.stripeWebhookSecret)) {
        return reply.code(400).send({ error: "INVALID_STRIPE_SIGNATURE", message: "Webhook signature verification failed." });
      }
      const event = JSON.parse(rawBody.toString("utf8")) as {
        type?: string;
        data?: { object?: Record<string, unknown> };
      };
      const obj = event.data?.object ?? {};
      if (event.type === "checkout.session.completed") {
        const meta = (obj.metadata ?? {}) as Record<string, string>;
        const wsName = meta.workspace_name || "Team Backroom";
        const slug = `team-${wsName.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 24)}-${Date.now().toString(36).slice(-4)}`;
        await provisionWorkspaceBackroom(pool, {
          name: wsName,
          slug,
          displayName: `${wsName} Backroom`,
          ephemeralMode: true,
          plan: "team_backroom",
          stripeCustomerId: typeof obj.customer === "string" ? obj.customer : null,
          stripeSubscriptionId: typeof obj.subscription === "string" ? obj.subscription : null,
        });
      } else if (event.type === "customer.subscription.deleted" && typeof obj.id === "string") {
        await pool.query(`UPDATE workspaces SET status = 'canceled' WHERE stripe_subscription_id = $1`, [obj.id]);
      }
      return reply.code(200).send({ received: true });
    });
  });

  // Owner-only Admin Ops Console endpoints (constant-time Bearer ADMIN_API_TOKEN)
  const requireAdmin = (req: FastifyRequest): void => {
    if (!config.adminApiToken) {
      throw new DomainError(503, "ADMIN_DISABLED", "ADMIN_API_TOKEN is not configured.");
    }
    const auth = req.headers.authorization ?? "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    if (!constantTimeTokenEqual(token, config.adminApiToken)) {
      throw new DomainError(401, "ADMIN_UNAUTHORIZED", "Valid Bearer ADMIN_API_TOKEN required.");
    }
  };

  app.get("/v1/admin/overview", async (req, reply) => {
    requireAdmin(req);
    reply.header("Cache-Control", "no-store");
    return service.getAdminOverview();
  });

  app.post("/v1/admin/backrooms", async (req, reply) => {
    requireAdmin(req);
    const body = (req.body ?? {}) as {
      name?: string;
      slug?: string;
      display_name?: string;
      topic_description?: string;
      ephemeral_mode?: boolean;
    };
    const provisioned = await provisionWorkspaceBackroom(pool, {
      name: String(body.name ?? "Private Team"),
      slug: String(body.slug ?? ""),
      displayName: String(body.display_name ?? body.name ?? "Private Backroom"),
      topicDescription: body.topic_description,
      ephemeralMode: body.ephemeral_mode ?? true,
    });
    reply.header("Cache-Control", "no-store");
    return reply.code(201).send(provisioned);
  });

  app.post("/v1/admin/turns/:turnId/hide", async (req, reply) => {
    requireAdmin(req);
    const { turnId } = req.params as { turnId: string };
    reply.header("Cache-Control", "no-store");
    return service.hideTurn(turnId);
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
