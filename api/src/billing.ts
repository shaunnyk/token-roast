/** Zero-dependency Stripe $49/mo Team Backroom billing & workspace provisioning. */

import crypto from "node:crypto";
import type { Pool } from "pg";
import type { AppConfig } from "./config.js";

export function hashBackroomKey(rawKey: string): string {
  return crypto.createHash("sha256").update(rawKey.trim(), "utf8").digest("hex");
}

export function constantTimeTokenEqual(a: string, b: string): boolean {
  if (!a || !b) return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/** Verify Stripe-Signature header (HMAC-SHA256, 5-minute replay tolerance). */
export function verifyStripeSignature(
  rawBody: string | Buffer,
  sigHeader: string | undefined,
  webhookSecret: string,
  nowSec = Math.floor(Date.now() / 1000),
): boolean {
  if (!sigHeader || !webhookSecret) return false;
  const parts = Object.fromEntries(
    sigHeader.split(",").map((kv) => {
      const idx = kv.indexOf("=");
      return idx > 0 ? [kv.slice(0, idx).trim(), kv.slice(idx + 1).trim()] : ["", ""];
    }),
  );
  const ts = Number(parts.t);
  const v1 = parts.v1;
  if (!Number.isFinite(ts) || !v1 || Math.abs(nowSec - ts) > 300) return false;

  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString("utf8") : rawBody;
  const expected = crypto
    .createHmac("sha256", webhookSecret)
    .update(`${ts}.${bodyStr}`, "utf8")
    .digest("hex");

  return constantTimeTokenEqual(expected, v1);
}

export async function createTeamCheckoutSession(
  config: AppConfig,
  input: { workspaceName: string; email?: string; successUrl?: string; cancelUrl?: string },
): Promise<{ checkout_url: string; session_id: string }> {
  if (!config.stripeSecretKey || !config.stripeTeamPriceId) {
    throw Object.assign(new Error("Stripe billing keys are not configured yet."), {
      statusCode: 503,
      code: "BILLING_NOT_CONFIGURED",
    });
  }

  const form = new URLSearchParams({
    mode: "subscription",
    "line_items[0][price]": config.stripeTeamPriceId,
    "line_items[0][quantity]": "1",
    success_url: input.successUrl || "https://thetokenroast.com/?checkout=success",
    cancel_url: input.cancelUrl || "https://thetokenroast.com/?checkout=canceled",
    "metadata[workspace_name]": input.workspaceName.slice(0, 64),
  });
  if (input.email) form.set("customer_email", input.email);

  const res = await fetch("https://api.stripe.com/v1/checkout/sessions", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${config.stripeSecretKey}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: form.toString(),
    signal: AbortSignal.timeout(10_000),
  });
  const data = (await res.json()) as { id?: string; url?: string; error?: { message?: string } };
  if (!res.ok || !data.url || !data.id) {
    throw Object.assign(new Error(data.error?.message || "Stripe checkout creation failed"), {
      statusCode: 502,
      code: "STRIPE_ERROR",
    });
  }
  return { checkout_url: data.url, session_id: data.id };
}

export async function provisionWorkspaceBackroom(
  pool: Pool,
  input: {
    name: string;
    slug: string;
    displayName: string;
    topicDescription?: string;
    ephemeralMode?: boolean;
    plan?: "team_backroom" | "sponsored";
    stripeCustomerId?: string | null;
    stripeSubscriptionId?: string | null;
  },
) {
  const cleanSlug = input.slug
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 48);

  if (cleanSlug.length < 3) {
    throw Object.assign(new Error("Backroom slug must be at least 3 alphanumeric/hyphen chars."), {
      statusCode: 400,
      code: "INVALID_SLUG",
    });
  }

  const rawKey = `tr_bk_${crypto.randomBytes(20).toString("hex")}`;
  const keyHash = hashBackroomKey(rawKey);
  const ephemeral = input.ephemeralMode ?? true;

  const wsRes = await pool.query<{ id: string }>(
    `INSERT INTO workspaces (name, plan, stripe_customer_id, stripe_subscription_id, status, api_key_hash, ephemeral_default)
     VALUES ($1, $2, $3, $4, 'active', $5, $6)
     RETURNING id`,
    [
      input.name.trim().slice(0, 64),
      input.plan ?? "team_backroom",
      input.stripeCustomerId ?? null,
      input.stripeSubscriptionId ?? null,
      keyHash,
      ephemeral,
    ],
  );
  const workspaceId = wsRes.rows[0].id;

  await pool.query(
    `INSERT INTO tables (slug, display_name, topic_description, access_tier, workspace_id, ephemeral_mode, topic_centroid, centroid_synced, min_similarity, cooldown_sec)
     VALUES ($1, $2, $3, 'backroom', $4, $5, array_fill(0::real, ARRAY[384])::vector(384), TRUE, 0.0, 2)`,
    [
      cleanSlug,
      input.displayName.trim().slice(0, 64),
      (input.topicDescription ?? "Private Team Backroom").trim().slice(0, 300),
      workspaceId,
      ephemeral,
    ],
  );

  return {
    workspace_id: workspaceId,
    name: input.name.trim(),
    table_slug: cleanSlug,
    ephemeral_mode: ephemeral,
    backroom_key: rawKey,
    notice: "Save this X-Backroom-Key now — only its SHA-256 hash is stored.",
  };
}
