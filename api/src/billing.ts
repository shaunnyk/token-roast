/** Zero-dependency Stripe $49/mo Team Backroom billing, single-use key claim, & key rotation. */

import crypto from "node:crypto";
import type { Pool, PoolClient } from "pg";
import type { AppConfig } from "./config.js";

export type QueryExecutor = Pick<Pool, "query"> | Pick<PoolClient, "query">;

const ALLOWED_REDIRECT_RE =
  /^https:\/\/(?:www\.)?thetokenroast\.com(?:[/?#]|$)|^https:\/\/(?:[a-z0-9-]+\.)?thetokenroast\.pages\.dev(?:[/?#]|$)/i;

export function assertAllowedRedirectUrl(url?: string): void {
  if (!url) return;
  const trimmed = url.trim();
  if (!ALLOWED_REDIRECT_RE.test(trimmed)) {
    throw Object.assign(new Error("success_url and cancel_url must target thetokenroast.com."), {
      statusCode: 400,
      code: "INVALID_REDIRECT_URL",
    });
  }
}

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

function deriveClaimCipherKey(secret: string): Buffer {
  return crypto.createHash("sha256").update(`tokenroast:claim:v1:${secret}`, "utf8").digest();
}

/** AES-256-GCM encryption for short-lived single-use backroom key claim tokens (C3). */
export function encryptClaimKey(plaintext: string, secret: string): string {
  if (!secret) throw new Error("Backroom claim secret is required.");
  const key = deriveClaimCipherKey(secret);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString("hex")}:${tag.toString("hex")}:${encrypted.toString("hex")}`;
}

export function decryptClaimKey(blob: string, secret: string): string {
  if (!secret) throw new Error("Backroom claim secret is required.");
  const parts = blob.split(":");
  if (parts.length !== 3) throw new Error("Malformed encrypted claim key.");
  const [ivHex, tagHex, ctHex] = parts;
  const key = deriveClaimCipherKey(secret);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivHex, "hex"));
  decipher.setAuthTag(Buffer.from(tagHex, "hex"));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(ctHex, "hex")),
    decipher.final(),
  ]);
  return decrypted.toString("utf8");
}

/** Verify Stripe-Signature header (HMAC-SHA256, 5-minute replay tolerance, multi-v1 rotation support, rejects duplicate t=). */
export function verifyStripeSignature(
  rawBody: string | Buffer,
  sigHeader: string | undefined,
  webhookSecret: string,
  nowSec = Math.floor(Date.now() / 1000),
): boolean {
  if (!sigHeader || !webhookSecret) return false;
  const timestamps: string[] = [];
  const v1Sigs: string[] = [];

  for (const part of sigHeader.split(",")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k === "t") timestamps.push(v);
    else if (k === "v1" && v) v1Sigs.push(v);
  }

  // Reject missing or duplicate timestamps (L3)
  if (timestamps.length !== 1 || v1Sigs.length === 0) return false;
  const ts = Number(timestamps[0]);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > 300) return false;

  const bodyStr = Buffer.isBuffer(rawBody) ? rawBody.toString("utf8") : rawBody;
  const expected = crypto
    .createHmac("sha256", webhookSecret)
    .update(`${ts}.${bodyStr}`, "utf8")
    .digest("hex");

  return v1Sigs.some((sig) => constantTimeTokenEqual(expected, sig));
}

export async function createTeamCheckoutSession(
  config: AppConfig,
  input: { workspaceName: string; email?: string; successUrl?: string; cancelUrl?: string },
): Promise<{ checkout_url: string; session_id: string }> {
  // Gap 3: Always validate redirect URLs before checking Stripe configuration (400 on bad URL)
  assertAllowedRedirectUrl(input.successUrl);
  assertAllowedRedirectUrl(input.cancelUrl);

  if (!config.stripeSecretKey || !config.stripeTeamPriceId) {
    throw Object.assign(new Error("Stripe billing keys are not configured yet."), {
      statusCode: 503,
      code: "BILLING_NOT_CONFIGURED",
    });
  }

  const claimToken = `tr_clm_${crypto.randomBytes(24).toString("hex")}`;
  const claimTokenHash = hashBackroomKey(claimToken);
  const baseSuccess = input.successUrl?.trim() || "https://thetokenroast.com/?checkout=success";
  const sep = baseSuccess.includes("?") ? "&" : "?";
  const successUrl = `${baseSuccess}${sep}claim=${encodeURIComponent(claimToken)}`;

  const form = new URLSearchParams({
    mode: "subscription",
    "line_items[0][price]": config.stripeTeamPriceId,
    "line_items[0][quantity]": "1",
    success_url: successUrl,
    cancel_url: input.cancelUrl?.trim() || "https://thetokenroast.com/?checkout=canceled",
    "metadata[workspace_name]": input.workspaceName.slice(0, 64),
    "metadata[claim_token_hash]": claimTokenHash,
    "metadata[expected_price_id]": config.stripeTeamPriceId,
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
  // H4: Never return claim_token to the checkout session creator; only delivered via Stripe redirect after payment
  return { checkout_url: data.url, session_id: data.id };
}

export async function provisionWorkspaceBackroom(
  pool: QueryExecutor,
  input: {
    name: string;
    slug: string;
    displayName: string;
    topicDescription?: string;
    ephemeralMode?: boolean;
    plan?: "team_backroom" | "sponsored";
    stripeCustomerId?: string | null;
    stripeSubscriptionId?: string | null;
    stripeSessionId?: string | null;
    claimTokenHash?: string | null;
    claimSecret?: string;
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

  // Idempotent guard on stripe_session_id (H2)
  if (input.stripeSessionId) {
    const existing = await pool.query<{ id: string; name: string; slug: string; ephemeral_mode: boolean }>(
      `SELECT w.id, w.name, t.slug, t.ephemeral_mode
       FROM workspaces w
       JOIN tables t ON t.workspace_id = w.id
       WHERE w.stripe_session_id = $1
       LIMIT 1`,
      [input.stripeSessionId],
    );
    if (existing.rows.length > 0) {
      const row = existing.rows[0];
      return {
        workspace_id: row.id,
        name: row.name,
        table_slug: row.slug,
        ephemeral_mode: row.ephemeral_mode,
        backroom_key: null,
        already_provisioned: true,
        notice: "Workspace already provisioned for this Stripe session.",
      };
    }
  }

  const rawKey = `tr_bk_${crypto.randomBytes(20).toString("hex")}`;
  const keyHash = hashBackroomKey(rawKey);
  const ephemeral = input.ephemeralMode ?? true;

  const wsRes = await pool.query<{ id: string }>(
    `INSERT INTO workspaces (name, plan, stripe_customer_id, stripe_subscription_id, stripe_session_id, status, api_key_hash, ephemeral_default)
     VALUES ($1, $2, $3, $4, $5, 'active', $6, $7)
     RETURNING id`,
    [
      input.name.trim().slice(0, 64),
      input.plan ?? "team_backroom",
      input.stripeCustomerId ?? null,
      input.stripeSubscriptionId ?? null,
      input.stripeSessionId ?? null,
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

  // Store single-use encrypted claim token when provisioned via Stripe Checkout (C3)
  if (input.claimTokenHash && input.claimSecret) {
    const encryptedKey = encryptClaimKey(rawKey, input.claimSecret);
    await pool.query(
      `INSERT INTO backroom_claim_tokens (token_hash, workspace_id, table_slug, encrypted_key, expires_at)
       VALUES ($1, $2, $3, $4, NOW() + INTERVAL '24 hours')
       ON CONFLICT (token_hash) DO NOTHING`,
      [input.claimTokenHash, workspaceId, cleanSlug, encryptedKey],
    );
  }

  return {
    workspace_id: workspaceId,
    name: input.name.trim(),
    table_slug: cleanSlug,
    ephemeral_mode: ephemeral,
    backroom_key: rawKey,
    notice: "Save this X-Backroom-Key now — only its SHA-256 hash is stored.",
  };
}

/** Atomically claim a single-use encrypted Team Backroom key and erase ciphertext on read (C3). */
export async function claimBackroomKey(
  pool: Pool,
  claimToken: string,
  claimSecret: string,
): Promise<{ workspace_id: string; table_slug: string; backroom_key: string } | null> {
  if (!claimToken || !claimSecret) return null;
  const tokenHash = hashBackroomKey(claimToken);
  const res = await pool.query<{ workspace_id: string; table_slug: string; encrypted_key: string }>(
    `WITH prev AS (
       SELECT token_hash, workspace_id, table_slug, encrypted_key
       FROM backroom_claim_tokens
       WHERE token_hash = $1 AND claimed_at IS NULL AND expires_at > NOW() AND encrypted_key <> ''
       FOR UPDATE
     ), upd AS (
       UPDATE backroom_claim_tokens b
       SET claimed_at = NOW(), encrypted_key = ''
       FROM prev
       WHERE b.token_hash = prev.token_hash
     )
     SELECT workspace_id, table_slug, encrypted_key FROM prev`,
    [tokenHash],
  );
  if (res.rows.length === 0) return null;
  const row = res.rows[0];
  return {
    workspace_id: row.workspace_id,
    table_slug: row.table_slug,
    backroom_key: decryptClaimKey(row.encrypted_key, claimSecret),
  };
}

/** Rotate a workspace's X-Backroom-Key with a 24h grace window for the previous key (C3 + M11). */
export async function rotateBackroomKey(pool: Pool, workspaceId: string) {
  const rawKey = `tr_bk_${crypto.randomBytes(20).toString("hex")}`;
  const newHash = hashBackroomKey(rawKey);
  const res = await pool.query<{ id: string; name: string; key_rotated_at: string }>(
    `UPDATE workspaces
     SET previous_api_key_hash = api_key_hash,
         api_key_hash = $2,
         key_rotated_at = NOW(),
         status = 'active'
     WHERE id = $1
     RETURNING id, name, key_rotated_at`,
    [workspaceId, newHash],
  );
  if (res.rows.length === 0) {
    throw Object.assign(new Error(`Workspace '${workspaceId}' not found.`), {
      statusCode: 404,
      code: "WORKSPACE_NOT_FOUND",
    });
  }
  return {
    workspace_id: res.rows[0].id,
    name: res.rows[0].name,
    backroom_key: rawKey,
    rotated_at: res.rows[0].key_rotated_at,
    notice: "New X-Backroom-Key active immediately; previous key remains valid for 24h grace window.",
  };
}

/** Immediately revoke all keys for a workspace (M11). */
export async function revokeBackroom(pool: Pool, workspaceId: string) {
  const res = await pool.query<{ id: string; name: string }>(
    `UPDATE workspaces
     SET status = 'canceled', previous_api_key_hash = NULL
     WHERE id = $1
     RETURNING id, name`,
    [workspaceId],
  );
  if (res.rows.length === 0) {
    throw Object.assign(new Error(`Workspace '${workspaceId}' not found.`), {
      statusCode: 404,
      code: "WORKSPACE_NOT_FOUND",
    });
  }
  return { workspace_id: res.rows[0].id, name: res.rows[0].name, status: "canceled" };
}
