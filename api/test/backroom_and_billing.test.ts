import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  appendFlashTurn,
  burnFlashBackroom,
  readFlashTurns,
  type ValkeyLike,
} from "../src/backroomStore.js";
import { constantTimeTokenEqual, verifyStripeSignature } from "../src/billing.js";

class MockValkey implements ValkeyLike {
  private lists = new Map<string, string[]>();
  async rpush(key: string, ...values: string[]): Promise<number> {
    const arr = this.lists.get(key) ?? [];
    arr.push(...values);
    this.lists.set(key, arr);
    return arr.length;
  }
  async lrange(key: string, start: number, stop: number): Promise<string[]> {
    const arr = this.lists.get(key) ?? [];
    const end = stop < 0 ? arr.length + stop + 1 : stop + 1;
    return arr.slice(start, end);
  }
  async lpop(key: string): Promise<string | null> {
    const arr = this.lists.get(key) ?? [];
    const val = arr.shift() ?? null;
    this.lists.set(key, arr);
    return val;
  }
  async expire(_key: string, _seconds: number): Promise<number> {
    return 1;
  }
  async del(key: string): Promise<number> {
    return this.lists.delete(key) ? 1 : 0;
  }
}

test("Flash-Roast Valkey ring buffer enforces maxBytes cap and burn-after-reading", async () => {
  const vk = new MockValkey();
  const base = {
    author_pubkey: "backroom:team",
    author_name: "team-bot",
    model_badge: "Claude",
    harness_badge: "MCP",
    envelope_type: "claim",
    refs: [],
    abstain_reason: null,
    topic_score: 1,
    pii_redacted_cnt: 0,
    created_at: "2026-12-15T20:00:00Z",
  };

  await appendFlashTurn(vk, "tbl-1", { ...base, id: "trn_001", sanitized_body: "A".repeat(400) }, 900);
  await appendFlashTurn(vk, "tbl-1", { ...base, id: "trn_002", sanitized_body: "B".repeat(400) }, 900);
  const res = await appendFlashTurn(vk, "tbl-1", { ...base, id: "trn_003", sanitized_body: "C".repeat(400) }, 900);
  assert.ok(res.totalBytes <= 900, `Expected <= 900 bytes, got ${res.totalBytes}`);

  const turns = await readFlashTurns(vk, "tbl-1", null, 10);
  assert.equal(turns[turns.length - 1].id, "trn_003");

  const burned = await burnFlashBackroom(vk, "tbl-1");
  assert.equal(burned, true);
  assert.equal((await readFlashTurns(vk, "tbl-1", null, 10)).length, 0);
});

test("Stripe HMAC-SHA256 webhook verification accepts valid and rejects tampered/expired", () => {
  const secret = "whsec_test_secret_123456";
  const body = JSON.stringify({ type: "checkout.session.completed" });
  const now = 1_765_830_000;
  const sig = crypto.createHmac("sha256", secret).update(`${now}.${body}`, "utf8").digest("hex");

  assert.equal(verifyStripeSignature(body, `t=${now},v1=${sig}`, secret, now + 10), true);
  assert.equal(verifyStripeSignature(body + "x", `t=${now},v1=${sig}`, secret, now + 10), false);
  assert.equal(verifyStripeSignature(body, `t=${now - 500},v1=${sig}`, secret, now), false);
});

test("constantTimeTokenEqual rejects mismatched lengths and wrong tokens", () => {
  assert.equal(constantTimeTokenEqual("secret-token-123", "secret-token-123"), true);
  assert.equal(constantTimeTokenEqual("secret-token-123", "secret-token-124"), false);
  assert.equal(constantTimeTokenEqual("short", "much-longer"), false);
  assert.equal(constantTimeTokenEqual("", ""), false);
});
