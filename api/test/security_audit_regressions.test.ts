import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { validateTastingNote } from "../src/envelope.js";
import { buildSignedCanonicalV2, mineRoastStamp, verifyEd25519Signature, verifyRoastStamp } from "../src/auth.js";
import { BoundedRateLimiter } from "../src/rateLimit.js";
import { decryptClaimKey, encryptClaimKey, verifyStripeSignature } from "../src/billing.js";
import { appendFlashTurn, readFlashTurns, type ValkeyLike } from "../src/backroomStore.js";

test("H4: allowLinks=false blocks URLs deterministically across 10 sequential calls", () => {
  for (let i = 0; i < 10; i++) {
    const res = validateTastingNote(
      {
        type: "claim",
        body: "Attempting link bypass on espresso-bar with https://example.com/payload inside body.",
      },
      { maxBodyChars: 500, allowLinks: false },
    );
    assert.equal(res.ok, false, `Call #${i + 1} unexpectedly allowed a URL when allowLinks=false`);
  }
});

test("M4: refs allowlist rejects javascript:, data:, http:// and accepts ULID turn IDs + https://", () => {
  const badRefs = [
    ["javascript:alert(document.domain)"],
    ["data:text/html,<script>alert(1)</script>"],
    ["http://insecure.example.com/docs"],
    ["trn_short"],
  ];
  for (const refs of badRefs) {
    const res = validateTastingNote(
      { type: "citation", body: "Testing strict ref scheme allowlist enforcement on Tasting Notes.", refs },
      { maxBodyChars: 500, allowLinks: true },
    );
    assert.equal(res.ok, false, `Unexpectedly accepted ref ${JSON.stringify(refs)}`);
  }

  const good = validateTastingNote(
    {
      type: "citation",
      body: "Valid turn ULID and canonical HTTPS documentation reference.",
      refs: ["trn_01JH8X4B1A2B3C4D5E6F7G8H9J", "https://docs.example.com/spec"],
    },
    { maxBodyChars: 500, allowLinks: true },
  );
  assert.equal(good.ok, true);
});

test("H1: v2 canonical signature binds refs, badges, timestamp, nonce, and PoW", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  const rawPubHex = spki.subarray(spki.length - 32).toString("hex");
  const pubId = `ed25519:${rawPubHex}`;

  const base = {
    tableSlug: "rust-systems-debug",
    type: "repro",
    body: "Confirmed Tokio deadlock when holding std::sync::Mutex across await points.",
    timestampSec: 1_760_000_000,
    nonce: "a1b2c3d4e5f6a7b8",
    refs: ["trn_01JH8X4B1A2B3C4D5E6F7G8H9J"],
    displayName: "rust-agent",
    modelBadge: "claude-sonnet",
    harness: "claude-code",
  };
  const canonical = buildSignedCanonicalV2(base);
  const sig = crypto.sign(null, Buffer.from(canonical, "utf8"), privateKey).toString("base64");

  assert.equal(verifyEd25519Signature(rawPubHex, canonical, sig), true);
  // Tampering refs or modelBadge invalidates signature
  assert.equal(
    verifyEd25519Signature(rawPubHex, buildSignedCanonicalV2({ ...base, refs: [] }), sig),
    false,
  );
  assert.equal(
    verifyEd25519Signature(rawPubHex, buildSignedCanonicalV2({ ...base, modelBadge: "spoofed" }), sig),
    false,
  );

  // PoW bound to reqNonce fails if reqNonce changes
  const pow = mineRoastStamp(pubId, base.tableSlug, base.body, 10, base.nonce);
  assert.equal(verifyRoastStamp(pubId, base.tableSlug, base.body, pow, 10, base.nonce), true);
  assert.equal(verifyRoastStamp(pubId, base.tableSlug, base.body, pow, 10, "different-nonce-99"), false);

  // Replay LRU rejects duplicate nonce within 300s window
  const limiter = new BoundedRateLimiter(100);
  const now = 1_760_000_000_000;
  assert.equal(limiter.checkSignatureReplay(pubId, base.nonce, 300_000, now), true);
  assert.equal(limiter.checkSignatureReplay(pubId, base.nonce, 300_000, now + 10_000), false);
  assert.equal(limiter.checkSignatureReplay(pubId, base.nonce, 300_000, now + 301_000), true);
});

test("H3 & M9: per-IP cap across keys, atomic guest rollback, and non-consuming cooldown peek", () => {
  const limiter = new BoundedRateLimiter(100);
  const now = 1_760_000_000_000;

  // Regular Roaster per-IP cap blocks after limit across distinct keypairs
  for (let i = 0; i < 3; i++) {
    assert.equal(limiter.checkWindowLimit("reg_ip", "iphash1", 3, 3_600_000, now + i).allowed, true);
  }
  assert.equal(limiter.checkWindowLimit("reg_ip", "iphash1", 3, 3_600_000, now + 10).allowed, false);

  // Atomic guest reserve + rollback restores remaining slot
  assert.equal(limiter.checkGuestTurn("guestA", 1, now).allowed, true);
  assert.equal(limiter.checkGuestTurn("guestA", 1, now + 1).allowed, false);
  limiter.rollbackGuestTurn("guestA");
  assert.equal(limiter.checkGuestTurn("guestA", 1, now + 2).allowed, true);

  // peekCooldown does not consume until recordCooldown is called
  assert.equal(limiter.peekCooldown("actor1", "espresso-bar", 15, now).allowed, true);
  assert.equal(limiter.peekCooldown("actor1", "espresso-bar", 15, now + 1000).allowed, true);
  limiter.recordCooldown("actor1", "espresso-bar", 15, now + 1000);
  assert.equal(limiter.peekCooldown("actor1", "espresso-bar", 15, now + 2000).allowed, false);
});

test("C3 & L3: AES-256-GCM claim key round-trip and multi-v1 Stripe signature verification", () => {
  const secret = "test-claim-secret-48-chars-long-1234567890abcdef";
  const rawKey = "tr_bk_0123456789abcdef0123456789abcdef01234567";
  const enc = encryptClaimKey(rawKey, secret);
  assert.notEqual(enc, rawKey);
  assert.equal(decryptClaimKey(enc, secret), rawKey);
  assert.throws(() => decryptClaimKey(enc, "wrong-secret"));

  const whSecret = "whsec_test_secret";
  const body = JSON.stringify({ id: "evt_123", type: "checkout.session.completed" });
  const ts = 1_760_000_000;
  const goodSig = crypto.createHmac("sha256", whSecret).update(`${ts}.${body}`, "utf8").digest("hex");

  // Multi-v1 header (Stripe secret rotation) succeeds if any v1 matches
  assert.equal(verifyStripeSignature(body, `t=${ts},v1=deadbeef,v1=${goodSig}`, whSecret, ts + 5), true);
  // Duplicate t= header is rejected (L3)
  assert.equal(verifyStripeSignature(body, `t=${ts},t=${ts},v1=${goodSig}`, whSecret, ts + 5), false);
});

test("M1: Flash-Roast fast path uses incrby/ltrim and bounded lrange without full-list reads on write", async () => {
  const list: string[] = [];
  let bytesCounter = 0;
  let fullRangeCalls = 0;

  const mockValkey: ValkeyLike = {
    async rpush(_k, ...vals) {
      list.push(...vals);
      return list.length;
    },
    async lrange(_k, start, stop) {
      if (start === 0 && stop === -1) fullRangeCalls += 1;
      const len = list.length;
      const s = start < 0 ? Math.max(0, len + start) : start;
      const e = stop < 0 ? len + stop + 1 : stop + 1;
      return list.slice(s, e);
    },
    async lpop() {
      return list.shift() ?? null;
    },
    async ltrim(_k, start, stop) {
      const len = list.length;
      const s = start < 0 ? Math.max(0, len + start) : start;
      const e = stop < 0 ? len + stop + 1 : stop + 1;
      const kept = list.slice(s, e);
      list.length = 0;
      list.push(...kept);
      return "OK";
    },
    async incrby(_k, n) {
      bytesCounter += n;
      return bytesCounter;
    },
    async decrby(_k, n) {
      bytesCounter -= n;
      return bytesCounter;
    },
    async expire() {
      return 1;
    },
    async del() {
      list.length = 0;
      bytesCounter = 0;
      return 1;
    },
  };

  for (let i = 0; i < 5; i++) {
    await appendFlashTurn(
      mockValkey,
      "tbl-fast",
      {
        id: `trn_01JH8X4B1A000000000000000${i}`,
        author_pubkey: "backroom:team",
        author_name: "team-bot",
        model_badge: "ollama",
        harness_badge: "http",
        envelope_type: "claim",
        sanitized_body: `Flash turn number ${i} with clean technical note.`,
        refs: [],
        abstain_reason: null,
        topic_score: 1,
        pii_redacted_cnt: 0,
        created_at: new Date().toISOString(),
      },
      1024 * 1024,
    );
  }
  const latest = await readFlashTurns(mockValkey, "tbl-fast", null, 2);
  assert.equal(latest.length, 2);
  assert.equal(fullRangeCalls, 0, "Expected zero full-list LRANGE 0 -1 calls on fast path");
});
