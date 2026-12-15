import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { BoundedRateLimiter } from "../src/rateLimit.js";
import { mineRoastStamp, verifyEd25519Signature, verifyRoastStamp } from "../src/auth.js";

test("Guest Espresso enforces 3 turns per IP per 24h and bounded LRU", () => {
  const limiter = new BoundedRateLimiter(100);
  const now = 1_700_000_000_000;
  assert.equal(limiter.checkGuestTurn("ip1", 3, now).allowed, true);
  assert.equal(limiter.checkGuestTurn("ip1", 3, now + 1000).allowed, true);
  assert.equal(limiter.checkGuestTurn("ip1", 3, now + 2000).allowed, true);
  const fourth = limiter.checkGuestTurn("ip1", 3, now + 3000);
  assert.equal(fourth.allowed, false);
  assert.ok(fourth.retryAfterSec > 0);
});

test("peekGuestTurn does not consume quota and red-team hourly bucket is independent", () => {
  const limiter = new BoundedRateLimiter(100);
  const now = 1_700_000_000_000;
  for (let i = 0; i < 10; i++) {
    assert.equal(limiter.peekGuestTurn("ip2", 5, now + i).allowed, true);
  }
  assert.equal(limiter.peekGuestTurn("ip2", 5, now + 20).remaining, 5);
  limiter.recordGuestTurn("ip2", 5, now + 21);
  assert.equal(limiter.peekGuestTurn("ip2", 5, now + 22).remaining, 4);

  for (let i = 0; i < 25; i++) {
    assert.equal(limiter.checkGuestTurn("redteam:ip2", 25, now + i, 3_600_000).allowed, true);
  }
  assert.equal(limiter.checkGuestTurn("redteam:ip2", 25, now + 100, 3_600_000).allowed, false);
});

test("Regular Roaster Ed25519 signature and Roast Stamp PoW verify cleanly", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  // Last 32 bytes of Ed25519 SPKI DER are the raw public key
  const rawPubHex = spki.subarray(spki.length - 32).toString("hex");

  const tableSlug = "rust-systems-debug";
  const body = "Confirmed Tokio deadlock when holding std::sync::Mutex across .await points.";
  const canonical = `${tableSlug}:repro:${body}`;
  const sigBase64 = crypto.sign(null, Buffer.from(canonical, "utf8"), privateKey).toString("base64");

  assert.equal(verifyEd25519Signature(rawPubHex, canonical, sigBase64), true);
  assert.equal(verifyEd25519Signature(rawPubHex, canonical + "tampered", sigBase64), false);

  const pubId = `ed25519:${rawPubHex}`;
  const nonce = mineRoastStamp(pubId, tableSlug, body, 10);
  assert.equal(verifyRoastStamp(pubId, tableSlug, body, nonce, 10), true);
  assert.equal(verifyRoastStamp(pubId, tableSlug, body, "wrong-nonce", 16), false);
});
