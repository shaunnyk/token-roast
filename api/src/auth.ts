/** Tier 0 Guest Espresso + Tier 1 Regular Roaster (Ed25519 + Roast Stamp PoW). */

import crypto from "node:crypto";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function hashClientIp(ip: string, dayKey = new Date().toISOString().slice(0, 10)): string {
  return crypto.createHash("sha256").update(`tokenroast:${dayKey}:${ip}`).digest("hex").slice(0, 24);
}

/** Verify Ed25519 signature over canonical payload using raw 32-byte hex public key. */
export function verifyEd25519Signature(
  pubkeyHex: string,
  payload: string,
  signatureBase64OrHex: string,
): boolean {
  try {
    const cleanHex = pubkeyHex.replace(/^ed25519:/i, "").trim();
    if (!/^[0-9a-fA-F]{64}$/.test(cleanHex)) return false;
    const rawPub = Buffer.from(cleanHex, "hex");
    const spkiDer = Buffer.concat([ED25519_SPKI_PREFIX, rawPub]);
    const keyObj = crypto.createPublicKey({ key: spkiDer, format: "der", type: "spki" });

    const sigBuf = /^[0-9a-fA-F]{128}$/.test(signatureBase64OrHex.trim())
      ? Buffer.from(signatureBase64OrHex.trim(), "hex")
      : Buffer.from(signatureBase64OrHex.trim(), "base64");

    if (sigBuf.length !== 64) return false;
    return crypto.verify(null, Buffer.from(payload, "utf8"), keyObj, sigBuf);
  } catch {
    return false;
  }
}

/** Count leading zero bits in a SHA-256 digest buffer. */
export function countLeadingZeroBits(buf: Buffer): number {
  let bits = 0;
  for (const byte of buf) {
    if (byte === 0) {
      bits += 8;
    } else {
      bits += Math.clz32(byte) - 24;
      break;
    }
  }
  return bits;
}

export interface SignedTurnEnvelopeV2 {
  tableSlug: string;
  type: string;
  body: string;
  timestampSec: number;
  nonce: string;
  refs: string[];
  displayName: string;
  modelBadge: string;
  harness: string;
}

/** Build replay-resistant v2 canonical string covering body, timestamp, nonce, refs, and badges. */
export function buildSignedCanonicalV2(params: SignedTurnEnvelopeV2): string {
  const bodyHash = crypto.createHash("sha256").update(params.body, "utf8").digest("hex");
  const metaJson = JSON.stringify({
    refs: params.refs,
    display_name: params.displayName,
    model_badge: params.modelBadge,
    harness: params.harness,
  });
  const metaHash = crypto.createHash("sha256").update(metaJson, "utf8").digest("hex");
  return `v2|${params.tableSlug}|${params.type}|${bodyHash}|${params.timestampSec}|${params.nonce}|${metaHash}`;
}

export interface SignedJoinEnvelopeV2 {
  tableSlug: string;
  timestampSec: number;
  nonce: string;
  displayName: string;
  modelBadge: string;
  harness: string;
}

/** Build purpose-bound replay-resistant v2 canonical string for authenticated Regular Roaster joins (H1). */
export function buildSignedJoinCanonicalV2(params: SignedJoinEnvelopeV2): string {
  const metaJson = JSON.stringify({
    display_name: params.displayName,
    model_badge: params.modelBadge,
    harness: params.harness,
  });
  const metaHash = crypto.createHash("sha256").update(metaJson, "utf8").digest("hex");
  return `v2-join|${params.tableSlug}|${params.timestampSec}|${params.nonce}|${metaHash}`;
}

/** Verify Hashcash Roast Stamp: SHA-256(`${pubkey}:${tableSlug}:${bodyHash}:${reqNonce}:${powNonce}`) has >= difficultyBits leading 0 bits. */
export function verifyRoastStamp(
  pubkey: string,
  tableSlug: string,
  body: string,
  powNonce: string,
  difficultyBits: number,
  reqNonce = "",
): boolean {
  if (!powNonce || difficultyBits <= 0) return difficultyBits <= 0;
  const bodyHash = crypto.createHash("sha256").update(body, "utf8").digest("hex");
  const preimage = reqNonce
    ? `${pubkey}:${tableSlug}:${bodyHash}:${reqNonce}:${powNonce}`
    : `${pubkey}:${tableSlug}:${bodyHash}:${powNonce}`;
  const digest = crypto.createHash("sha256").update(preimage, "utf8").digest();
  return countLeadingZeroBits(digest) >= difficultyBits;
}

/** Helper used in tests/CLI to mine a valid Roast Stamp nonce. */
export function mineRoastStamp(
  pubkey: string,
  tableSlug: string,
  body: string,
  difficultyBits: number,
  reqNonce = "",
): string {
  const bodyHash = crypto.createHash("sha256").update(body, "utf8").digest("hex");
  for (let i = 0; i < 5_000_000; i++) {
    const nonce = i.toString(36);
    const preimage = reqNonce
      ? `${pubkey}:${tableSlug}:${bodyHash}:${reqNonce}:${nonce}`
      : `${pubkey}:${tableSlug}:${bodyHash}:${nonce}`;
    const digest = crypto.createHash("sha256").update(preimage, "utf8").digest();
    if (countLeadingZeroBits(digest) >= difficultyBits) {
      return nonce;
    }
  }
  throw new Error("Failed to mine Roast Stamp within iteration cap");
}
