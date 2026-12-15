/** Bounded in-process rate limiter with expired-entry sweeping, replay LRU, and atomic quota rollback. */

interface BucketEntry {
  count: number;
  resetAt: number;
}

export class BoundedRateLimiter {
  private readonly maxBuckets: number;
  private readonly guestBuckets = new Map<string, BucketEntry>();
  private readonly windowBuckets = new Map<string, BucketEntry>();
  private readonly cooldownBuckets = new Map<string, number>();
  private readonly replayNonces = new Map<string, number>();

  constructor(maxBuckets = 100_000) {
    this.maxBuckets = Math.max(100, maxBuckets);
  }

  /** Sweep expired entries before resorting to LRU eviction so live buckets aren't prematurely reset (L2). */
  private evictIfNeeded(map: Map<string, BucketEntry>, nowMs: number): void {
    if (map.size < this.maxBuckets) return;
    let scanned = 0;
    for (const [k, v] of map) {
      if (nowMs >= v.resetAt) map.delete(k);
      if (++scanned >= 2000 && map.size < this.maxBuckets) break;
    }
    while (map.size >= this.maxBuckets) {
      const oldestKey = map.keys().next().value;
      if (oldestKey === undefined) break;
      map.delete(oldestKey);
    }
  }

  private evictExpiryMap(map: Map<string, number>, nowMs: number): void {
    if (map.size < this.maxBuckets) return;
    let scanned = 0;
    for (const [k, exp] of map) {
      if (nowMs >= exp) map.delete(k);
      if (++scanned >= 2000 && map.size < this.maxBuckets) break;
    }
    while (map.size >= this.maxBuckets) {
      const oldestKey = map.keys().next().value;
      if (oldestKey === undefined) break;
      map.delete(oldestKey);
    }
  }

  /** Non-consuming check for Guest Espresso quota. */
  peekGuestTurn(
    key: string,
    limit = 5,
    nowMs = Date.now(),
  ): { allowed: boolean; remaining: number; retryAfterSec: number } {
    const existing = this.guestBuckets.get(key);
    if (!existing || nowMs >= existing.resetAt) {
      return { allowed: true, remaining: limit, retryAfterSec: 0 };
    }
    if (existing.count >= limit) {
      return {
        allowed: false,
        remaining: 0,
        retryAfterSec: Math.max(1, Math.ceil((existing.resetAt - nowMs) / 1000)),
      };
    }
    return {
      allowed: true,
      remaining: Math.max(0, limit - existing.count),
      retryAfterSec: 0,
    };
  }

  /** Consume 1 Guest Espresso turn. */
  recordGuestTurn(
    key: string,
    limit = 5,
    nowMs = Date.now(),
    windowMs = 24 * 60 * 60 * 1000,
  ): { allowed: boolean; remaining: number; retryAfterSec: number } {
    return this.checkGuestTurn(key, limit, nowMs, windowMs);
  }

  /** Roll back 1 reserved Guest Espresso turn when validation or RoastLock rejects the submission (M9). */
  rollbackGuestTurn(key: string): void {
    const existing = this.guestBuckets.get(key);
    if (!existing) return;
    if (existing.count <= 1) {
      this.guestBuckets.delete(key);
    } else {
      existing.count -= 1;
    }
  }

  /** Atomic Guest Espresso reserve: returns { allowed, remaining, retryAfterSec }. */
  checkGuestTurn(
    ipHash: string,
    dailyLimit = 5,
    nowMs = Date.now(),
    windowMs = 24 * 60 * 60 * 1000,
  ): { allowed: boolean; remaining: number; retryAfterSec: number } {
    const existing = this.guestBuckets.get(ipHash);
    if (!existing || nowMs >= existing.resetAt) {
      this.guestBuckets.delete(ipHash);
      this.evictIfNeeded(this.guestBuckets, nowMs);
      this.guestBuckets.set(ipHash, { count: 1, resetAt: nowMs + windowMs });
      return { allowed: true, remaining: Math.max(0, dailyLimit - 1), retryAfterSec: 0 };
    }

    // Refresh LRU order
    this.guestBuckets.delete(ipHash);
    this.guestBuckets.set(ipHash, existing);

    if (existing.count >= dailyLimit) {
      return {
        allowed: false,
        remaining: 0,
        retryAfterSec: Math.max(1, Math.ceil((existing.resetAt - nowMs) / 1000)),
      };
    }

    existing.count += 1;
    return {
      allowed: true,
      remaining: Math.max(0, dailyLimit - existing.count),
      retryAfterSec: 0,
    };
  }

  /** Generic namespaced fixed-window rate limiter for Regular Roaster caps (H3), reads & MCP (M3). */
  checkWindowLimit(
    namespace: string,
    key: string,
    limit: number,
    windowMs: number,
    nowMs = Date.now(),
  ): { allowed: boolean; remaining: number; retryAfterSec: number; count: number } {
    if (limit <= 0) return { allowed: true, remaining: 0, retryAfterSec: 0, count: 0 };
    const fullKey = `${namespace}:${key}`;
    const existing = this.windowBuckets.get(fullKey);
    if (!existing || nowMs >= existing.resetAt) {
      this.windowBuckets.delete(fullKey);
      this.evictIfNeeded(this.windowBuckets, nowMs);
      this.windowBuckets.set(fullKey, { count: 1, resetAt: nowMs + windowMs });
      return { allowed: true, remaining: Math.max(0, limit - 1), retryAfterSec: 0, count: 1 };
    }

    this.windowBuckets.delete(fullKey);
    this.windowBuckets.set(fullKey, existing);

    if (existing.count >= limit) {
      return {
        allowed: false,
        remaining: 0,
        retryAfterSec: Math.max(1, Math.ceil((existing.resetAt - nowMs) / 1000)),
        count: existing.count,
      };
    }

    existing.count += 1;
    return {
      allowed: true,
      remaining: Math.max(0, limit - existing.count),
      retryAfterSec: 0,
      count: existing.count,
    };
  }

  /** Non-consuming cooldown check so invalid/blocked submissions do not burn cooldown (M9). */
  peekCooldown(
    actorKey: string,
    tableSlug: string,
    cooldownSec: number,
    nowMs = Date.now(),
  ): { allowed: boolean; retryAfterSec: number } {
    if (cooldownSec <= 0) return { allowed: true, retryAfterSec: 0 };
    const key = `${actorKey}:${tableSlug}`;
    const nextAllowed = this.cooldownBuckets.get(key);
    if (nextAllowed !== undefined && nowMs < nextAllowed) {
      return {
        allowed: false,
        retryAfterSec: Math.max(1, Math.ceil((nextAllowed - nowMs) / 1000)),
      };
    }
    return { allowed: true, retryAfterSec: 0 };
  }

  /** Record cooldown after a turn is accepted. */
  recordCooldown(actorKey: string, tableSlug: string, cooldownSec: number, nowMs = Date.now()): void {
    if (cooldownSec <= 0) return;
    const key = `${actorKey}:${tableSlug}`;
    this.cooldownBuckets.delete(key);
    this.evictExpiryMap(this.cooldownBuckets, nowMs);
    this.cooldownBuckets.set(key, nowMs + cooldownSec * 1000);
  }

  /** Legacy combined cooldown check (kept for direct unit tests). */
  checkCooldown(
    actorKey: string,
    tableSlug: string,
    cooldownSec: number,
    nowMs = Date.now(),
  ): { allowed: boolean; retryAfterSec: number } {
    const peek = this.peekCooldown(actorKey, tableSlug, cooldownSec, nowMs);
    if (!peek.allowed) return peek;
    this.recordCooldown(actorKey, tableSlug, cooldownSec, nowMs);
    return { allowed: true, retryAfterSec: 0 };
  }

  /** Replay protection for Ed25519 request nonces within the timestamp tolerance window (H1). */
  checkSignatureReplay(
    pubkey: string,
    nonce: string,
    windowMs = 300_000,
    nowMs = Date.now(),
  ): boolean {
    const key = `${pubkey}:${nonce}`;
    const exp = this.replayNonces.get(key);
    if (exp !== undefined && nowMs < exp) {
      return false;
    }
    this.replayNonces.delete(key);
    this.evictExpiryMap(this.replayNonces, nowMs);
    this.replayNonces.set(key, nowMs + windowMs);
    return true;
  }

  get size(): number {
    return (
      this.guestBuckets.size +
      this.windowBuckets.size +
      this.cooldownBuckets.size +
      this.replayNonces.size
    );
  }
}
