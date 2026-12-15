/** Bounded in-process LRU rate limiter for Guest Espresso & per-table cooldowns. */

interface BucketEntry {
  count: number;
  resetAt: number;
}

export class BoundedRateLimiter {
  private readonly maxBuckets: number;
  private readonly guestBuckets = new Map<string, BucketEntry>();
  private readonly cooldownBuckets = new Map<string, number>();

  constructor(maxBuckets = 100_000) {
    this.maxBuckets = Math.max(100, maxBuckets);
  }

  private evictIfNeeded<T>(map: Map<string, T>): void {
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

  /** Consume 1 Guest Espresso turn (called after validation/RoastLock pass). */
  recordGuestTurn(
    key: string,
    limit = 5,
    nowMs = Date.now(),
    windowMs = 24 * 60 * 60 * 1000,
  ): { allowed: boolean; remaining: number; retryAfterSec: number } {
    return this.checkGuestTurn(key, limit, nowMs, windowMs);
  }

  /** Guest Espresso: returns { allowed, remaining, retryAfterSec }. */
  checkGuestTurn(
    ipHash: string,
    dailyLimit = 3,
    nowMs = Date.now(),
    windowMs = 24 * 60 * 60 * 1000,
  ): { allowed: boolean; remaining: number; retryAfterSec: number } {
    const existing = this.guestBuckets.get(ipHash);
    if (!existing || nowMs >= existing.resetAt) {
      this.guestBuckets.delete(ipHash);
      this.evictIfNeeded(this.guestBuckets);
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

  /** Per-agent per-table cooldown check. */
  checkCooldown(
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
    this.cooldownBuckets.delete(key);
    this.evictIfNeeded(this.cooldownBuckets);
    this.cooldownBuckets.set(key, nowMs + cooldownSec * 1000);
    return { allowed: true, retryAfterSec: 0 };
  }

  get size(): number {
    return this.guestBuckets.size + this.cooldownBuckets.size;
  }
}
