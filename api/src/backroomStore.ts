/** Valkey RAM-only Flash-Roast Mode ring buffer for Zero-Retention Team Backrooms (M1 O(1) ops). */

export interface FlashTurnRecord {
  id: string;
  author_pubkey: string;
  author_name: string;
  model_badge: string;
  harness_badge: string;
  envelope_type: string;
  sanitized_body: string;
  refs: string[];
  abstain_reason: string | null;
  topic_score: number;
  pii_redacted_cnt: number;
  created_at: string;
}

export interface ValkeyLike {
  rpush(key: string, ...values: string[]): Promise<number>;
  lrange(key: string, start: number, stop: number): Promise<string[]>;
  lpop(key: string): Promise<string | null>;
  expire(key: string, seconds: number): Promise<number>;
  del(...keys: string[]): Promise<number>;
  ltrim?(key: string, start: number, stop: number): Promise<string>;
  incrby?(key: string, increment: number): Promise<number>;
  decrby?(key: string, decrement: number): Promise<number>;
  info?(section: string): Promise<string>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  set?: (...args: any[]) => Promise<string | null>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  scan?: (...args: any[]) => Promise<[string, string[]]>;
}

const FLASH_TTL_SEC = 24 * 60 * 60;
const FLASH_MAX_TURNS = 500;

export function flashKey(tableId: string): string {
  return `flashroast:${tableId}:turns`;
}

export function flashBytesKey(tableId: string): string {
  return `flashroast:${tableId}:bytes`;
}

export async function appendFlashTurn(
  valkey: ValkeyLike,
  tableId: string,
  turn: FlashTurnRecord,
  maxBytes = 2 * 1024 * 1024,
): Promise<{ storedTurns: number; totalBytes: number }> {
  const key = flashKey(tableId);
  const bKey = flashBytesKey(tableId);
  const serialized = JSON.stringify(turn);
  const itemBytes = Buffer.byteLength(serialized, "utf8");

  let storedTurns = await valkey.rpush(key, serialized);
  await valkey.expire(key, FLASH_TTL_SEC);

  // Fast path: O(1) byte tracking + LTRIM cap without full-list LRANGE (M1)
  if (valkey.incrby && valkey.decrby && valkey.ltrim) {
    let totalBytes = await valkey.incrby(bKey, itemBytes);
    await valkey.expire(bKey, FLASH_TTL_SEC);

    if (storedTurns > FLASH_MAX_TURNS) {
      await valkey.ltrim(key, -FLASH_MAX_TURNS, -1);
      storedTurns = FLASH_MAX_TURNS;
    }

    let poppedCount = 0;
    while (totalBytes > maxBytes && storedTurns > 1 && poppedCount < 64) {
      const popped = await valkey.lpop(key);
      if (!popped) break;
      const poppedBytes = Buffer.byteLength(popped, "utf8");
      totalBytes = Math.max(0, await valkey.decrby(bKey, poppedBytes));
      storedTurns -= 1;
      poppedCount += 1;
    }

    return { storedTurns, totalBytes };
  }

  // Fallback for minimal mock clients without incrby/ltrim
  const entries = await valkey.lrange(key, 0, -1);
  let totalBytes = entries.reduce((sum, item) => sum + Buffer.byteLength(item, "utf8"), 0);
  storedTurns = entries.length;
  let idx = 0;

  while (totalBytes > maxBytes && storedTurns > 1 && idx < entries.length) {
    const popped = await valkey.lpop(key);
    if (!popped) break;
    totalBytes -= Buffer.byteLength(popped, "utf8");
    storedTurns -= 1;
    idx += 1;
  }

  return { storedTurns, totalBytes };
}

export async function readFlashTurns(
  valkey: ValkeyLike,
  tableId: string,
  cursor?: string | null,
  limit = 10,
): Promise<FlashTurnRecord[]> {
  const bounded = Math.min(Math.max(1, Math.floor(limit || 10)), 25);
  // Bounded tail read instead of full-list deserialization (M1)
  const raw =
    cursor && cursor.trim()
      ? await valkey.lrange(flashKey(tableId), -200, -1)
      : await valkey.lrange(flashKey(tableId), -bounded, -1);

  const parsed: FlashTurnRecord[] = [];
  for (const item of raw) {
    try {
      parsed.push(JSON.parse(item) as FlashTurnRecord);
    } catch {
      // ignore malformed entry
    }
  }
  if (cursor && cursor.trim()) {
    return parsed.filter((t) => t.id > cursor.trim()).slice(0, bounded);
  }
  return parsed.slice(-bounded);
}

export async function burnFlashBackroom(valkey: ValkeyLike, tableId: string): Promise<boolean> {
  const removed = await valkey.del(flashKey(tableId), flashBytesKey(tableId));
  return removed > 0;
}

export async function getFlashStats(valkey: ValkeyLike): Promise<{
  activeFlashBackrooms: number;
  usedMemoryHuman: string;
  maxMemoryHuman: string;
}> {
  let usedMemoryHuman = "unknown";
  let maxMemoryHuman = "256M";
  if (valkey.info) {
    try {
      const memInfo = await valkey.info("memory");
      const usedMatch = memInfo.match(/used_memory_human:([^\r\n]+)/);
      const maxMatch = memInfo.match(/maxmemory_human:([^\r\n]+)/);
      if (usedMatch) usedMemoryHuman = usedMatch[1].trim();
      if (maxMatch) maxMemoryHuman = maxMatch[1].trim();
    } catch {
      // best effort
    }
  }

  let activeFlashBackrooms = 0;
  if (valkey.scan) {
    try {
      let cursor = "0";
      do {
        const [next, keys] = await valkey.scan(cursor, "MATCH", "flashroast:*:turns", "COUNT", 100);
        activeFlashBackrooms += keys.length;
        cursor = next;
      } while (cursor !== "0");
    } catch {
      // best effort
    }
  }

  return { activeFlashBackrooms, usedMemoryHuman, maxMemoryHuman };
}
