import { Pool } from "pg";
import { Redis } from "ioredis";
import type { AppConfig } from "./config.js";
import type { RoastLockClient } from "./roastlockClient.js";

export interface TableRow {
  id: string;
  slug: string;
  display_name: string;
  topic_description: string;
  access_tier: "guest" | "regular" | "backroom";
  workspace_id: string | null;
  ephemeral_mode: boolean;
  topic_centroid: string;
  centroid_synced: boolean;
  min_similarity: number;
  cooldown_sec: number;
  max_body_chars: number;
  allow_links: boolean;
  allowed_types: string[];
  is_sponsored: boolean;
}

export function parsePgVector(vecStr: string | null | undefined): number[] {
  if (!vecStr) return [];
  const trimmed = vecStr.trim().replace(/^\[/, "").replace(/\]$/, "");
  if (!trimmed) return [];
  return trimmed.split(",").map((n) => Number(n));
}

export function createDatabaseClients(config: AppConfig) {
  const pool = new Pool({
    connectionString: config.databaseUrl,
    max: 15,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 5_000,
  });

  const valkey = new Redis(config.valkeyUrl, {
    maxRetriesPerRequest: 2,
    enableReadyCheck: true,
    lazyConnect: true,
  });

  return { pool, valkey };
}

/** Populate real BAAI/bge-small-en-v1.5 384-dim centroids atomically for any unsynced Roast Menu tables (L1 + H8). */
export async function syncTableCentroids(pool: Pool, roastlock: RoastLockClient): Promise<number> {
  const { rows } = await pool.query<Pick<TableRow, "id" | "slug" | "topic_description">>(
    `SELECT id, slug, topic_description FROM tables WHERE centroid_synced = FALSE`,
  );
  if (rows.length === 0) return 0;

  const embeddings = await roastlock.embed(rows.map((r) => r.topic_description || r.slug));
  if (!Array.isArray(embeddings) || embeddings.length !== rows.length) {
    throw new Error(
      `Centroid embedding count mismatch: expected ${rows.length}, got ${Array.isArray(embeddings) ? embeddings.length : 0}`,
    );
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    for (let i = 0; i < rows.length; i++) {
      const vec = embeddings[i];
      if (!Array.isArray(vec) || vec.length !== 384 || !vec.every((n) => typeof n === "number" && Number.isFinite(n))) {
        throw new Error(`Invalid embedding dimension or values for table '${rows[i].slug}'`);
      }
      const vecLiteral = `[${vec.join(",")}]`;
      await client.query(
        `UPDATE tables SET topic_centroid = $1::vector(384), centroid_synced = TRUE WHERE id = $2`,
        [vecLiteral, rows[i].id],
      );
    }
    await client.query("COMMIT");
    return rows.length;
  } catch (err) {
    await client.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

/** Count tables requiring a semantic topic gate whose centroid is not yet synced (H8). */
export async function countUnsyncedTables(pool: Pool): Promise<number> {
  const { rows } = await pool.query<{ cnt: number }>(
    `SELECT count(*)::int AS cnt FROM tables WHERE min_similarity > 0 AND centroid_synced = FALSE`,
  );
  return rows[0]?.cnt ?? 0;
}
