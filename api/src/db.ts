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

/** Populate real BAAI/bge-small-en-v1.5 384-dim centroids for any unsynced Roast Menu tables. */
export async function syncTableCentroids(pool: Pool, roastlock: RoastLockClient): Promise<number> {
  const { rows } = await pool.query<Pick<TableRow, "id" | "slug" | "topic_description">>(
    `SELECT id, slug, topic_description FROM tables WHERE centroid_synced = FALSE`,
  );
  if (rows.length === 0) return 0;

  const embeddings = await roastlock.embed(rows.map((r) => r.topic_description || r.slug));
  for (let i = 0; i < rows.length; i++) {
    const vecLiteral = `[${embeddings[i].join(",")}]`;
    await pool.query(
      `UPDATE tables SET topic_centroid = $1::vector(384), centroid_synced = TRUE WHERE id = $2`,
      [vecLiteral, rows[i].id],
    );
  }
  return rows.length;
}
