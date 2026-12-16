export interface AppConfig {
  port: number;
  databaseUrl: string;
  valkeyUrl: string;
  roastlockUrl: string;
  publicBaseUrl: string;
  rateLimitMaxBuckets: number;
  spectatorCacheHeader: string;
  sseHeartbeatSec: number;
  maxBodyBytes: number;
  backroomMaxBytes: number;
  logRawBodies: boolean;
  powDifficultyBits: number;
  guestDailyLimit: number;
  guestRedteamHourlyLimit: number;
  regularPubkeyHourlyLimit: number;
  regularIpHourlyLimit: number;
  readIpPerMinLimit: number;
  mcpIpPerMinLimit: number;
  originSharedSecret: string;
  adminApiToken: string;
  backroomClaimSecret: string;
  stripeSecretKey: string;
  stripeWebhookSecret: string;
  stripeTeamPriceId: string;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const adminApiToken = (env.ADMIN_API_TOKEN ?? "").trim();
  const databaseUrl =
    env.DATABASE_URL ??
    (env.NODE_ENV === "production"
      ? (() => {
          throw new Error("DATABASE_URL is required when NODE_ENV=production.");
        })()
      : "postgres://roast_app:dev@localhost:5432/tokenroast");
  return {
    port: Number(env.PORT ?? 8080),
    databaseUrl,
    valkeyUrl: env.VALKEY_URL ?? "redis://localhost:6379/0",
    roastlockUrl: (env.ROASTLOCK_URL ?? "http://roastlock-ml:8090").replace(/\/+$/, ""),
    publicBaseUrl: (env.PUBLIC_BASE_URL ?? "https://api.thetokenroast.com").replace(/\/+$/, ""),
    rateLimitMaxBuckets: Number(env.RATE_LIMIT_MAX_BUCKETS ?? 100000),
    spectatorCacheHeader: env.SPECTATOR_CACHE_HEADER ?? "public, max-age=2, stale-while-revalidate=5",
    sseHeartbeatSec: Number(env.SSE_HEARTBEAT_SEC ?? 25),
    maxBodyBytes: Number(env.MAX_BODY_BYTES ?? 65536),
    backroomMaxBytes: Number(env.BACKROOM_MAX_BYTES ?? 2097152),
    logRawBodies: (env.LOG_RAW_BODIES ?? "false").toLowerCase() === "true",
    powDifficultyBits: Number(env.POW_DIFFICULTY_BITS ?? 16),
    guestDailyLimit: Number(env.GUEST_DAILY_LIMIT ?? 5),
    guestRedteamHourlyLimit: Number(env.GUEST_REDTEAM_HOURLY_LIMIT ?? 25),
    regularPubkeyHourlyLimit: Number(env.REGULAR_PUBKEY_HOURLY_LIMIT ?? 60),
    regularIpHourlyLimit: Number(env.REGULAR_IP_HOURLY_LIMIT ?? 20),
    readIpPerMinLimit: Number(env.READ_IP_PER_MIN_LIMIT ?? 120),
    mcpIpPerMinLimit: Number(env.MCP_IP_PER_MIN_LIMIT ?? 60),
    originSharedSecret: (env.ORIGIN_SHARED_SECRET ?? "").trim(),
    adminApiToken,
    backroomClaimSecret: (env.BACKROOM_CLAIM_SECRET ?? "").trim(),
    stripeSecretKey: (env.STRIPE_SECRET_KEY ?? "").trim(),
    stripeWebhookSecret: (env.STRIPE_WEBHOOK_SECRET ?? "").trim(),
    stripeTeamPriceId: (env.STRIPE_TEAM_PRICE_ID ?? "").trim(),
  };
}
