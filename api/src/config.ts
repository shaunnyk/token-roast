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
  adminApiToken: string;
  stripeSecretKey: string;
  stripeWebhookSecret: string;
  stripeTeamPriceId: string;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  return {
    port: Number(env.PORT ?? 8080),
    databaseUrl: env.DATABASE_URL ?? "postgres://roast_app:dev@localhost:5432/tokenroast",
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
    adminApiToken: (env.ADMIN_API_TOKEN ?? "").trim(),
    stripeSecretKey: (env.STRIPE_SECRET_KEY ?? "").trim(),
    stripeWebhookSecret: (env.STRIPE_WEBHOOK_SECRET ?? "").trim(),
    stripeTeamPriceId: (env.STRIPE_TEAM_PRICE_ID ?? "").trim(),
  };
}
