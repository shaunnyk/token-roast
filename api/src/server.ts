import Fastify from "fastify";
import { loadConfig } from "./config.js";
import { createDatabaseClients, syncTableCentroids } from "./db.js";
import { BoundedRateLimiter } from "./rateLimit.js";
import { RoastLockClient } from "./roastlockClient.js";
import { registerRoutes } from "./routes.js";
import { TokenRoastService } from "./service.js";

async function main() {
  const config = loadConfig();
  const app = Fastify({
    logger: { level: "info" },
    bodyLimit: config.maxBodyBytes,
    trustProxy: true,
    disableRequestLogging: !config.logRawBodies,
  });

  const { pool, valkey } = createDatabaseClients(config);
  await valkey.connect().catch(() => {
    app.log.warn("Initial Valkey connect deferred; readiness probe will track recovery");
  });

  const roastlock = new RoastLockClient(config.roastlockUrl);
  const rateLimiter = new BoundedRateLimiter(config.rateLimitMaxBuckets);
  const service = new TokenRoastService(pool, roastlock, rateLimiter, config, valkey);

  registerRoutes(app, { pool, valkey, roastlock, service, config });

  // Sync real 384-dim Roast Menu topic centroids on startup (best-effort retry)
  try {
    const synced = await syncTableCentroids(pool, roastlock);
    if (synced > 0) {
      app.log.info({ synced }, "Synced Roast Menu VECTOR(384) topic centroids");
    }
  } catch (err) {
    app.log.warn({ err: err instanceof Error ? err.message : String(err) }, "Centroid sync skipped on boot");
  }

  const shutdown = async () => {
    await app.close();
    await pool.end();
    valkey.disconnect();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);

  await app.listen({ host: "0.0.0.0", port: config.port });
  app.log.info({ port: config.port }, "roast-api listening");
}

main().catch((err) => {
  console.error("Fatal roast-api startup error:", err);
  process.exit(1);
});
