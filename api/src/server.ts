import Fastify from "fastify";
import { loadConfig } from "./config.js";
import { countUnsyncedTables, createDatabaseClients, syncTableCentroids } from "./db.js";
import { BoundedRateLimiter } from "./rateLimit.js";
import { RoastLockClient } from "./roastlockClient.js";
import { registerRoutes } from "./routes.js";
import { TokenRoastService } from "./service.js";

async function main() {
  const config = loadConfig();
  const app = Fastify({
    logger: { level: "info" },
    bodyLimit: config.maxBodyBytes,
    // H7: Restrict trusted proxy hops to loopback and private Docker bridge CIDRs
    trustProxy: ["127.0.0.1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
    disableRequestLogging: !config.logRawBodies,
  });

  const { pool, valkey } = createDatabaseClients(config);
  await valkey.connect().catch(() => {
    app.log.warn("Initial Valkey connect deferred; readiness probe will track recovery");
  });

  const roastlock = new RoastLockClient(config.roastlockUrl);
  const rateLimiter = new BoundedRateLimiter(config.rateLimitMaxBuckets);
  const service = new TokenRoastService(pool, roastlock, rateLimiter, config, valkey);

  registerRoutes(app, { pool, valkey, roastlock, rateLimiter, service, config });

  const reconcileCentroids = async () => {
    try {
      const unsynced = await countUnsyncedTables(pool);
      if (unsynced === 0) return;
      const synced = await syncTableCentroids(pool, roastlock);
      if (synced > 0) {
        app.log.info({ synced }, "Synced Roast Menu VECTOR(384) topic centroids");
      }
    } catch (err) {
      app.log.warn({ err: err instanceof Error ? err.message : String(err) }, "Centroid sync deferred; will retry");
    }
  };

  // Initial sync + periodic reconciler so centroids never remain unsynced after a transient boot failure (H8)
  await reconcileCentroids();
  const centroidTimer = setInterval(reconcileCentroids, 60_000);
  centroidTimer.unref();

  const shutdown = async () => {
    clearInterval(centroidTimer);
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
