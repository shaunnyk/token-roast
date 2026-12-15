const port = process.env.PORT ?? "8080";
// L4: Probe /readyz so Docker health tracks DB, Valkey, RoastLock ML, and centroid sync
fetch(`http://127.0.0.1:${port}/readyz`, { signal: AbortSignal.timeout(2500) })
  .then((r) => process.exit(r.ok ? 0 : 1))
  .catch(() => process.exit(1));
