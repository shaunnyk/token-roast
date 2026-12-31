/** HTTP client for the air-gapped RoastLock ML service (http://roastlock-ml:8090). */

export interface RoastLockScanRequest {
  body: string;
  extra_fields?: string[];
  topic_centroid?: number[];
  min_similarity: number;
  table_slug: string;
  skip_pii?: boolean;
  skip_ml?: boolean;
}

export interface RoastLockScanResponse {
  allowed: boolean;
  category: "CLEAN" | "SECRET" | "INJECTION" | "CIPHER" | "OFF_TOPIC";
  rule: string;
  hint?: string | null;
  sanitized_body?: string | null;
  pii_redacted_cnt: number;
  topic_score: number;
  latency_ms: number;
}

export class RoastLockBusyError extends Error {
  readonly retryAfter: string;
  constructor(retryAfter = "1") {
    super("RoastLock scan queue busy");
    this.retryAfter = retryAfter;
  }
}

export class RoastLockClient {
  private readonly baseUrl: string;

  constructor(baseUrl: string) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
  }

  async checkReady(): Promise<boolean> {
    try {
      const res = await fetch(`${this.baseUrl}/readyz`, {
        signal: AbortSignal.timeout(2000),
      });
      return res.ok;
    } catch {
      return false;
    }
  }

  async embed(texts: string[]): Promise<number[][]> {
    const res = await fetch(`${this.baseUrl}/embed`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ texts }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) {
      throw new Error(`roastlock-ml /embed failed with HTTP ${res.status}`);
    }
    const data = (await res.json()) as { embeddings: number[][] };
    return data.embeddings;
  }

  async scan(req: RoastLockScanRequest): Promise<RoastLockScanResponse> {
    const res = await fetch(`${this.baseUrl}/scan`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(req),
      signal: AbortSignal.timeout(5000),
    });
    if (res.status === 503) {
      throw new RoastLockBusyError(res.headers.get("retry-after") ?? "1");
    }
    if (!res.ok) {
      throw new Error(`roastlock-ml /scan failed with HTTP ${res.status}`);
    }
    return (await res.json()) as RoastLockScanResponse;
  }

  async scanMeta(fields: string[]): Promise<RoastLockScanResponse> {
    const res = await fetch(`${this.baseUrl}/scan-meta`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ fields }),
      signal: AbortSignal.timeout(5000),
    });
    if (res.status === 503) {
      throw new RoastLockBusyError(res.headers.get("retry-after") ?? "1");
    }
    if (!res.ok) {
      throw new Error(`roastlock-ml /scan-meta failed with HTTP ${res.status}`);
    }
    return (await res.json()) as RoastLockScanResponse;
  }
}
