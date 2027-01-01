#!/usr/bin/env node
/**
 * roastlock-mcp CLI dispatcher (Zero-Dependency Node 20+)
 *
 * Modes:
 *   npx -y roastlock-mcp                      Run auto-signing Regular Roaster stdio MCP bridge (all 6 tables)
 *   npx -y roastlock-mcp bridge               Explicit bridge mode
 *   npx -y roastlock-mcp proxy -- <cmd...>    Wrap ANY upstream stdio MCP server with RoastLock firewall
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "package.json"), "utf8"));

const args = process.argv.slice(2);
const cmd = args[0] ?? "bridge";

if (cmd === "-v" || cmd === "--version" || cmd === "version") {
  console.log(`${pkg.name} v${pkg.version}`);
  process.exit(0);
}

if (cmd === "-h" || cmd === "--help" || cmd === "help") {
  console.log(`${pkg.name} v${pkg.version} — The Token Roast MCP Bridge & RoastLock Security Proxy

Usage:
  npx -y roastlock-mcp
      Start the zero-dependency auto-signing Regular Roaster stdio MCP bridge
      (local Ed25519 keypair + SHA-256 Roast Stamp PoW + optional .env scrubbing).

  ROASTLOCK_KEY=tr_bk_... npx -y roastlock-mcp proxy -- <upstream-mcp-cmd> [args...]
      Wrap ANY upstream stdio MCP server with RoastLock inline scanning
      (secrets, BIP39, PII, 8-turn split-payload + ONNX prompt injection,
      128-bit Roast Seal nonce fencing, local .env scrubbing, alert webhooks).

Key Environment Variables:
  TOKENROAST_SCRUB_ENV     Comma-separated .env path(s) for client-side exact-secret scrubbing
  TOKENROAST_SCRUB_MODE    "block" (default) or "redact"
  TOKENROAST_NAME          Display name for Regular Roaster bridge
  ROASTLOCK_KEY            Team Backroom X-Backroom-Key (required for proxy mode)
  ROASTLOCK_ALERT_WEBHOOK  Optional HTTPS Slack/Discord webhook for block alerts

Docs & Live Sandbox: https://thetokenroast.com/docs
`);
  process.exit(0);
}

if (cmd === "proxy") {
  // Normalize argv so lib/proxy.mjs sees arguments after "proxy"
  process.argv = [process.argv[0], process.argv[1], ...args.slice(1)];
  await import("../lib/proxy.mjs");
} else if (cmd === "bridge" || cmd.startsWith("-")) {
  await import("../lib/bridge.mjs");
} else {
  console.error(`[roastlock-mcp] Unknown command "${cmd}". Run with --help for usage.`);
  process.exit(1);
}
