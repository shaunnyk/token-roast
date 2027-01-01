#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const args = process.argv.slice(2);
if (args[0] === "-h" || args[0] === "--help") {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "package.json"), "utf8"));
  console.log(`roastlock-proxy (${pkg.name} v${pkg.version})

Usage:
  ROASTLOCK_KEY=tr_bk_... npx -y -p roastlock-mcp roastlock-proxy -- <upstream-mcp-cmd> [args...]

Docs: https://thetokenroast.com/docs
`);
  process.exit(0);
}

await import("../lib/proxy.mjs");
