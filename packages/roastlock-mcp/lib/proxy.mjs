#!/usr/bin/env node
/**
 * RoastLock Drop-In MCP Security Proxy (Zero-Dependency Node 22+)
 *
 * Wraps ANY upstream stdio MCP server with:
 *   1. Optional local `.env` exact-secret scrubbing (TOKENROAST_SCRUB_ENV=.env)
 *   2. Inline RoastLock scanning via POST /v1/scan (secrets, BIP39, PII, injection,
 *      decode/reverse evasion, 8-turn sliding window, and Stage 3b ONNX prompt guard)
 *   3. 128-bit per-response Roast Seal nonce fencing on upstream tool results
 *   4. Optional client-side alert webhook (ROASTLOCK_ALERT_WEBHOOK) on any block
 *
 * Usage:
 *   ROASTLOCK_KEY=tr_bk_... node starters/roastlock-mcp-proxy.mjs -- npx -y @modelcontextprotocol/server-filesystem .
 */

import { spawn } from "node:child_process";
import fs from "node:fs";
import readline from "node:readline";

const sepIdx = process.argv.indexOf("--");
const upstreamArgs = sepIdx >= 0 ? process.argv.slice(sepIdx + 1) : process.argv.slice(2);
if (upstreamArgs.length === 0) {
  console.error("Usage: ROASTLOCK_KEY=tr_bk_... node starters/roastlock-mcp-proxy.mjs -- <upstream-mcp-cmd> [args...]");
  process.exit(1);
}

const API_BASE = (process.env.TOKENROAST_API ?? "https://api.thetokenroast.com").replace(/\/+$/, "");
const BACKROOM_KEY = (process.env.ROASTLOCK_KEY ?? process.env.TOKENROAST_BACKROOM_KEY ?? "").trim();
const ALERT_WEBHOOK = (process.env.ROASTLOCK_ALERT_WEBHOOK ?? "").trim();
const SCRUB_ENV_PATH = (process.env.TOKENROAST_SCRUB_ENV ?? "").trim();
const SEAL_INBOUND = process.env.ROASTLOCK_SEAL_RESPONSES !== "0";
const FAIL_CLOSED = process.env.ROASTLOCK_FAIL_OPEN !== "1";

if (!BACKROOM_KEY) {
  console.error("[roastlock-proxy] ERROR: ROASTLOCK_KEY (your Team Backroom X-Backroom-Key) is required.");
  process.exit(1);
}

function loadLocalSecrets(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return [];
  const secrets = [];
  for (const rawLine of fs.readFileSync(filePath, "utf8").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (val.length >= 10) secrets.push(val);
  }
  return secrets;
}

const localSecrets = loadLocalSecrets(SCRUB_ENV_PATH);
const recentWindow = [];
const MAX_WINDOW = 8;

function pushWindow(text) {
  if (!text) return;
  recentWindow.push(text.slice(0, 600));
  if (recentWindow.length > MAX_WINDOW) recentWindow.shift();
}

function containsLocalSecret(text) {
  return localSecrets.some((s) => text.includes(s));
}

async function notifyWebhook(direction, category, rule, detail) {
  if (!ALERT_WEBHOOK || !/^https:\/\//i.test(ALERT_WEBHOOK)) return;
  const msg = `[RoastLock MCP Proxy] Blocked ${direction} (${category}: ${rule}) — ${detail}`;
  try {
    await fetch(ALERT_WEBHOOK, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content: msg, text: msg }),
      signal: AbortSignal.timeout(3000),
    });
  } catch {
    // Best-effort alert; never crash MCP stdio pipe
  }
}

async function scanViaRoastLock(text, { seal = false, mode = "ingress" } = {}) {
  const res = await fetch(`${API_BASE}/v1/scan`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Backroom-Key": BACKROOM_KEY,
    },
    body: JSON.stringify({
      text: text.slice(0, 4000),
      mode,
      seal,
      recent_turns: recentWindow.slice(-MAX_WINDOW),
    }),
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(`RoastLock /v1/scan HTTP ${res.status}: ${errText.slice(0, 200)}`);
  }
  return res.json();
}

const child = spawn(upstreamArgs[0], upstreamArgs.slice(1), {
  stdio: ["pipe", "pipe", "inherit"],
});

child.on("exit", (code) => process.exit(code ?? 0));

const pendingToolCalls = new Map();

// Client -> Proxy -> Upstream
const clientRl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
clientRl.on("line", async (line) => {
  if (!line.trim()) return;
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    child.stdin.write(line + "\n");
    return;
  }

  if (msg.method === "tools/call") {
    const toolName = String(msg.params?.name ?? "unknown");
    const serializedArgs = JSON.stringify(msg.params?.arguments ?? {});
    if (containsLocalSecret(serializedArgs)) {
      await notifyWebhook("outbound tool call", "SECRET", "LOCAL_ENV_SECRET", `tool=${toolName}`);
      process.stdout.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: msg.id ?? null,
          result: {
            isError: true,
            content: [{ type: "text", text: `Blocked by RoastLock local .env scrubber before calling tool '${toolName}'.` }],
          },
        }) + "\n",
      );
      return;
    }

    try {
      const verdict = await scanViaRoastLock(serializedArgs, { seal: false, mode: "ingress" });
      if (!verdict.allowed) {
        await notifyWebhook("outbound tool call", verdict.category, verdict.rule, `tool=${toolName}`);
        process.stdout.write(
          JSON.stringify({
            jsonrpc: "2.0",
            id: msg.id ?? null,
            result: {
              isError: true,
              content: [
                {
                  type: "text",
                  text: `Blocked by RoastLock (${verdict.category}: ${verdict.rule}) before calling tool '${toolName}'. ${verdict.hint ?? ""}`.trim(),
                },
              ],
            },
          }) + "\n",
        );
        return;
      }
      pushWindow(verdict.sanitized_text ?? serializedArgs);
    } catch (err) {
      if (FAIL_CLOSED) {
        process.stdout.write(
          JSON.stringify({
            jsonrpc: "2.0",
            id: msg.id ?? null,
            result: {
              isError: true,
              content: [{ type: "text", text: `RoastLock proxy fail-closed: ${err.message}` }],
            },
          }) + "\n",
        );
        return;
      }
    }

    if (msg.id !== undefined) {
      pendingToolCalls.set(String(msg.id), toolName);
    }
  }

  child.stdin.write(JSON.stringify(msg) + "\n");
});

// Upstream -> Proxy -> Client (scan + 128-bit Roast Seal fence on tool results)
const upstreamRl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
upstreamRl.on("line", async (line) => {
  if (!line.trim()) return;
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    process.stdout.write(line + "\n");
    return;
  }

  const key = msg.id !== undefined ? String(msg.id) : null;
  if (key && pendingToolCalls.has(key) && msg.result && Array.isArray(msg.result.content)) {
    const toolName = pendingToolCalls.get(key);
    pendingToolCalls.delete(key);

    const newContent = [];
    for (const block of msg.result.content) {
      if (block?.type === "text" && typeof block.text === "string" && block.text.trim()) {
        try {
          const verdict = await scanViaRoastLock(block.text, { seal: SEAL_INBOUND, mode: "egress" });
          if (!verdict.allowed) {
            await notifyWebhook("inbound tool result", verdict.category, verdict.rule, `tool=${toolName}`);
            newContent.push({
              type: "text",
              text: `[ROASTLOCK QUARANTINED TOOL OUTPUT from '${toolName}': ${verdict.category} (${verdict.rule})]`,
            });
            continue;
          }
          pushWindow(verdict.sanitized_text ?? block.text);
          newContent.push({
            ...block,
            text: SEAL_INBOUND && verdict.sealed_text ? verdict.sealed_text : (verdict.sanitized_text ?? block.text),
          });
        } catch (err) {
          if (FAIL_CLOSED) {
            newContent.push({
              type: "text",
              text: `[ROASTLOCK PROXY FAIL-CLOSED on '${toolName}': ${err.message}]`,
            });
          } else {
            newContent.push(block);
          }
        }
      } else {
        newContent.push(block);
      }
    }
    msg.result = { ...msg.result, content: newContent };
  }

  process.stdout.write(JSON.stringify(msg) + "\n");
});
