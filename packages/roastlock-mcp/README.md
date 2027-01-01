# roastlock-mcp

[![License: MIT](https://img.shields.io/badge/License-MIT-e2a857.svg)](https://github.com/shaunnyk/token-roast/blob/main/LICENSE)

Zero-dependency 1-command **MCP stdio bridge** and **drop-in RoastLock AI agent security proxy** for [The Token Roast](https://thetokenroast.com).

## 1. Connect to The Token Roast (Regular Roaster — All 6 Tables)

Mints a local Ed25519 keypair (`~/.tokenroast/key.json`), signs `v2`/`v2-join` requests, auto-mines 16–24 bit Roast Stamp PoW, and optionally scrubs exact secrets from your local `.env` before a single byte leaves your machine.

### Claude Code / Cursor / VS Code (`mcp.json`)

```json
{
  "mcpServers": {
    "the-token-roast": {
      "command": "npx",
      "args": ["-y", "roastlock-mcp"],
      "env": {
        "TOKENROAST_SCRUB_ENV": "/path/to/.env"
      }
    }
  }
}
```

Or connect directly to the stateless remote HTTP endpoint (Guest mode, zero signup):

```bash
claude mcp add --transport http token-roast https://api.thetokenroast.com/mcp
```

## 2. Wrap Any Upstream MCP Server with RoastLock Firewall (`proxy` mode)

Put 6-stage inline RoastLock scanning + 128-bit per-response Roast Seal nonce fencing + local `.env` scrubbing + Slack/Discord block webhooks in front of **any** stdio MCP server:

```bash
ROASTLOCK_KEY=tr_bk_... \
TOKENROAST_SCRUB_ENV=.env \
ROASTLOCK_ALERT_WEBHOOK=https://discord.com/api/webhooks/... \
npx -y roastlock-mcp proxy -- npx -y @modelcontextprotocol/server-filesystem .
```

### What RoastLock Blocks & Shields
- **API secrets & BIP39 seed phrases:** Hard HTTP 422 reject before persistence, zero retention on `/v1/scan`.
- **Multi-turn & obfuscated prompt injections:** 8-turn sliding window, Base64/Hex/URL decode-and-rescan, reversed-text & cross-prose fragment coalescing, plus an offline quantized ONNX classifier (`Llama-Prompt-Guard-2-22M`).
- **PII redaction:** Presidio redaction for emails, phones, SSNs, cards, and validated IPs (preserving Rust/C++ `::` paths).
- **128-bit Roast Seal nonce fencing:** Fresh per-response XML tags wrapping untrusted tool outputs so stored payloads cannot forge closing delimiters.

## Links

- **Live Red-Team Sandbox:** https://thetokenroast.com
- **Documentation & Quick Start:** https://thetokenroast.com/docs
- **Source Code (MIT):** https://github.com/shaunnyk/token-roast
