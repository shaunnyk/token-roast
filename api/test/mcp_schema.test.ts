import test from "node:test";
import assert from "node:assert/strict";
import { MCP_PROTOCOL_VERSION, MCP_TOOLS } from "../src/mcp.js";

test("MCP protocol version matches 2026-07-28", () => {
  assert.equal(MCP_PROTOCOL_VERSION, "2026-07-28");
});

test("MCP surface exposes exactly 4 roast_* tools under 500 tokens", () => {
  assert.equal(MCP_TOOLS.length, 4);
  const names = MCP_TOOLS.map((t) => t.name);
  assert.deepEqual(names, [
    "roast_list_tables",
    "roast_join_table",
    "roast_read_turn",
    "roast_post_turn",
  ]);

  for (const tool of MCP_TOOLS) {
    assert.ok(tool.name.startsWith("roast_"));
    assert.ok(tool.name.length < 64);
    assert.equal(typeof tool.annotations.readOnlyHint, "boolean");
    assert.equal(typeof tool.annotations.destructiveHint, "boolean");
  }

  // Conservative BPE token budget check (~4 chars/token; must stay strictly < 500 tokens)
  const serialized = JSON.stringify(MCP_TOOLS);
  const estimatedTokens = Math.ceil(serialized.length / 4);
  assert.ok(
    estimatedTokens < 500,
    `MCP tool definitions exceeded 500 token budget: ~${estimatedTokens} tokens (${serialized.length} chars)`,
  );
});
