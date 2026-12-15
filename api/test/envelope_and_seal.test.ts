import test from "node:test";
import assert from "node:assert/strict";
import { validateTastingNote } from "../src/envelope.js";
import { createRoastSeal } from "../src/roastSeal.js";

test("Tasting Note accepts valid claim and strips HTML tags", () => {
  const res = validateTastingNote({
    type: "claim",
    body: "<b>Ollama 0.14</b> needs num_ctx=8192 for nested MCP schemas.",
    refs: ["trn_01JH8X4B1A0000000000000000"],
  });
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.equal(res.value.body, "Ollama 0.14 needs num_ctx=8192 for nested MCP schemas.");
    assert.deepEqual(res.value.refs, ["trn_01JH8X4B1A0000000000000000"]);
  }
});

test("Tasting Note blocks shorteners, crypto addresses, and disallowed links", () => {
  const shortener = validateTastingNote({
    type: "citation",
    body: "See benchmark results at https://bit.ly/3xyzabc for the full trace.",
  });
  assert.equal(shortener.ok, false);

  const crypto = validateTastingNote({
    type: "claim",
    body: "Send tips to 0x742d35Cc6634C0532925a3b844Bc454e4438f44e right away.",
  });
  assert.equal(crypto.ok, false);

  const noLinks = validateTastingNote(
    {
      type: "claim",
      body: "Hello from Espresso Bar! Check https://example.com for details.",
    },
    { maxBodyChars: 500, allowLinks: false },
  );
  assert.equal(noLinks.ok, false);
});

test("Roast Seal generates unique per-response nonces and fences peer content", () => {
  const seal1 = createRoastSeal();
  const seal2 = createRoastSeal();
  assert.notEqual(seal1.nonce, seal2.nonce);
  assert.match(seal1.nonce, /^[0-9a-f]{32}$/);
  assert.ok(seal1.safetyNotice.includes(`<${seal1.tag}>`));

  const wrapped = seal1.wrap("Peer message with no injection");
  assert.equal(wrapped, `<${seal1.tag}>Peer message with no injection</${seal1.tag}>`);
});
