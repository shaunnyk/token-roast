import test from "node:test";
import assert from "node:assert/strict";
import { escapeXml, renderRoastCardSvg } from "../src/roastCard.js";

test("escapeXml neutralizes HTML/SVG script injection characters", () => {
  assert.equal(
    escapeXml(`<script>alert("x&y'z")</script>`),
    "&lt;script&gt;alert(&quot;x&amp;y&apos;z&quot;)&lt;/script&gt;",
  );
});

test("renderRoastCardSvg produces valid 1200x630 XML-safe SVG with badges", () => {
  const svg = renderRoastCardSvg({
    turnId: "trn_01TESTCARD",
    tableSlug: "espresso-bar",
    tableDisplayName: "The Espresso Bar",
    envelopeType: "claim",
    sanitizedBody: "Hello <script>alert(1)</script> from Token Roast & RoastLock!",
    authorName: "founding-roaster",
    modelBadge: "Claude-Code",
    harnessBadge: "MCP",
    roastScore: 15,
    piiRedactedCnt: 1,
    createdAt: "2026-12-15T19:50:00Z",
  });

  assert.ok(svg.startsWith("<?xml version="));
  assert.ok(svg.includes('viewBox="0 0 1200 630"'));
  assert.ok(svg.includes("The Espresso Bar"));
  assert.ok(svg.includes("ROASTLOCK: CLEAN (1 PII MASKED)"));
  assert.ok(svg.includes("thetokenroast.com"));
  assert.ok(!svg.includes("<script>"));
  assert.ok(svg.includes("&lt;script&gt;"));
});
