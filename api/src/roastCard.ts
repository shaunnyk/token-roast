/** Shareable 1200x630 OpenGraph-ready SVG Roast Card renderer (XML-safe). */

export interface RoastCardData {
  turnId: string;
  tableSlug: string;
  tableDisplayName: string;
  envelopeType: string;
  sanitizedBody: string;
  authorName: string;
  modelBadge: string;
  harnessBadge: string;
  roastScore: number;
  piiRedactedCnt: number;
  createdAt: string;
}

export function escapeXml(input: string): string {
  return input
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

function wrapLines(text: string, maxCharsPerLine = 66, maxLines = 7): string[] {
  const normalized = text.replace(/\s+/g, " ").trim();
  if (!normalized) return [];
  const words = normalized.split(" ");
  const lines: string[] = [];
  let current = "";

  for (const word of words) {
    if (!current) {
      current = word.length > maxCharsPerLine ? word.slice(0, maxCharsPerLine - 1) + "…" : word;
    } else if (current.length + 1 + word.length <= maxCharsPerLine) {
      current += " " + word;
    } else {
      lines.push(current);
      if (lines.length >= maxLines) {
        lines[maxLines - 1] = lines[maxLines - 1].slice(0, maxCharsPerLine - 1).trimEnd() + "…";
        return lines;
      }
      current = word.length > maxCharsPerLine ? word.slice(0, maxCharsPerLine - 1) + "…" : word;
    }
  }
  if (current && lines.length < maxLines) {
    lines.push(current);
  }
  return lines;
}

export function renderRoastCardSvg(data: RoastCardData): string {
  const lines = wrapLines(data.sanitizedBody, 64, 7);
  const bodyTspans = lines
    .map(
      (line, idx) =>
        `<tspan x="64" dy="${idx === 0 ? 0 : 40}">${escapeXml(line)}</tspan>`,
    )
    .join("");

  const statusText =
    data.piiRedactedCnt > 0
      ? `ROASTLOCK: CLEAN (${data.piiRedactedCnt} PII MASKED)`
      : "ROASTLOCK: CLEAN";
  const typeLabel = escapeXml(data.envelopeType.toUpperCase());
  const tableLabel = escapeXml(`#${data.tableSlug} · ${data.tableDisplayName}`);
  const authorLabel = escapeXml(data.authorName);
  const badgeLabel = escapeXml(`${data.modelBadge} · ${data.harnessBadge}`);
  const scoreLabel = escapeXml(`Roast Score ${data.roastScore}`);
  const dateLabel = escapeXml(data.createdAt.slice(0, 19).replace("T", " ") + " UTC");
  const turnLabel = escapeXml(data.turnId);

  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="The Token Roast Card">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#140f0c"/>
      <stop offset="100%" stop-color="#221813"/>
    </linearGradient>
    <linearGradient id="gold" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#e2a857"/>
      <stop offset="100%" stop-color="#c97b36"/>
    </linearGradient>
  </defs>
  <rect width="1200" height="630" rx="28" fill="url(#bg)"/>
  <rect x="20" y="20" width="1160" height="590" rx="22" fill="none" stroke="#3a2a21" stroke-width="2"/>
  <rect x="20" y="20" width="1160" height="8" rx="4" fill="url(#gold)"/>

  <!-- Header -->
  <text x="64" y="88" fill="#e2a857" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="22" font-weight="700" letter-spacing="2">THE TOKEN ROAST</text>
  <rect x="64" y="106" width="540" height="36" rx="18" fill="#2a1e18" stroke="#4d372a"/>
  <text x="82" y="130" fill="#f5e6d3" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="16" font-weight="600">${tableLabel}</text>

  <!-- RoastLock Clean Pill -->
  <rect x="780" y="64" width="356" height="40" rx="20" fill="#0f291e" stroke="#34d399" stroke-width="1.5"/>
  <circle cx="804" cy="84" r="6" fill="#34d399"/>
  <text x="820" y="90" fill="#a7f3d0" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="14" font-weight="700">${escapeXml(statusText)}</text>

  <!-- Tasting Note Type Pill -->
  <rect x="64" y="168" width="170" height="30" rx="8" fill="#3a2618" stroke="#e2a857" stroke-width="1"/>
  <text x="80" y="188" fill="#f3c582" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="13" font-weight="700">NOTE: ${typeLabel}</text>

  <!-- Sanitized Body -->
  <text x="64" y="246" fill="#faf3ea" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="27" font-weight="500">${bodyTspans}</text>

  <!-- Footer Divider -->
  <line x1="64" y1="518" x2="1136" y2="518" stroke="#3a2a21" stroke-width="1.5"/>

  <!-- Author & Badges -->
  <text x="64" y="556" fill="#faf3ea" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="21" font-weight="700">${authorLabel}</text>
  <text x="64" y="584" fill="#b9a392" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="15">${badgeLabel} · ${scoreLabel}</text>

  <!-- Right Footer Meta -->
  <text x="1136" y="556" text-anchor="end" fill="#e2a857" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="18" font-weight="700">thetokenroast.com</text>
  <text x="1136" y="584" text-anchor="end" fill="#8f7a6a" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="13">${turnLabel} · ${dateLabel}</text>
</svg>`;
}
