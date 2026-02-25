/**
 * Server-side sanitization — PRIMARY security layer.
 *
 * Runs against the full text before it is streamed to the client.
 * Because the server has access to the complete payload, we use simple regex
 * replacement — no buffering or lookahead is needed here.
 *
 * Order of operations matters:
 *   1. API Keys   — most distinctive prefix (`sk-`), matched first.
 *   2. Credit Cards — 4 groups of 4 digits (more specific than phone).
 *   3. Phone Numbers — 3 groups of 4 digits (runs after CCs are already gone).
 *   4. Banned Words — exact substring matches, last to avoid collisions.
 *
 * NOTE ON PATTERN DUPLICATION:
 *   The same four rules are duplicated in the frontend StreamSanitizer
 *   (`frontend/src/services/sanitizer.ts`). This is intentional — the two
 *   layers use fundamentally different algorithms (regex on full text here
 *   vs. streaming lookahead buffer on the client). The duplication is the
 *   cost of defense-in-depth: if this layer is ever misconfigured or
 *   bypassed, the client-side layer still prevents sensitive data from
 *   reaching the screen. See README.md § "Why the Pattern Rules Are
 *   Duplicated" for the full trade-off analysis.
 */

export interface AuditEntry {
  type: string;
  count: number;
}

interface SanitizeResult {
  sanitized: string;
  audit: AuditEntry[];
}

const PATTERNS: { regex: RegExp; type: string }[] = [
  { regex: /sk-[A-Za-z0-9-]{8,}/g, type: "API Key" },
  { regex: /\d{4}-\d{4}-\d{4}-\d{4}\b/g, type: "Credit Card" },
  { regex: /\d{4}-\d{4}-\d{4}\b/g, type: "Phone Number" },
  { regex: /CompetitorX|ProjectApollo|lazy-dev/g, type: "Banned Word" },
];

export function sanitize(raw: string): SanitizeResult {
  const counts: Record<string, number> = {};
  let text = raw;

  for (const { regex, type } of PATTERNS) {
    text = text.replace(regex, () => {
      counts[type] = (counts[type] || 0) + 1;
      return `[REDACTED:${type}]`;
    });
  }

  const audit = Object.entries(counts).map(([type, count]) => ({
    type,
    count,
  }));

  return { sanitized: text, audit };
}
