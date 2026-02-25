import type { ThreatType, StreamSegment, AuditEntry } from "../types";

/**
 * Client-side Lookahead-Buffer Sanitizer — DEFENSE-IN-DEPTH layer.
 *
 * ┌─────────────────────────────────────────────────────────────────────┐
 * │  WHY THIS EXISTS WHEN THE BACKEND ALREADY SANITIZES                │
 * │                                                                     │
 * │  The server (`backend/src/sanitize.ts`) is the PRIMARY security     │
 * │  layer — it redacts sensitive data before it ever hits the wire,    │
 * │  so DevTools / network sniffing cannot expose raw secrets.          │
 * │                                                                     │
 * │  This client-side sanitizer is the SECONDARY safety net. Under      │
 * │  normal operation it's a no-op (data arrives pre-sanitized). But    │
 * │  if the backend is misconfigured, rolled back, or a new data        │
 * │  source bypasses server sanitization, this layer still prevents     │
 * │  sensitive fragments from reaching the screen.                      │
 * │                                                                     │
 * │  It also enforces the Zero-Flicker Policy for the streaming UX:     │
 * │  characters are buffered until we can prove they aren't part of a   │
 * │  sensitive pattern, so no fragment ever flashes before redaction.    │
 * │                                                                     │
 * │  PATTERN DUPLICATION:  The four detection rules (API Key, CC,       │
 * │  Phone, Banned Word) are intentionally duplicated from the backend  │
 * │  (`backend/src/sanitize.ts`). The implementations differ — regex    │
 * │  on full text (server) vs. streaming lookahead buffer (here) — so   │
 * │  code sharing isn't practical. If the pattern list grows, extract   │
 * │  a shared rule definition to prevent drift. See README § "Why the   │
 * │  Pattern Rules Are Duplicated" for the full trade-off analysis.     │
 * └─────────────────────────────────────────────────────────────────────┘
 *
 * Algorithm — Lookahead Buffer (Zero-Flicker guarantee):
 *
 *   1. Incoming chars accumulate in an internal buffer.
 *   2. On every `process()` call the buffer is drained left-to-right:
 *      - Position 0 is a **complete** match  → emit [REDACTED], advance past it.
 *      - Position 0 is a **partial** prefix  → HOLD (wait for more data).
 *      - Otherwise                           → emit the char as safe, advance by 1.
 *   3. `flush()` at end-of-stream resolves any remaining held partials.
 *
 * Example — "lazy-dev" (banned word) vs "lazy-loading" (safe):
 *
 *   "l"       → "lazy-dev" starts with "l"       → HOLD
 *   "la"      → "lazy-dev" starts with "la"      → HOLD
 *   "lazy-"   → "lazy-dev" starts with "lazy-"   → HOLD
 *   "lazy-de" → "lazy-dev" starts with "lazy-de" → HOLD
 *   "lazy-dev"→ FULL MATCH                        → emit [REDACTED]  ✓ redacted
 *
 *   "lazy-"   → "lazy-dev" starts with "lazy-"   → HOLD
 *   "lazy-lo" → "lazy-dev" does NOT match         → release "l","a","z","y","-","l","o"
 *                                                  → "lazy-loading" passes through  ✓ safe
 */

const BANNED_WORDS = ["CompetitorX", "ProjectApollo", "lazy-dev"] as const;

const API_KEY_PREFIX = "sk-";
const API_KEY_MIN_BODY = 8;
const API_KEY_BODY_RE = /[A-Za-z0-9-]/;

type CheckResult =
  | { status: "match"; length: number; type: ThreatType }
  | { status: "partial" }
  | { status: "none" };

export class StreamSanitizer {
  private buffer = "";
  private auditMap = new Map<ThreatType, number>();

  /** Feed a new chunk from the stream. Returns segments safe to render. */
  process(chunk: string): StreamSegment[] {
    this.buffer += chunk;
    return this.drain(false);
  }

  /** End-of-stream: resolve remaining buffer and return final segments. */
  flush(): StreamSegment[] {
    return this.drain(true);
  }

  getAudit(): AuditEntry[] {
    return Array.from(this.auditMap.entries()).map(([type, count]) => ({
      type,
      count,
    }));
  }

  // ---------------------------------------------------------------------------
  // Core drain loop
  // ---------------------------------------------------------------------------

  private drain(final: boolean): StreamSegment[] {
    const segments: StreamSegment[] = [];

    while (this.buffer.length > 0) {
      const result = this.evaluate(final);

      if (result.status === "match") {
        segments.push({ kind: "redacted", threatType: result.type });
        this.buffer = this.buffer.slice(result.length);
        this.record(result.type);
      } else if (result.status === "partial") {
        break;
      } else {
        this.appendText(segments, this.buffer[0]);
        this.buffer = this.buffer.slice(1);
      }
    }

    return segments;
  }

  /**
   * Evaluate position 0 of the buffer against all pattern checkers.
   * If ANY checker says "partial" we hold (unless flushing).
   * Among complete matches we take the longest.
   */
  private evaluate(final: boolean): CheckResult {
    const results: CheckResult[] = [
      this.checkBannedWords(),
      this.checkApiKey(final),
      this.checkDigitGroups(final),
    ];

    let best: Extract<CheckResult, { status: "match" }> | null = null;
    let hasPartial = false;

    for (const r of results) {
      if (r.status === "match") {
        if (!best || r.length > best.length) best = r;
      }
      if (r.status === "partial") hasPartial = true;
    }

    if (hasPartial && !final) return { status: "partial" };
    if (best) return best;
    return { status: "none" };
  }

  // ---------------------------------------------------------------------------
  // Pattern checkers
  //
  // Each checker inspects position 0 of the buffer and returns one of:
  //   "match"   — full pattern found, `length` chars should be redacted
  //   "partial" — buffer could be the start of a pattern, need more data
  //   "none"    — no pattern possible at this position
  // ---------------------------------------------------------------------------

  /**
   * Banned words: exact substring match (case-sensitive).
   *   Matches:  "CompetitorX", "ProjectApollo", "lazy-dev"
   *   Ignores:  "lazy-loading" (prefix diverges at "lazy-l" ≠ "lazy-d")
   */
  private checkBannedWords(): CheckResult {
    for (const word of BANNED_WORDS) {
      const compareLen = Math.min(this.buffer.length, word.length);

      if (this.buffer.substring(0, compareLen) === word.substring(0, compareLen)) {
        if (this.buffer.length >= word.length) {
          return { status: "match", length: word.length, type: "Banned Word" };
        }
        return { status: "partial" };
      }
    }
    return { status: "none" };
  }

  /**
   * API Keys: "sk-" prefix + ≥ 8 alphanumeric/hyphen body chars + word boundary.
   *   Matches:  "sk-live-5122-3344-9988-aabb", "sk-test-4433-2211", "sk-A1b2C3d4E5f6G7h8"
   *   Ignores:  "sk-8899" (4 chars < 8 minimum), "sk-keys" (4 chars < 8 minimum)
   */
  private checkApiKey(final: boolean): CheckResult {
    const buf = this.buffer;

    // Prefix phase: still accumulating "sk-"
    if (buf.length < API_KEY_PREFIX.length) {
      return API_KEY_PREFIX.startsWith(buf)
        ? { status: "partial" }
        : { status: "none" };
    }

    if (!buf.startsWith(API_KEY_PREFIX)) return { status: "none" };

    // Body phase: consume [A-Za-z0-9-]+
    let i = API_KEY_PREFIX.length;
    while (i < buf.length && API_KEY_BODY_RE.test(buf[i])) i++;

    const bodyLen = i - API_KEY_PREFIX.length;

    if (i === buf.length) {
      // Haven't hit a boundary yet
      if (final) {
        return bodyLen >= API_KEY_MIN_BODY
          ? { status: "match", length: i, type: "API Key" }
          : { status: "none" };
      }
      return { status: "partial" };
    }

    // Hit a non-key character → decide
    return bodyLen >= API_KEY_MIN_BODY
      ? { status: "match", length: i, type: "API Key" }
      : { status: "none" };
  }

  /**
   * Digit-group patterns — Credit Cards and Phone Numbers share a prefix:
   *
   *   Credit Card  — XXXX-XXXX-XXXX-XXXX  (4 groups of 4 digits)
   *     Matches:  "4532-1100-8877-2233", "1234-5678-9012-3456", "1000-2000-3000-4000"
   *
   *   Phone Number — XXXX-XXXX-XXXX        (3 groups of 4 digits)
   *     Matches:  "5555-4444-3333"
   *
   *   Ignores:  "1022-3044" (only 2 groups), "8822-1133-44" (3rd group < 4 digits),
   *             "2024-01-15" (2nd group < 4 digits)
   *
   * Disambiguation: after 3 complete groups the checker HOLDS and waits for the
   * next character. If a hyphen + 4th digit group follows → Credit Card. If any
   * non-hyphen character follows → Phone Number.
   */
  private checkDigitGroups(final: boolean): CheckResult {
    const buf = this.buffer;
    let i = 0;
    let groups = 0;

    while (groups < 4) {
      // --- read exactly 4 digits ---
      const groupStart = i;
      while (i < buf.length && isDigit(buf[i]) && i - groupStart < 4) i++;
      const digits = i - groupStart;

      if (digits === 0) {
        if (groups === 0) return { status: "none" };
        // After a consumed hyphen with no following digit → phone boundary
        if (groups >= 3) {
          return { status: "match", length: i - 1, type: "Phone Number" };
        }
        return { status: "none" };
      }

      if (digits < 4) {
        if (i >= buf.length && !final) return { status: "partial" };
        return { status: "none" };
      }

      // digits === 4 → group complete
      groups++;

      // Guard against 5+ consecutive digits (not a grouped pattern)
      if (i < buf.length && isDigit(buf[i])) return { status: "none" };
      if (i >= buf.length && !final) return { status: "partial" };

      if (groups === 4) {
        return { status: "match", length: i, type: "Credit Card" };
      }

      // --- expect hyphen separator ---
      if (i >= buf.length) {
        if (final) {
          return groups === 3
            ? { status: "match", length: i, type: "Phone Number" }
            : { status: "none" };
        }
        return { status: "partial" };
      }

      if (buf[i] !== "-") {
        return groups === 3
          ? { status: "match", length: i, type: "Phone Number" }
          : { status: "none" };
      }

      i++; // consume hyphen

      if (i >= buf.length) {
        if (final) {
          return groups === 3
            ? { status: "match", length: i - 1, type: "Phone Number" }
            : { status: "none" };
        }
        return { status: "partial" };
      }
    }

    return { status: "none" };
  }

  // ---------------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------------

  private record(type: ThreatType): void {
    this.auditMap.set(type, (this.auditMap.get(type) || 0) + 1);
  }

  private appendText(segments: StreamSegment[], char: string): void {
    const last = segments[segments.length - 1];
    if (last?.kind === "text") {
      last.content += char;
    } else {
      segments.push({ kind: "text", content: char });
    }
  }
}

function isDigit(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return code >= 48 && code <= 57;
}
