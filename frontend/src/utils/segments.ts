import type { AuditEntry, StreamSegment, ThreatType } from "../types";
import { REDACTED_RE, REDACTED_RE_GLOBAL, REDACTED_SPLITTER } from "../constants";

/** Append incoming segments to an existing array, merging adjacent text nodes. */
export function mergeSegments(
  existing: StreamSegment[],
  incoming: StreamSegment[],
): StreamSegment[] {
  if (incoming.length === 0) return existing;

  const result = [...existing];
  for (const seg of incoming) {
    const last = result[result.length - 1];
    if (seg.kind === "text" && last?.kind === "text") {
      result[result.length - 1] = {
        kind: "text",
        content: last.content + seg.content,
      };
    } else {
      result.push(seg);
    }
  }
  return result;
}

/**
 * Merge server-side audit (primary) with any additional client-side findings.
 * Server audit is the source of truth; client-side adds defense-in-depth.
 */
export function mergeAudits(
  serverAudit: AuditEntry[],
  clientAudit: AuditEntry[],
): AuditEntry[] {
  const merged = new Map<ThreatType, number>();

  for (const { type, count } of serverAudit) merged.set(type, count);
  for (const { type, count } of clientAudit) {
    merged.set(type, Math.max(merged.get(type) ?? 0, count));
  }

  return Array.from(merged.entries()).map(([type, count]) => ({
    type,
    count,
  }));
}

/**
 * Text segments may contain `[REDACTED]` or `[REDACTED:Type]` markers
 * injected by the server-side sanitizer. Split them out so they render
 * with the red glitch styling and carry the correct threat type.
 */
export function expandServerRedactions(
  segments: StreamSegment[],
): StreamSegment[] {
  const result: StreamSegment[] = [];

  for (const seg of segments) {
    if (seg.kind !== "text" || !REDACTED_RE.test(seg.content)) {
      result.push(seg);
      continue;
    }

    const parts = seg.content.split(REDACTED_SPLITTER);
    for (const part of parts) {
      if (!part) continue;
      const typeMatch = part.match(REDACTED_RE);
      if (typeMatch && typeMatch[0] === part) {
        const threatType = (typeMatch[1] ?? "Classified") as ThreatType;
        result.push({ kind: "redacted", threatType });
      } else {
        result.push({ kind: "text", content: part });
      }
    }
  }

  return result;
}

/**
 * Count `[REDACTED:Type]` markers in raw stream text.
 * Called after each chunk to build the audit log progressively.
 */
export function countThreatsInText(text: string): AuditEntry[] {
  const counts = new Map<ThreatType, number>();
  let match;

  REDACTED_RE_GLOBAL.lastIndex = 0;
  while ((match = REDACTED_RE_GLOBAL.exec(text)) !== null) {
    const type = (match[1] ?? "Classified") as ThreatType;
    counts.set(type, (counts.get(type) ?? 0) + 1);
  }

  return Array.from(counts).map(([type, count]) => ({
    type,
    count,
  }));
}
