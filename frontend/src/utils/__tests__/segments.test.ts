import { describe, it, expect } from "vitest";
import {
  mergeSegments,
  mergeAudits,
  expandServerRedactions,
  countThreatsInText,
} from "../segments";
import type { StreamSegment, AuditEntry } from "../../types";

// ---------------------------------------------------------------------------
// mergeSegments
// ---------------------------------------------------------------------------

describe("mergeSegments", () => {
  it("returns existing array when incoming is empty", () => {
    const existing: StreamSegment[] = [{ kind: "text", content: "abc" }];
    expect(mergeSegments(existing, [])).toEqual(existing);
  });

  it("merges adjacent text segments", () => {
    const existing: StreamSegment[] = [{ kind: "text", content: "ab" }];
    const incoming: StreamSegment[] = [{ kind: "text", content: "cd" }];
    const result = mergeSegments(existing, incoming);
    expect(result).toEqual([{ kind: "text", content: "abcd" }]);
  });

  it("keeps redacted segments separate", () => {
    const existing: StreamSegment[] = [{ kind: "text", content: "before " }];
    const incoming: StreamSegment[] = [
      { kind: "redacted", threatType: "API Key" },
      { kind: "text", content: " after" },
    ];
    const result = mergeSegments(existing, incoming);
    expect(result).toEqual([
      { kind: "text", content: "before " },
      { kind: "redacted", threatType: "API Key" },
      { kind: "text", content: " after" },
    ]);
  });

  it("does not mutate the existing array", () => {
    const existing: StreamSegment[] = [{ kind: "text", content: "x" }];
    const copy = [...existing];
    mergeSegments(existing, [{ kind: "text", content: "y" }]);
    expect(existing).toEqual(copy);
  });
});

// ---------------------------------------------------------------------------
// mergeAudits
// ---------------------------------------------------------------------------

describe("mergeAudits", () => {
  it("returns server audit when client audit is empty", () => {
    const server: AuditEntry[] = [{ type: "API Key", count: 3 }];
    expect(mergeAudits(server, [])).toEqual(server);
  });

  it("takes the max count when both sources report the same type", () => {
    const server: AuditEntry[] = [{ type: "API Key", count: 3 }];
    const client: AuditEntry[] = [{ type: "API Key", count: 2 }];
    const merged = mergeAudits(server, client);
    expect(merged.find((a) => a.type === "API Key")?.count).toBe(3);
  });

  it("includes types only found by the client (defense-in-depth)", () => {
    const server: AuditEntry[] = [];
    const client: AuditEntry[] = [{ type: "Banned Word", count: 1 }];
    const merged = mergeAudits(server, client);
    expect(merged).toEqual([{ type: "Banned Word", count: 1 }]);
  });
});

// ---------------------------------------------------------------------------
// expandServerRedactions
// ---------------------------------------------------------------------------

describe("expandServerRedactions", () => {
  it("splits typed [REDACTED:Type] markers into redacted segments", () => {
    const segs: StreamSegment[] = [
      { kind: "text", content: "Key: [REDACTED:API Key] done" },
    ];
    const result = expandServerRedactions(segs);
    expect(result).toEqual([
      { kind: "text", content: "Key: " },
      { kind: "redacted", threatType: "API Key" },
      { kind: "text", content: " done" },
    ]);
  });

  it("handles untyped [REDACTED] markers with 'Classified' fallback", () => {
    const segs: StreamSegment[] = [
      { kind: "text", content: "data: [REDACTED] end" },
    ];
    const result = expandServerRedactions(segs);
    expect(result).toEqual([
      { kind: "text", content: "data: " },
      { kind: "redacted", threatType: "Classified" },
      { kind: "text", content: " end" },
    ]);
  });

  it("handles multiple markers in one segment", () => {
    const segs: StreamSegment[] = [
      {
        kind: "text",
        content:
          "[REDACTED:API Key] and [REDACTED:Credit Card]",
      },
    ];
    const result = expandServerRedactions(segs);
    const types = result
      .filter((s): s is Extract<StreamSegment, { kind: "redacted" }> => s.kind === "redacted")
      .map((s) => s.threatType);
    expect(types).toEqual(["API Key", "Credit Card"]);
  });

  it("passes through already-redacted segments unchanged", () => {
    const segs: StreamSegment[] = [
      { kind: "redacted", threatType: "Phone Number" },
    ];
    expect(expandServerRedactions(segs)).toEqual(segs);
  });

  it("passes through text without markers unchanged", () => {
    const segs: StreamSegment[] = [{ kind: "text", content: "safe text" }];
    expect(expandServerRedactions(segs)).toEqual(segs);
  });
});

// ---------------------------------------------------------------------------
// countThreatsInText
// ---------------------------------------------------------------------------

describe("countThreatsInText", () => {
  it("returns empty array for text with no markers", () => {
    expect(countThreatsInText("nothing here")).toEqual([]);
  });

  it("counts typed markers", () => {
    const text =
      "[REDACTED:API Key] foo [REDACTED:API Key] bar [REDACTED:Credit Card]";
    const counts = Object.fromEntries(
      countThreatsInText(text).map((a) => [a.type, a.count]),
    );
    expect(counts).toEqual({ "API Key": 2, "Credit Card": 1 });
  });

  it("ignores incomplete markers (no closing bracket)", () => {
    expect(countThreatsInText("[REDACTED:API Key")).toEqual([]);
  });

  it("handles untyped [REDACTED] markers as 'Classified'", () => {
    const result = countThreatsInText("[REDACTED] something");
    expect(result).toEqual([{ type: "Classified", count: 1 }]);
  });
});
