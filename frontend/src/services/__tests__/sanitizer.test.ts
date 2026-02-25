import { describe, it, expect, beforeEach } from "vitest";
import { StreamSanitizer } from "../sanitizer";
import type { StreamSegment } from "../../types";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function textOf(segments: StreamSegment[]): string {
  return segments
    .map((s) => (s.kind === "text" ? s.content : `[REDACTED:${s.threatType}]`))
    .join("");
}

function redactedTypes(segments: StreamSegment[]): string[] {
  return segments
    .filter((s): s is Extract<StreamSegment, { kind: "redacted" }> => s.kind === "redacted")
    .map((s) => s.threatType);
}

/** Feed an entire string one character at a time. */
function feedCharByChar(sanitizer: StreamSanitizer, input: string): StreamSegment[] {
  const all: StreamSegment[] = [];
  for (const ch of input) all.push(...sanitizer.process(ch));
  all.push(...sanitizer.flush());
  return all;
}

/** Feed a string as a single chunk. */
function feedWhole(sanitizer: StreamSanitizer, input: string): StreamSegment[] {
  const segs = sanitizer.process(input);
  return [...segs, ...sanitizer.flush()];
}

/** Feed a string in custom-sized chunks. */
function feedChunks(sanitizer: StreamSanitizer, chunks: string[]): StreamSegment[] {
  const all: StreamSegment[] = [];
  for (const chunk of chunks) all.push(...sanitizer.process(chunk));
  all.push(...sanitizer.flush());
  return all;
}

let san: StreamSanitizer;
beforeEach(() => {
  san = new StreamSanitizer();
});

// ===========================================================================
// 1. SINGLE-CHUNK DETECTION
// ===========================================================================

describe("StreamSanitizer › Single-chunk detection", () => {
  it("redacts an API key (sk-live-...)", () => {
    const segs = feedWhole(san, "Root: sk-live-5122-3344-9988-aabb end");
    expect(textOf(segs)).toBe("Root: [REDACTED:API Key] end");
  });

  it("redacts a credit card (4×4 digits)", () => {
    const segs = feedWhole(san, "card 4532-1100-8877-2233 done");
    expect(textOf(segs)).toBe("card [REDACTED:Credit Card] done");
  });

  it("redacts a phone number (3×4 digits)", () => {
    const segs = feedWhole(san, "call 5555-4444-3333 now");
    expect(textOf(segs)).toBe("call [REDACTED:Phone Number] now");
  });

  it.each(["CompetitorX", "ProjectApollo", "lazy-dev"])(
    "redacts banned word '%s'",
    (word) => {
      const segs = feedWhole(san, `said "${word}" aloud`);
      expect(textOf(segs)).toBe(`said "[REDACTED:Banned Word]" aloud`);
    },
  );
});

// ===========================================================================
// 2. SAFE TEXT (false-positive avoidance)
// ===========================================================================

describe("StreamSanitizer › Safe text passes through", () => {
  it("passes normal text unchanged", () => {
    const segs = feedWhole(san, "Hello, world!");
    expect(textOf(segs)).toBe("Hello, world!");
    expect(redactedTypes(segs)).toEqual([]);
  });

  it("passes 'lazy-loading' (banned word prefix that diverges)", () => {
    const segs = feedWhole(san, "lazy-loading is fine");
    expect(textOf(segs)).toBe("lazy-loading is fine");
  });

  it("passes short API key body sk-8899 (< 8 chars)", () => {
    const segs = feedWhole(san, "short: sk-8899 ok");
    expect(textOf(segs)).toBe("short: sk-8899 ok");
  });

  it("passes 2-group digit pattern 1022-3044", () => {
    const segs = feedWhole(san, "ID: 1022-3044");
    expect(textOf(segs)).toBe("ID: 1022-3044");
  });

  it("passes truncated session ID 8822-1133-44", () => {
    const segs = feedWhole(san, "Session: 8822-1133-44.");
    expect(textOf(segs)).toBe("Session: 8822-1133-44.");
  });

  it("passes a date like 2024-01-15", () => {
    const segs = feedWhole(san, "Date: 2024-01-15");
    expect(textOf(segs)).toBe("Date: 2024-01-15");
  });
});

// ===========================================================================
// 3. ZERO-FLICKER GUARANTEE — partial matches across chunk boundaries
//
// The core promise: no sensitive fragment EVER appears in output segments
// before the sanitizer has enough context to decide match vs. safe.
// ===========================================================================

describe("StreamSanitizer › Zero-Flicker (chunk-boundary handling)", () => {
  it("holds a banned-word prefix, then matches when complete", () => {
    const s1 = san.process("lazy");
    expect(textOf(s1)).toBe("");

    const s2 = san.process("-de");
    expect(textOf(s2)).toBe("");

    const s3 = san.process("v ");
    const s4 = san.flush();
    expect(textOf([...s3, ...s4])).toBe("[REDACTED:Banned Word] ");
  });

  it("holds a banned-word prefix, then releases when diverging", () => {
    const s1 = san.process("lazy");
    expect(textOf(s1)).toBe("");

    const s2 = san.process("-lo");
    expect(textOf(s2)).toContain("l");

    const s3 = san.process("ading");
    const rest = san.flush();
    const combined = textOf([...s1, ...s2, ...s3, ...rest]);
    expect(combined).toBe("lazy-loading");
    expect(redactedTypes([...s1, ...s2, ...s3, ...rest])).toEqual([]);
  });

  it("holds 'sk-' prefix, then matches long API key across chunks", () => {
    const s1 = san.process("sk-");
    expect(textOf(s1)).toBe("");

    const s2 = san.process("live-5122");
    expect(textOf(s2)).toBe("");

    const s3 = san.process("-3344-9988-aabb ");
    const s4 = san.flush();
    const all = [...s1, ...s2, ...s3, ...s4];
    expect(textOf(all)).toBe("[REDACTED:API Key] ");
  });

  it("holds digits, then matches credit card split across chunks", () => {
    const chunks = ["4532", "-1100", "-8877", "-2233", " ok"];
    const all = feedChunks(san, chunks);
    expect(textOf(all)).toBe("[REDACTED:Credit Card] ok");
  });

  it("holds digits, then matches phone number split across chunks", () => {
    const chunks = ["5555", "-4444", "-3333", " end"];
    const all = feedChunks(san, chunks);
    expect(textOf(all)).toBe("[REDACTED:Phone Number] end");
  });

  it("never emits a partial 'sk-' prefix as text", () => {
    const emitted: StreamSegment[] = [];
    emitted.push(...san.process("s"));
    emitted.push(...san.process("k"));
    emitted.push(...san.process("-"));
    emitted.push(...san.process("l"));
    emitted.push(...san.process("i"));
    emitted.push(...san.process("v"));
    emitted.push(...san.process("e"));
    emitted.push(...san.process("-"));
    emitted.push(...san.process("A"));
    emitted.push(...san.process("B"));
    emitted.push(...san.process("C"));
    emitted.push(...san.process("D"));
    emitted.push(...san.process("1"));
    emitted.push(...san.process("2"));
    emitted.push(...san.process("3"));

    for (const seg of emitted) {
      if (seg.kind === "text") {
        expect(seg.content).not.toContain("sk-");
      }
    }
  });
});

// ===========================================================================
// 4. CHARACTER-BY-CHARACTER feeding
//
// The hardest stress test: every single character arrives in its own chunk.
// ===========================================================================

describe("StreamSanitizer › Char-by-char stress test", () => {
  it("correctly redacts API key fed char-by-char", () => {
    const segs = feedCharByChar(san, "key: sk-A1b2C3d4E5f6G7h8 end");
    expect(textOf(segs)).toBe("key: [REDACTED:API Key] end");
  });

  it("correctly redacts credit card fed char-by-char", () => {
    const segs = feedCharByChar(san, "1000-2000-3000-4000");
    expect(textOf(segs)).toBe("[REDACTED:Credit Card]");
  });

  it("correctly redacts phone number fed char-by-char", () => {
    const segs = feedCharByChar(san, "5555-4444-3333 x");
    expect(textOf(segs)).toBe("[REDACTED:Phone Number] x");
  });

  it("correctly redacts banned word fed char-by-char", () => {
    const segs = feedCharByChar(san, "CompetitorX!");
    expect(textOf(segs)).toBe("[REDACTED:Banned Word]!");
  });

  it("passes safe text char-by-char without loss", () => {
    const safe = "Hello, this is completely harmless text.";
    const segs = feedCharByChar(san, safe);
    expect(textOf(segs)).toBe(safe);
  });
});

// ===========================================================================
// 5. AUDIT TRACKING
// ===========================================================================

describe("StreamSanitizer › Audit log", () => {
  it("returns empty audit for safe text", () => {
    feedWhole(san, "nothing sensitive");
    expect(san.getAudit()).toEqual([]);
  });

  it("tracks counts across multiple process() calls", () => {
    san.process("sk-live-aaaabbbb ");
    san.process("CompetitorX ");
    san.process("1111-2222-3333-4444 ");
    san.process("5555-6666-7777 ");
    san.flush();

    const audit = Object.fromEntries(san.getAudit().map((a) => [a.type, a.count]));
    expect(audit).toEqual({
      "API Key": 1,
      "Banned Word": 1,
      "Credit Card": 1,
      "Phone Number": 1,
    });
  });

  it("increments counts for repeated detections", () => {
    san.process("CompetitorX and ProjectApollo and lazy-dev end");
    san.flush();

    const audit = san.getAudit().find((a) => a.type === "Banned Word");
    expect(audit?.count).toBe(3);
  });
});

// ===========================================================================
// 6. DISAMBIGUATION — CC vs. Phone
// ===========================================================================

describe("StreamSanitizer › CC vs. Phone disambiguation", () => {
  it("4 groups → Credit Card", () => {
    const segs = feedWhole(san, "1111-2222-3333-4444");
    expect(redactedTypes(segs)).toEqual(["Credit Card"]);
  });

  it("3 groups → Phone Number", () => {
    const segs = feedWhole(san, "1111-2222-3333 ");
    expect(redactedTypes(segs)).toEqual(["Phone Number"]);
  });

  it("3 groups followed by non-digit/non-hyphen → Phone", () => {
    const segs = feedWhole(san, "5555-4444-3333.");
    expect(redactedTypes(segs)).toEqual(["Phone Number"]);
  });
});

// ===========================================================================
// 7. FLUSH behaviour
// ===========================================================================

describe("StreamSanitizer › flush()", () => {
  it("resolves a complete API key held in buffer at end-of-stream", () => {
    san.process("sk-A1b2C3d4E5f6G7h8");
    const segs = san.flush();
    expect(redactedTypes(segs)).toEqual(["API Key"]);
  });

  it("releases a partial non-match from buffer as plain text", () => {
    san.process("sk-");
    const segs = san.flush();
    expect(textOf(segs)).toBe("sk-");
    expect(redactedTypes(segs)).toEqual([]);
  });

  it("releases partial banned word prefix as plain text", () => {
    san.process("Compe");
    const segs = san.flush();
    expect(textOf(segs)).toBe("Compe");
    expect(redactedTypes(segs)).toEqual([]);
  });
});

// ===========================================================================
// 8. MIXED CONTENT — multiple threats in one stream
// ===========================================================================

describe("StreamSanitizer › Mixed content", () => {
  it("handles the full mock payload correctly", () => {
    const payload = [
      "Key: sk-live-5122-3344-9988-aabb, ",
      "Card: 4532-1100-8877-2233, ",
      "Phone: 5555-4444-3333, ",
      "Word: CompetitorX",
    ].join("");

    const segs = feedWhole(san, payload);
    const types = redactedTypes(segs);

    expect(types).toContain("API Key");
    expect(types).toContain("Credit Card");
    expect(types).toContain("Phone Number");
    expect(types).toContain("Banned Word");
    expect(textOf(segs)).not.toContain("sk-live");
    expect(textOf(segs)).not.toContain("4532");
    expect(textOf(segs)).not.toContain("5555");
    expect(textOf(segs)).not.toContain("CompetitorX");
  });
});
