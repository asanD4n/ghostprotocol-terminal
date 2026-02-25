import { describe, it, expect } from "vitest";
import { sanitize } from "../sanitize";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function redacted(type: string) {
  return `[REDACTED:${type}]`;
}

function auditOf(result: ReturnType<typeof sanitize>) {
  return Object.fromEntries(result.audit.map((a) => [a.type, a.count]));
}

// ---------------------------------------------------------------------------
// API Key detection
// ---------------------------------------------------------------------------

describe("sanitize › API Keys", () => {
  it("redacts a standard sk-live key", () => {
    const { sanitized } = sanitize("key: sk-live-5122-3344-9988-aabb");
    expect(sanitized).toBe(`key: ${redacted("API Key")}`);
  });

  it("redacts a sk-test key", () => {
    const { sanitized } = sanitize("sk-test-4433-2211 done");
    expect(sanitized).toBe(`${redacted("API Key")} done`);
  });

  it("redacts mixed-case alphanumeric key bodies", () => {
    const { sanitized } = sanitize("use sk-A1b2C3d4E5f6G7h8 here");
    expect(sanitized).toBe(`use ${redacted("API Key")} here`);
  });

  it("ignores keys with body < 8 chars (sk-8899)", () => {
    const { sanitized } = sanitize("short: sk-8899");
    expect(sanitized).toBe("short: sk-8899");
  });

  it("ignores bare prefix 'sk-keys'", () => {
    const { sanitized } = sanitize("Do not share these sk-keys");
    expect(sanitized).toBe("Do not share these sk-keys");
  });

  it("counts multiple API keys", () => {
    const input = "sk-live-aaaabbbb sk-test-ccccdddd sk-A1b2C3d4E5f6G7h8";
    const result = sanitize(input);
    expect(auditOf(result)["API Key"]).toBe(3);
  });
});

// ---------------------------------------------------------------------------
// Credit Card detection
// ---------------------------------------------------------------------------

describe("sanitize › Credit Cards", () => {
  it("redacts a 4×4 digit pattern", () => {
    const { sanitized } = sanitize("card: 4532-1100-8877-2233");
    expect(sanitized).toBe(`card: ${redacted("Credit Card")}`);
  });

  it("redacts multiple cards in one string", () => {
    const input = "A: 1000-2000-3000-4000 B: 1234-5678-9012-3456";
    const { sanitized } = sanitize(input);
    expect(sanitized).toBe(
      `A: ${redacted("Credit Card")} B: ${redacted("Credit Card")}`,
    );
  });

  it("ignores a 2-group pattern like 1022-3044", () => {
    const { sanitized } = sanitize("ID: 1022-3044");
    expect(sanitized).toBe("ID: 1022-3044");
  });
});

// ---------------------------------------------------------------------------
// Phone Number detection
// ---------------------------------------------------------------------------

describe("sanitize › Phone Numbers", () => {
  it("redacts a 3×4 digit pattern", () => {
    const { sanitized } = sanitize("call 5555-4444-3333 now");
    expect(sanitized).toBe(`call ${redacted("Phone Number")} now`);
  });

  it("does NOT match a phone when the CC pattern already consumed it", () => {
    const { sanitized } = sanitize("1000-2000-3000-4000");
    expect(sanitized).toBe(redacted("Credit Card"));
    expect(sanitized).not.toContain("Phone Number");
  });

  it("ignores a truncated session ID like 8822-1133-44", () => {
    const { sanitized } = sanitize("Session: 8822-1133-44");
    expect(sanitized).toBe("Session: 8822-1133-44");
  });
});

// ---------------------------------------------------------------------------
// Banned Words
// ---------------------------------------------------------------------------

describe("sanitize › Banned Words", () => {
  it.each(["CompetitorX", "ProjectApollo", "lazy-dev"])(
    "redacts '%s'",
    (word) => {
      const { sanitized } = sanitize(`mentioned "${word}" in chat`);
      expect(sanitized).toBe(`mentioned "${redacted("Banned Word")}" in chat`);
    },
  );

  it("does NOT redact 'lazy-loading' (prefix match only)", () => {
    const { sanitized } = sanitize("lazy-loading is fine");
    expect(sanitized).toBe("lazy-loading is fine");
  });

  it("counts all banned word occurrences", () => {
    const input = "CompetitorX and ProjectApollo and lazy-dev";
    const result = sanitize(input);
    expect(auditOf(result)["Banned Word"]).toBe(3);
  });
});

// ---------------------------------------------------------------------------
// Mixed content & the full mock payload
// ---------------------------------------------------------------------------

describe("sanitize › Mixed content", () => {
  it("handles a string with no sensitive data", () => {
    const safe = "Hello, this is a normal message.";
    const { sanitized, audit } = sanitize(safe);
    expect(sanitized).toBe(safe);
    expect(audit).toEqual([]);
  });

  it("handles all threat types in a single string", () => {
    const input = [
      "Key: sk-live-aaaabbbb,",
      "Card: 1111-2222-3333-4444,",
      "Phone: 5555-6666-7777,",
      "Word: CompetitorX",
    ].join(" ");

    const result = sanitize(input);
    const counts = auditOf(result);

    expect(counts["API Key"]).toBe(1);
    expect(counts["Credit Card"]).toBe(1);
    expect(counts["Phone Number"]).toBe(1);
    expect(counts["Banned Word"]).toBe(1);
  });

  it("produces typed [REDACTED:Type] markers in output", () => {
    const { sanitized } = sanitize("sk-live-aaaabbbb 1111-2222-3333-4444");
    expect(sanitized).toContain("[REDACTED:API Key]");
    expect(sanitized).toContain("[REDACTED:Credit Card]");
  });
});

// ---------------------------------------------------------------------------
// Order-of-operations: CC before Phone prevents double-match
// ---------------------------------------------------------------------------

describe("sanitize › Pattern priority", () => {
  it("matches 4-group digit pattern as Credit Card, not Phone", () => {
    const { sanitized, audit } = sanitize("1000-2000-3000-4000");
    expect(sanitized).toBe(redacted("Credit Card"));
    expect(audit).toEqual([{ type: "Credit Card", count: 1 }]);
  });

  it("API Key regex runs before digit patterns (sk-live-XXXX-XXXX-…)", () => {
    const { sanitized } = sanitize("sk-live-5122-3344-9988-aabb");
    expect(sanitized).toBe(redacted("API Key"));
    expect(sanitized).not.toContain("Credit Card");
  });
});

// ---------------------------------------------------------------------------
// Audit integrity
// ---------------------------------------------------------------------------

describe("sanitize › Audit", () => {
  it("returns an empty audit for clean text", () => {
    expect(sanitize("nothing here").audit).toEqual([]);
  });

  it("returns correct counts for every type", () => {
    const input =
      "sk-live-aaaabbbb sk-test-ccccdddd 1111-2222-3333-4444 5555-6666-7777 CompetitorX lazy-dev";
    const counts = auditOf(sanitize(input));

    expect(counts).toEqual({
      "API Key": 2,
      "Credit Card": 1,
      "Phone Number": 1,
      "Banned Word": 2,
    });
  });
});
