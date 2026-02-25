# GhostProtocol Terminal

A secure terminal interface for real-time visualization of intercepted intelligence streams with automated sensitive-data sanitization.

## Project Structure

```
twinepineapps/
├── package.json               Root runner (dev + test via concurrently)
├── backend/                   Hono + Bun streaming server
│   └── src/
│       ├── index.ts           GET /stream endpoint
│       ├── sanitize.ts        Server-side sanitization (primary security)
│       ├── mock-data.ts       Simulated intelligence payload
│       └── __tests__/
│           └── sanitize.test.ts
├── frontend/                  React + Vite + MUI terminal interface
│   └── src/
│       ├── services/
│       │   ├── sanitizer.ts   Client-side Zero-Flicker engine (defense-in-depth)
│       │   └── __tests__/
│       │       └── sanitizer.test.ts
│       ├── hooks/
│       │   └── useStream.ts   Stream connection + progressive audit
│       ├── utils/
│       │   ├── segments.ts    Pure helpers (merge, expand, count)
│       │   └── __tests__/
│       │       └── segments.test.ts
│       ├── components/
│       │   ├── Terminal.tsx         Main terminal display
│       │   ├── TerminalHeader.tsx   Status bar
│       │   └── AuditLog.tsx         Real-time threat summary
│       ├── constants.ts   Shared display constants
│       ├── theme.ts       MUI dark terminal theme
│       ├── types.ts       Shared TypeScript types
│       ├── App.tsx        Application shell
│       └── main.tsx       Entry point
└── README.md
```

## Launch Codes

All commands run from the **project root** via the root `package.json`.

### Prerequisites

- [Bun](https://bun.sh/) ≥ 1.x

### Install

```bash
bun run install:all      # installs root, backend, and frontend dependencies
```

### Development

```bash
bun run dev              # starts backend (port 3000) + frontend (port 5173) in parallel
```

Open `http://localhost:5173` and click **START INTERCEPT**.

### Tests

```bash
bun run test             # backend + frontend in parallel (73 tests)
bun run test:backend     # backend only (24 tests — sanitize patterns + audit)
bun run test:frontend    # frontend only (49 tests — StreamSanitizer + utils)
```

### All Available Scripts

| Script | Description |
|--------|-------------|
| `bun run dev` | Start both servers in parallel with hot reload |
| `bun run test` | Run all test suites in parallel |
| `bun run test:backend` | Run backend tests only |
| `bun run test:frontend` | Run frontend tests only |
| `bun run install:all` | Install all dependencies (root + backend + frontend) |

## Security Architecture: Dual-Layer Sanitization

### The Problem With Client-Only Sanitization

Client-side sanitization alone is a **UX feature, not a security feature**. Anyone can open DevTools → Network → Response and read the raw stream in plain text — no amount of frontend logic can prevent that. Since the task states field agents are "NOT CLEARED" to see this data, the data must never leave the server unsanitized.

### The Solution: Defense-in-Depth

This implementation uses two independent sanitization layers, each covering the other's blind spot:

```
┌──────────────────────────────────────────────────────────────┐
│  LAYER 1: Server-Side  (backend/src/sanitize.ts)             │
│───────────────────────────────────────────────────────────── │
│  Role:     PRIMARY SECURITY — protects the wire              │
│  Protects: Network tab, packet sniffing, proxy interception  │
│  How:      Regex on full text before streaming begins        │
│  If it breaks: Raw data reaches the client over the network, │
│                but Layer 2 still prevents it from rendering  │
├──────────────────────────────────────────────────────────────┤
│  LAYER 2: Client-Side  (frontend/src/services/sanitizer.ts)  │
│──────────────────────────────────────────────────────────────│
│  Role:     SAFETY NET + UX — protects the screen             │
│  Protects: DOM rendering, Zero-Flicker streaming display     │
│  How:      Lookahead buffer on each incoming chunk           │
│  If it breaks: Server already sanitized, so nothing leaks    │
└──────────────────────────────────────────────────────────────┘
```

Under normal operation both layers are active and the client-side pass is a no-op (data arrives pre-sanitized). But if the backend is misconfigured, rolled back, or a new data source bypasses server sanitization, the frontend layer still catches sensitive patterns before they reach the DOM.

This is the same principle as server-side form validation + client-side validation — neither alone is sufficient, but together they cover all attack vectors.

### Why the Pattern Rules Are Duplicated (and why that's intentional)

Both layers define the same four detection patterns (API Keys, Credit Cards, Phone Numbers, Banned Words) independently. This is a **deliberate trade-off**, not an oversight:

| Concern | Assessment |
|---------|------------|
| **Runtime cost** | Near-zero. When the backend is healthy the frontend sanitizer's pattern checkers never trigger — `[REDACTED:API Key]` doesn't match any sensitive pattern, so every character flows through as safe text. |
| **Maintenance risk** | Real but bounded. If a fifth pattern is added to one layer and forgotten in the other, defense-in-depth degrades silently. |
| **Why not share code?** | The two layers use fundamentally different algorithms. The backend applies regex on the complete text (simple, 100% accurate). The frontend operates on a streaming character buffer with partial-match lookahead (complex, but zero-flicker). A shared "patterns" package could share the *rules* (regex + type name), but the *implementations* would still be distinct. For 4 patterns this adds infrastructure cost without meaningful benefit. |
| **When to extract** | If the pattern list grows beyond a handful of entries, extracting a shared `@ghostprotocol/patterns` package or a common JSON config becomes worthwhile to eliminate drift risk. |

The test suites for both layers (`backend/src/__tests__/sanitize.test.ts` and `frontend/src/services/__tests__/sanitizer.test.ts`) intentionally test the **same detection scenarios** from both sides, which acts as a guard against pattern drift during development.

### Layer 1 — Server-Side (Primary Security)

**File:** `backend/src/sanitize.ts`

The server sanitizes the complete `MOCK_RESPONSE` using regex before streaming begins. Because the server has access to the full payload, this is simple and 100% accurate — no buffering or lookahead needed. The sanitized text is what gets written to the wire.

The audit summary is attached as a response header (`X-Threat-Audit`) so it's available immediately when the frontend connects.

### Layer 2 — Client-Side (Defense-in-Depth + UX)

**File:** `frontend/src/services/sanitizer.ts`

The frontend `StreamSanitizer` processes every incoming chunk through the same pattern rules using a **lookahead buffer** that guarantees the **Zero-Flicker Policy**:

1. **Accumulate** — stream chunks append to an internal buffer.
2. **Drain** — process left-to-right from position 0:
   - Complete match → emit `[REDACTED]`, advance past it, record to audit.
   - Partial match (could be prefix of sensitive pattern) → HOLD.
   - No match → emit character, advance by 1.
3. **Flush** — end-of-stream resolves remaining partials.

Characters are never emitted while they could still be part of a sensitive pattern, so no fragment ever flashes on screen — even if the backend sends unsanitized data.

## Pattern Detectors

| Threat Type      | Detection Logic                                                                                                         |
|------------------|-------------------------------------------------------------------------------------------------------------------------|
| **API Keys**     | Prefix `sk-` followed by ≥ 8 characters of `[A-Za-z0-9-]`, terminated by a word boundary. Ignores short tokens like `sk-8899` or `sk-keys`. |
| **Credit Cards** | Exactly 4 groups of 4 digits separated by hyphens (`XXXX-XXXX-XXXX-XXXX`).                                             |
| **Phone Numbers**| Exactly 3 groups of 4 digits separated by hyphens (`XXXX-XXXX-XXXX`). Distinguished from credit cards via lookahead.    |
| **Banned Words** | Exact substring match: `CompetitorX`, `ProjectApollo`, `lazy-dev`.                                                     |

### Phone vs. Credit Card Disambiguation

Both patterns share a `XXXX-XXXX-XXXX` prefix. After 3 complete groups the system holds and waits:
- Hyphen + 4th group follows → **Credit Card**.
- Any non-hyphen character → **Phone Number**.

## API

### `GET /stream`

Streams the intelligence payload in random 1–4 character chunks with simulated network jitter (10–50 ms).

| Query Param | Default | Description |
|-------------|---------|-------------|
| `raw` | `false` | Set to `true` to bypass server-side sanitization. The stream will contain raw sensitive data, allowing the frontend sanitizer to be tested in isolation. **For demonstration only** — in production this parameter should be gated behind an environment flag. |

**Response headers:**

- `X-Threat-Audit` — JSON array of `{ type, count }` entries summarizing detections. Empty when `raw=true`.

The UI exposes this via the "SERVER SANITIZATION" toggle on the start screen.

### `GET /health`

Returns `{ "status": "operational" }`.

## Tech Stack

- **Backend**: Bun + Hono (streaming endpoint with simulated network jitter)
- **Frontend**: React 19 + Vite + TypeScript + MUI 7 (dark terminal theme)
- **Testing**: Vitest (73 tests — backend sanitizer, frontend StreamSanitizer, utility functions)
- **Styling**: Custom CSS — CRT scanlines, glitch animations, terminal aesthetics
