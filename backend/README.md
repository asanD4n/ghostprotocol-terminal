# GhostProtocol — Backend

Hono + Bun streaming server. Serves a simulated intelligence payload via `GET /stream` with real-time chunked delivery and random network jitter.

## Key Files

| File | Purpose |
|------|---------|
| `src/index.ts` | Hono app with `/stream` and `/health` endpoints |
| `src/sanitize.ts` | **Primary security layer** — regex-based redaction before data hits the wire |
| `src/mock-data.ts` | Simulated payload containing intentional sensitive data |

## Scripts

```bash
bun run dev          # start with hot reload
bun run test         # run vitest
bun run test:watch   # vitest in watch mode
```

See the root [README.md](../README.md) for architecture details.
