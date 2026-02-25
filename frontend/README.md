# GhostProtocol — Frontend

React 19 + Vite + TypeScript + MUI 7 terminal interface with a "hacker" aesthetic (CRT scanlines, glitch animations, monospace font).

## Key Files

| File | Purpose |
|------|---------|
| `src/services/sanitizer.ts` | **Defense-in-depth layer** — streaming lookahead-buffer sanitizer with Zero-Flicker guarantee |
| `src/hooks/useStream.ts` | Stream connection, progressive audit counting |
| `src/utils/segments.ts` | Pure helpers for segment merging, marker expansion, threat counting |
| `src/components/` | Terminal, TerminalHeader, AuditLog |
| `src/constants.ts` | Display constants, regex patterns |
| `src/theme.ts` | MUI dark terminal theme |

## Scripts

```bash
bun run dev          # start Vite dev server
bun run test         # run vitest
bun run test:watch   # vitest in watch mode
bun run build        # production build
bun run lint         # ESLint
```

See the root [README.md](../README.md) for architecture details.
