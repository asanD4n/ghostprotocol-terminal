import { COLORS } from "./theme";
import type { StreamStatus, ThreatType } from "./types";

export const API_URL = import.meta.env.VITE_API_URL ?? "";

/** Matches both [REDACTED] and [REDACTED:API Key] style markers. */
export const REDACTED_RE = /\[REDACTED(?::([^\]]+))?\]/;

/** Same pattern with global flag — used for counting. */
export const REDACTED_RE_GLOBAL = /\[REDACTED(?::([^\]]+))?\]/g;

/** Wraps the full marker in a capture group so `split()` keeps the delimiter. */
export const REDACTED_SPLITTER = /(\[REDACTED(?::[^\]]+)?\])/;

export const AUDIT_HEADER = "X-Threat-Audit";

export const STATUS_MAP: Record<
  StreamStatus,
  { label: string; color: string }
> = {
  idle: { label: "STANDBY", color: COLORS.textDim },
  connecting: { label: "CONNECTING...", color: COLORS.amber },
  streaming: { label: "INTERCEPTING", color: COLORS.matrixGreen },
  complete: { label: "STREAM CLOSED", color: COLORS.amber },
  error: { label: "CONNECTION LOST", color: COLORS.redaction },
};

export const THREAT_ICONS: Record<ThreatType, string> = {
  "API Key": "🔑",
  "Credit Card": "💳",
  "Phone Number": "📞",
  "Banned Word": "🚫",
  Classified: "⚠️",
};

export const THREAT_COLORS: Record<ThreatType, string> = {
  "API Key": "#ff6b6b",
  "Credit Card": "#ffd93d",
  "Phone Number": "#6bcb77",
  "Banned Word": "#4d96ff",
  Classified: COLORS.amber,
};
