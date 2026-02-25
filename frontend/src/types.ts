export type ThreatType =
  | "API Key"
  | "Credit Card"
  | "Phone Number"
  | "Banned Word"
  | "Classified";

export interface AuditEntry {
  type: ThreatType;
  count: number;
}

export type StreamSegment =
  | { kind: "text"; content: string }
  | { kind: "redacted"; threatType: ThreatType };

export type StreamStatus =
  | "idle"
  | "connecting"
  | "streaming"
  | "complete"
  | "error";
