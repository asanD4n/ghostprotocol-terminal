import { useCallback, useRef, useState } from "react";
import { StreamSanitizer } from "../services/sanitizer";
import { mergeSegments, mergeAudits, countThreatsInText } from "../utils/segments";
import { API_URL, AUDIT_HEADER } from "../constants";
import type { AuditEntry, StreamSegment, StreamStatus } from "../types";

interface UseStreamOptions {
  serverSanitize: boolean;
}

interface UseStreamReturn {
  segments: StreamSegment[];
  audit: AuditEntry[];
  status: StreamStatus;
  start: () => void;
}

export function useStream({ serverSanitize }: UseStreamOptions): UseStreamReturn {
  const [segments, setSegments] = useState<StreamSegment[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [status, setStatus] = useState<StreamStatus>("idle");

  const abortRef = useRef<AbortController | null>(null);
  const serverSanitizeRef = useRef(serverSanitize);
  serverSanitizeRef.current = serverSanitize;

  const start = useCallback(async () => {
    abortRef.current?.abort();

    const controller = new AbortController();
    abortRef.current = controller;

    const sanitizer = new StreamSanitizer();
    const rawText = { value: "" };
    let lastAuditKey = "";

    setSegments([]);
    setAudit([]);
    setStatus("connecting");

    try {
      const url = serverSanitizeRef.current
        ? `${API_URL}/stream`
        : `${API_URL}/stream?raw=true`;

      const response = await fetch(url, {
        signal: controller.signal,
      });

      if (!response.ok || !response.body) {
        throw new Error(`Stream request failed: ${response.status}`);
      }

      let serverAudit: AuditEntry[] = [];
      try {
        const raw = response.headers.get(AUDIT_HEADER);
        if (raw) serverAudit = JSON.parse(raw);
      } catch {
        /* header missing or malformed — client sanitizer still active */
      }

      setStatus("streaming");

      const reader = response.body.getReader();
      const decoder = new TextDecoder();

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        const chunk = decoder.decode(value, { stream: true });
        rawText.value += chunk;

        const newSegs = sanitizer.process(chunk);

        if (newSegs.length > 0) {
          setSegments((prev) => mergeSegments(prev, newSegs));
        }

        const nextAudit = mergeAudits(countThreatsInText(rawText.value), sanitizer.getAudit());
        const nextKey = nextAudit.map((a) => `${a.type}:${a.count}`).join(",");
        if (nextKey !== lastAuditKey) {
          lastAuditKey = nextKey;
          setAudit(nextAudit);
        }
      }

      const finalSegs = sanitizer.flush();
      if (finalSegs.length > 0) {
        setSegments((prev) => mergeSegments(prev, finalSegs));
      }

      setAudit(mergeAudits(countThreatsInText(rawText.value), sanitizer.getAudit()));
      if (serverAudit.length > 0) {
        setAudit((prev) => mergeAudits(serverAudit, prev));
      }

      setStatus("complete");
    } catch (err: unknown) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      console.error("[GhostProtocol] Stream error:", err);
      setStatus("error");
    }
  }, []);

  return { segments, audit, status, start };
}
