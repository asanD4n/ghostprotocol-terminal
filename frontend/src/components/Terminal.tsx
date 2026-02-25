import { useEffect, useMemo, useRef } from "react";
import { Box } from "@mui/material";
import { expandServerRedactions } from "../utils/segments";
import { COLORS } from "../theme";
import type { StreamSegment, StreamStatus } from "../types";

interface Props {
  segments: StreamSegment[];
  status: StreamStatus;
}

export default function Terminal({ segments, status }: Props) {
  const bottomRef = useRef<HTMLDivElement>(null);
  const rendered = useMemo(() => expandServerRedactions(segments), [segments]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [rendered]);

  return (
    <Box
      className="terminal-body"
      sx={{
        flex: 1,
        overflow: "auto",
        px: 2.5,
        py: 2,
        fontFamily: "inherit",
        fontSize: "0.85rem",
        lineHeight: 1.7,
        whiteSpace: "pre-wrap",
        wordBreak: "break-word",
        position: "relative",
        "&::before": {
          content: '""',
          position: "absolute",
          inset: 0,
          pointerEvents: "none",
          background:
            "repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(0,0,0,0.03) 2px, rgba(0,0,0,0.03) 4px)",
          zIndex: 1,
        },
      }}
    >
      {rendered.map((seg, i) =>
        seg.kind === "text" ? (
          <span key={i}>{seg.content}</span>
        ) : (
          <span key={i} className="redacted" title={seg.threatType}>
            [REDACTED]
          </span>
        ),
      )}

      {status === "streaming" && (
        <span className="cursor-blink" style={{ color: COLORS.matrixGreen }}>
          ▊
        </span>
      )}

      {status === "complete" && (
        <Box
          component="span"
          sx={{
            display: "block",
            mt: 2,
            color: COLORS.amber,
            fontWeight: 700,
          }}
        >
          {">"} Stream terminated. Intelligence captured.
        </Box>
      )}

      <div ref={bottomRef} />
    </Box>
  );
}
