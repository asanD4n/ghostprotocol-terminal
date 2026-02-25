import { Box, Button, Chip, Typography } from "@mui/material";
import { THREAT_ICONS, THREAT_COLORS } from "../constants";
import { COLORS } from "../theme";
import type { AuditEntry, StreamStatus } from "../types";

interface Props {
  audit: AuditEntry[];
  status: StreamStatus;
  onRestart?: () => void;
}

export default function AuditLog({ audit, status, onRestart }: Props) {
  if (status === "idle") return null;

  const totalThreats = audit.reduce((sum, a) => sum + a.count, 0);

  return (
    <Box
      sx={{
        px: 2.5,
        py: 1.5,
        bgcolor: COLORS.bgHeader,
        borderTop: `1px solid ${COLORS.border}`,
        flexShrink: 0,
      }}
    >
      <Box
        sx={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          mb: audit.length > 0 ? 1 : 0,
        }}
      >
        <Typography
          variant="caption"
          sx={{ color: COLORS.amber, letterSpacing: 1.5, fontWeight: 700 }}
        >
          AUDIT LOG
        </Typography>
        {totalThreats > 0 && (
          <Typography
            variant="caption"
            sx={{ color: COLORS.redaction, fontWeight: 600 }}
          >
            {totalThreats} THREAT{totalThreats !== 1 ? "S" : ""} NEUTRALIZED
          </Typography>
        )}
      </Box>

      {audit.length > 0 && (
        <Box sx={{ display: "flex", flexWrap: "wrap", gap: 1 }}>
          {audit.map((entry) => (
            <Chip
              key={entry.type}
              label={`${THREAT_ICONS[entry.type] ?? "⚠"} ${entry.type}: ${entry.count}`}
              size="small"
              sx={{
                bgcolor: "rgba(255,255,255,0.04)",
                color: THREAT_COLORS[entry.type] ?? COLORS.matrixGreen,
                border: `1px solid ${THREAT_COLORS[entry.type] ?? COLORS.border}33`,
                fontFamily: "inherit",
                fontWeight: 600,
                fontSize: "0.75rem",
              }}
            />
          ))}
        </Box>
      )}

      {status === "streaming" && audit.length === 0 && (
        <Typography
          variant="caption"
          sx={{ color: COLORS.textDim, fontStyle: "italic" }}
        >
          Monitoring for threats...
        </Typography>
      )}

      {(status === "complete" || status === "error") && onRestart && (
        <Button
          variant="text"
          size="small"
          onClick={onRestart}
          sx={{
            mt: 1,
            color: COLORS.amber,
            fontFamily: "inherit",
            fontWeight: 700,
            fontSize: "0.7rem",
            letterSpacing: 1.5,
            px: 1.5,
            minWidth: 0,
            "&:hover": {
              bgcolor: "rgba(255, 176, 0, 0.08)",
            },
          }}
        >
          {">"} REINITIATE INTERCEPT
        </Button>
      )}
    </Box>
  );
}
