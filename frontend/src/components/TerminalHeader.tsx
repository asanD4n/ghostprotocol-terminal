import { Box, Typography } from "@mui/material";
import { STATUS_MAP } from "../constants";
import { COLORS } from "../theme";
import type { StreamStatus } from "../types";

interface Props {
  status: StreamStatus;
}

export default function TerminalHeader({ status }: Props) {
  const { label, color } = STATUS_MAP[status];

  return (
    <Box
      sx={{
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        px: 2,
        py: 1,
        bgcolor: COLORS.bgHeader,
        borderBottom: `1px solid ${COLORS.border}`,
        userSelect: "none",
        flexShrink: 0,
      }}
    >
      <Box sx={{ display: "flex", alignItems: "center", gap: 1.5 }}>
        <Box sx={{ display: "flex", gap: 0.8 }}>
          <Circle color="#ff5f57" />
          <Circle color="#febc2e" />
          <Circle color="#28c840" />
        </Box>
        <Typography
          variant="body2"
          sx={{ color: COLORS.amber, fontWeight: 700, letterSpacing: 2 }}
        >
          GHOSTPROTOCOL v4
        </Typography>
      </Box>

      <Box sx={{ display: "flex", alignItems: "center", gap: 1.5 }}>
        <Box
          sx={{
            width: 8,
            height: 8,
            borderRadius: "50%",
            bgcolor: color,
            boxShadow: `0 0 6px ${color}`,
            animation:
              status === "streaming"
                ? "pulse 1.2s ease-in-out infinite"
                : "none",
          }}
        />
        <Typography
          variant="caption"
          sx={{ color, letterSpacing: 1.5, fontWeight: 600 }}
        >
          {label}
        </Typography>
      </Box>
    </Box>
  );
}

function Circle({ color }: { color: string }) {
  return (
    <Box
      sx={{
        width: 12,
        height: 12,
        borderRadius: "50%",
        bgcolor: color,
      }}
    />
  );
}
