import { useState } from "react";
import { Box, Button, Paper, Switch, Typography } from "@mui/material";
import TerminalHeader from "./components/TerminalHeader";
import Terminal from "./components/Terminal";
import AuditLog from "./components/AuditLog";
import { useStream } from "./hooks/useStream";
import { COLORS } from "./theme";

export default function App() {
  const [serverSanitize, setServerSanitize] = useState(true);
  const { segments, audit, status, start } = useStream({ serverSanitize });

  return (
    <Box
      sx={{
        height: "100vh",
        width: "100vw",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        bgcolor: COLORS.bgDeep,
        p: { xs: 1, sm: 3 },
        boxSizing: "border-box",
      }}
    >
      <Paper
        elevation={0}
        className="crt-container"
        sx={{
          width: "100%",
          maxWidth: 920,
          height: "90vh",
          maxHeight: 700,
          display: "flex",
          flexDirection: "column",
          overflow: "hidden",
          bgcolor: COLORS.bgPanel,
          border: `1px solid ${COLORS.border}`,
          boxShadow: `0 0 40px rgba(0, 255, 65, 0.06), inset 0 0 80px rgba(0, 0, 0, 0.4)`,
          position: "relative",
        }}
      >
        <TerminalHeader status={status} />

        {status === "idle" ? (
          <Box
            sx={{
              flex: 1,
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              justifyContent: "center",
              gap: 3,
              px: 3,
            }}
          >
            <Typography
              variant="body2"
              sx={{
                color: COLORS.textDim,
                textAlign: "center",
                letterSpacing: 1,
                lineHeight: 1.8,
              }}
            >
              SECURE TERMINAL READY
              <br />
              AWAITING INTERCEPT COMMAND
            </Typography>

            <Button
              variant="outlined"
              onClick={start}
              sx={{
                color: COLORS.matrixGreen,
                borderColor: COLORS.matrixGreen,
                fontFamily: "inherit",
                fontWeight: 700,
                letterSpacing: 2,
                px: 4,
                py: 1,
                "&:hover": {
                  borderColor: COLORS.matrixGreen,
                  bgcolor: "rgba(0, 255, 65, 0.08)",
                  boxShadow: `0 0 20px rgba(0, 255, 65, 0.15)`,
                },
              }}
            >
              {">"} START INTERCEPT
            </Button>

            <Box
              sx={{
                display: "flex",
                alignItems: "center",
                gap: 1,
                mt: 1,
              }}
            >
              <Switch
                checked={serverSanitize}
                onChange={(_, checked) => setServerSanitize(checked)}
                size="small"
                sx={{
                  "& .MuiSwitch-switchBase.Mui-checked": {
                    color: COLORS.matrixGreen,
                  },
                  "& .MuiSwitch-switchBase.Mui-checked + .MuiSwitch-track": {
                    backgroundColor: COLORS.matrixGreen,
                  },
                }}
              />
              <Typography
                variant="caption"
                sx={{
                  color: serverSanitize ? COLORS.textDim : COLORS.redaction,
                  letterSpacing: 1,
                  fontWeight: 600,
                  fontSize: "0.65rem",
                }}
              >
                {serverSanitize
                  ? "SERVER SANITIZATION: ON"
                  : "SERVER SANITIZATION: OFF — RAW STREAM (frontend-only protection)"}
              </Typography>
            </Box>
          </Box>
        ) : (
          <>
            <Terminal segments={segments} status={status} />
            <AuditLog audit={audit} status={status} onRestart={start} />
          </>
        )}

        {/* CRT scanline overlay */}
        <Box
          className="scanlines"
          sx={{
            position: "absolute",
            inset: 0,
            pointerEvents: "none",
            zIndex: 10,
          }}
        />
      </Paper>
    </Box>
  );
}
