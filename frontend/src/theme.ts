import { createTheme } from "@mui/material/styles";

export const COLORS = {
  matrixGreen: "#00ff41",
  amber: "#ffb000",
  redaction: "#ff0044",
  bgDeep: "#0a0e14",
  bgPanel: "#0d1117",
  bgHeader: "#080c10",
  border: "#1a2332",
  textDim: "#3a5a3a",
} as const;

const terminalTheme = createTheme({
  palette: {
    mode: "dark",
    primary: { main: COLORS.matrixGreen },
    secondary: { main: COLORS.amber },
    error: { main: COLORS.redaction },
    background: {
      default: COLORS.bgDeep,
      paper: COLORS.bgPanel,
    },
    text: {
      primary: COLORS.matrixGreen,
      secondary: COLORS.amber,
    },
  },
  typography: {
    fontFamily:
      '"JetBrains Mono", "Fira Code", "Source Code Pro", "Courier New", monospace',
    fontSize: 13,
  },
  shape: { borderRadius: 4 },
  components: {
    MuiCssBaseline: {
      styleOverrides: {
        body: {
          backgroundColor: COLORS.bgDeep,
          margin: 0,
          padding: 0,
          overflow: "hidden",
        },
      },
    },
  },
});

export default terminalTheme;
