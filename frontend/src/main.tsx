import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { ThemeProvider, CssBaseline } from "@mui/material";
import terminalTheme from "./theme";
import App from "./App";
import "./index.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ThemeProvider theme={terminalTheme}>
      <CssBaseline />
      <App />
    </ThemeProvider>
  </StrictMode>,
);
