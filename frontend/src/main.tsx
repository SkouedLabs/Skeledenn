import "./lib/zod-config";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./app/App";
import { applyTheme } from "./app/AppShell";
import "./styles/fonts.css";
import "./styles/theme.css";
import "./styles/tokens.css";
import "./styles/global.css";

applyTheme((localStorage.getItem("theme") as "system" | "light" | "dark" | null) ?? "system");

const container = document.getElementById("root");
if (!container) throw new Error("Root element not found");

createRoot(container).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
