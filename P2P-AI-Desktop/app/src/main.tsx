/**
 * main.tsx -- the webview's entry: mounts the React app (App.tsx) inside the shared state (state.tsx).
 *
 * Trust boundary: none; the page loads only the app's own built files (CSP in src-tauri/tauri.conf.json, ASVS V14.4).
 * Security: React renders text only; the app never uses dangerouslySetInnerHTML (CWE-79). StrictMode is on to catch
 * unsafe effects during development.
 * Dependencies: react 19.3.1, react-dom 19.3.1.
 */
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App.tsx";
import { AppProvider } from "./state.tsx";
import { setHost } from "./host.ts";
import { tauriHost } from "./host-tauri.ts";

setHost(tauriHost); // before the first render: the pages call the Rust core through it

const root = document.getElementById("root");
if (!root) throw new Error("index.html has no #root");
createRoot(root).render(
  <StrictMode>
    <AppProvider>
      <App />
    </AppProvider>
  </StrictMode>,
);
