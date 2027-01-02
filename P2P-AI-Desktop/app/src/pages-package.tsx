/**
 * pages-package.tsx -- entry of the shared page package: the P2P-AI pages for a program that is not this desktop app
 * (PRC-F-16a). `npm run build:package` builds it into dist-package/ (p2p-ai-pages.js and p2p-ai-pages.css).
 *
 * Purpose: `mountPages(element, host)` shows the same pages the desktop app shows, with the caller's own host in
 * place of Tauri. React and the icons are inside the bundle, so the caller needs no framework.
 * Trust boundary: the caller's page and its host; see host.ts for what the host must check.
 * Security: the bundle makes no network requests and loads no remote files; it works under
 * `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:` (ASVS V14.4). Text from nodes is
 * rendered as React text only (CWE-79). Give the pages their own document (a window or an iframe): they keep their
 * theme on <html> and their style sheet resets the document's base styles.
 * Dependencies: react 19.3.1, react-dom 19.3.1 (pinned in package.json).
 */
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App.tsx";
import { AppProvider } from "./state.tsx";
import { setHost, type HostBridge } from "./host.ts";
import "./styles.css";

export type { HostBridge } from "./host.ts";

/**
 * Shows the pages in `element` and returns a function that removes them.
 * @param element an element of the caller's document; its content is replaced
 * @param host answers the pages' commands; one host per document (a second mount with another host throws)
 */
export function mountPages(element: Element, host: HostBridge): () => void {
  setHost(host);
  const root = createRoot(element);
  root.render(<StrictMode><AppProvider><App /></AppProvider></StrictMode>);
  return () => root.unmount();
}
