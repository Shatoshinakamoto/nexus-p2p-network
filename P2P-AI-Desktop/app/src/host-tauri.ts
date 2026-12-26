/**
 * host-tauri.ts -- the desktop app's host: runs the pages' commands on the Rust core through Tauri IPC.
 *
 * Purpose: the only file that knows Tauri (tests/host.test.ts keeps it that way), so every page can also be shown by
 * another program (host.ts, pages-package.tsx).
 * Trust boundary: the webview and the Rust core. Tauri's capabilities file limits which commands exist, and the Rust
 * core checks every argument (CWE-20, ASVS V5.1); nothing here is a security check.
 * Dependencies: @tauri-apps/api 2.12.4 (pinned in package.json) for invoke and Channel.
 */
import { Channel, invoke } from "@tauri-apps/api/core";
import type { HostBridge } from "./host.ts";

export const tauriHost: HostBridge = {
  call(cmd, args, onLine) {
    if (!onLine) return invoke(cmd, args);
    const lines = new Channel<string>();
    lines.onmessage = onLine;
    return invoke(cmd, { ...args, onLine: lines });
  },
};
