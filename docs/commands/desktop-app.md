# Desktop app commands (`P2P-AI-Desktop/app`)

**Added 2026-11-15.** npm scripts of the desktop app ([feature page](../features/desktop-app.md)). Run them in
`P2P-AI-Desktop/app` as a normal user; nothing needs Administrator or root.

| Command | What it does | Notes |
|---|---|---|
| `npm ci` | Installs the exact versions from `package-lock.json` | Use `npm ci`, not `npm install`, so the lockfile's integrity hashes are checked |
| `npm run check` | `tsc --noEmit`: type check of `src/` and `tests/` | |
| `npm test` | `node --test tests/model.test.ts tests/view.test.ts`: the view logic against the real `deploy/volunteer/options.json`, and the shell logic (pages per role, theme allow-list, R2 helpers) | Node 22.18 or newer (strips TypeScript types itself) |
| `npm run build` | Type check, then `vite build` into `dist/` | |
| `npm run ui-smoke` (`node tests/ui-smoke.mjs [folder]`) | Serves `dist/` with the app's CSP, opens it in headless Chromium against a mocked Tauri IPC layer, runs 43 checks in light and in dark, and saves screenshots to `folder` (default `ui-smoke-shots/`, git-ignored) | Run `npm run build` first. Needs Playwright with Chromium installed (not an app dependency; it is found like `require("playwright")`). Exit code 0 when every check passes, 1 otherwise. Archive the screenshots in HistoryTest |
| `npm run build:package` | Type check, then the shared page package into `dist-package/` ([page](../features/desktop-page-package.md)) | |
| `npm run package-smoke` (`node tests/package-smoke.mjs`) | Mounts the built package in headless Chromium with a host that is not Tauri and opens every page | Run `build:package` first |
| `npm run dev` | Vite dev server on `127.0.0.1:5173` (`--strictPort`) | Never bound to the LAN |
| `npm run tauri dev` | Builds the Rust shell and opens the window with the dev server | Needs Rust; on Linux `libwebkit2gtk-4.1-dev`, `libgtk-3-dev` |
| `npm run release` | `tauri build --no-bundle`: builds the view and a release `p2p-desktop` binary with the view embedded, without installers | Use this, never plain `cargo build --release`: that leaves Tauri in dev mode, so the window loads `127.0.0.1:5173` and shows "can't reach this page". The shell refuses to compile in that state (`compile_error!` in `main.rs`). On a PC whose default Rust toolchain is GNU, set `RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-msvc` first |
| `npm run tauri build` | Builds the installers for this platform into `src-tauri/target/release/bundle/` | Unsigned until step 8 (release) |

`npm run ui-smoke` reads `SMOKE_SCHEME` (`light` or `dark`: one theme only, so the two can run side by side; default both) and
`SMOKE_TIMEOUT_MS` (how long one step may wait; default 30000). Neither changes what is checked.

Rust shell checks: `cd src-tauri && cargo fmt -- --check && cargo clippy --all-targets -- -D warnings && cargo test`.
Tauri CLI reference: https://v2.tauri.app/reference/cli/ .

Exit codes are those of the tools (0 on success).
