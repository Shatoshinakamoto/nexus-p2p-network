# GUI Roadmap

> **Superseded direction (2026-11-15, ADR-025):** the next desktop GUI is one universal Tauri (Rust) app with a
> TypeScript front end and a Node/Gateway switch, which deploys the `deploy/volunteer` Docker setup. Plan:
> [restructure/desktop-app.md](restructure/desktop-app.md). The tools below stay until it replaces them.

Goal: visual tools that simplify configuration for both sides. The web app already serves chat and admin; these are **desktop/local** GUIs.

## P2P-AI-Nodes GUI (for people supplying compute)

Today: the **Node Manager** dashboard (`P2P-AI-Nodes/Python/p2pmanager`, [features/node-manager.md](features/node-manager.md)): a page served on loopback that shows any node's status, hardware, counters, config and log, starts and stops the node, edits safe settings, stores the enrollment token, plus a tray icon. The older Tkinter prototype (`gui/worker_gui.py`, never launched) was deleted on 2026-12-12 (PRC-G-03).

| Phase | Features |
|---|---|
| 1 | First-run wizard: detect GPU/VRAM/CPU/RAM, enter gateway URL, show and confirm TLS pin, choose CPU/GPU/hybrid, set max models (<= 2), bandwidth and schedule limits. |
| 2 | Live dashboard: status, jobs served, tokens, temperature, earnings/credit (if added), log viewer, pause/resume, start on boot. |
| 3 | Tray app (done 2026-11-08) and auto-update; packaged installers: Windows done 2026-11-08 ([features/node-windows-installer.md](features/node-windows-installer.md)), macOS/Linux next. |
| Tech | Chosen 2026-11-08: a Python standard-library manager on loopback that serves a browser page over the node's status API, plus a small tray icon, packaged with an installer. One GUI for every node language, no third-party runtime. (Tauri was the earlier idea; it needs Rust and MSVC on the build machine and cannot be built in CI here.) |

## P2P-AI-Gateways GUI (for operators)

Today: `P2P-AI-Gateways/Python/gui/admin_dashboard.py` (dashboard, peers, models, settings tabs), and the Go gateway's web page at `/admin` which covers phase 1 (config wizard with ranges and validation, presets) and phase 2 (cluster map, rebalance, node approvals, live jobs). See [features/gateway-admin-gui.md](features/gateway-admin-gui.md).

| Phase | Features |
|---|---|
| 1 | Config editor with validation for every `GATEWAY_*` setting (ranges shown), TLS certificate setup helper. |
| 2 | Fleet view: clusters/tiers, peers, model-per-peer assignment, rebalance, apex threshold slider. |
| 3 | Users, API keys, rate limits and caps, usage charts, audit log. |
| Tech | Reuse the web admin pages (`P2P-AI-Web/TypeScript/src/app/app/*`) where possible; avoid duplicating logic. |

## Cross-cutting

Every GUI talks to a documented local/admin API (no private back doors), never stores secrets in plain text, and surfaces the same validation as the CLI. Prototypes need verification against a live gateway ([traceability](REQUIREMENTS_TRACEABILITY.md) R-066).
