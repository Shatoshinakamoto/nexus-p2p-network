# Web app (`decentralized/web`)

Phase 5 of the decentralized network ([ADR-021](../DECISIONS.md), [design](decentralized-network-design.md) section 5.2).

## 1. Overview
A mobile-first React app for the main gateway: sign in with an API key, chat (streamed answers, optionally grounded in a project),
manage projects (files, persistent memory, search) and, for admin keys, an operator overview of the gateway's own nodes and of other
gateways found through discovery. It also has the P2P-Web pages that fit a key-based public site (see "Parity with P2P-Web" below). The gateway serves it from the same origin (`DGW_WEB_DIR`), so there is no CORS and the CSP can be strict.

## 2. How it works
- React 19 + TypeScript, built with Vite 8 into static files (`dist/`, no source maps). One column, 44 px touch targets, safe-area padding, light and dark by system setting, bottom tab bar (Chat, Projects, Experimental, More, and Admin for admin keys); the tabs share the width by label length so all five fit on a 320 px phone.
- `src/api.ts` is the only code that talks to the gateway: `Authorization` header only, same-origin, no cookies, path segments percent-encoded, streamed chat parsed as SSE (`parseSSE`, `deltaOf`).
- The chat draft is kept in `localStorage` so a closed tab or a failed send does not lose it; a failed send puts the text back in the box. A Stop button aborts a running answer.
- The Admin tab appears when `GET /v1/admin/keys` accepts the key; the server checks the role on every call regardless.
- `src/pages/`: `Chat`, `Projects` (list, create, files, memory, search, delete), `Admin` (own nodes, recommendations with Approve/Dismiss, peers with measured latency, refresh, then `AdminKeys`: API keys, usage per key, audit log), `More` (Getting started, Usage, Connect an app, Lend your computer, About), `Experimental`.
- The gateway (`decentralized/gateway/src/static.ts`) loads `dist/` into memory at start-up, serves GET/HEAD for everything except `/v1/`, `/api/`, `/health`, `/metrics`, `/admin`, falls back to `index.html` for client routes, and never serves source maps or unlisted file types.
- `src/choices.tsx`: `ChoiceInput`, a text field with a native list of suggestions. Used for the monthly token cap, the hub's "what
  if" project count, a new group's name and the goal of an Auto Improve mission. Typing any other value works as before.

### Parity with P2P-Web
| P2P-Web page | Here | Notes |
|---|---|---|
| Chat, Projects | Chat, Projects tabs | Projects add files, memory and search, which P2P-Web does not have. |
| Keys (create, revoke, cap) | Admin > API keys | Secret shown once, in component state only; revoke asks first; `admin-root` cannot be revoked. |
| Usage | More > Usage (own key); Admin > API keys (every key) | `GET /v1/usage`, `GET /v1/admin/usage`. |
| Users / audit | Admin > Audit log | `GET /v1/admin/audit`: admin changes and refused admin requests, newest first, 50 shown. |
| Welcome | More > Getting started | Checklist with live progress from usage, projects, nodes and keys. |
| Keys page endpoint help | More > Connect an app | OpenAI and Ollama endpoints; the key is never put in an example. |
| Join | More > Lend your computer | How to attach an original node. |
| Support | More > About | |
| Experimental | Experimental tab | |
| Admin gateway, peers | Admin tab | Plus a network map (federation hub, gateway clusters, member gateways, this gateway, nodes, discovery peers), a Gateway clusters card (create, rename, delete, move members when the gateway holds `DGW_HUB_ADMIN_KEY_FILE`), a Project placement card (the hub's projects per gateway, whether project chats use the hub's pool, and a "what if" for another number of projects), recommendations, attach-a-node and federation cards. |
| Login and register with accounts | Sign-in screen: Email, Create account (when open), API key | Gateway accounts, `DGW_ACCOUNTS` ([decentralized-accounts.md](decentralized-accounts.md)). |
| Security (password, MFA) | More > Account | Change password; two-step sign-in with an authenticator app. |
| Users (accounts) | Admin > Accounts | Create with a one-time password, disable, delete. |
| Saved conversations, Results | not ported | They need server-side conversation storage that this gateway does not have. |

## 3. How it is secure
- CSP: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, plus `nosniff`, `Referrer-Policy: no-referrer`, a Permissions-Policy denying camera, microphone and geolocation (ASVS V14.4, CWE-79, CWE-1021, CWE-693).
- All model, note and file text is rendered by React as text; there is no `dangerouslySetInnerHTML`. A test streams `<img onerror>` and `<script>` and checks that no element appears (CWE-79).
- The key lives in memory and `sessionStorage` (gone with the tab); "Remember on this device" puts it in `localStorage` only on request; sign-out clears both; a 401 clears it (CWE-922 by choice, CWE-598: never in a URL).
- Files are only read into memory at gateway start-up, so request paths never reach the file system (CWE-22); traversal attempts are tested.
- A new API key's secret is shown once, kept only in React state (never in browser storage; a test and the phone check confirm it) and cleared by Done or a reload (CWE-922, CWE-312). Revoking asks for confirmation. Key names and audit paths are rendered as text (CWE-79). The Connect page never shows the signed-in key (CWE-200).
- A suggestion only fills the field: the page and the gateway check it like typed text (CWE-20, CWE-602). Suggestions are drawn
  as option attributes by React, never as HTML (CWE-79), and at most 600 per field (CWE-400). Passwords, codes and keys have none.
- Dependencies pinned exactly with a lockfile; `npm audit`: 0 vulnerabilities on 2026-11-09.

## 4. How to use it
```
cd decentralized/protocol && npm ci && npm run build
cd ../gateway-core && npm ci && npm run build
cd ../../decentralized/gateway && npm ci && npm run build
cd ../web && npm ci && npm run build && npm test
GATEWAY_ADMIN_KEY=... GATEWAY_ENROLL_TOKEN=... DGW_PROJECTS_DIR=/data/projects DGW_WEB_DIR=$PWD/dist node ../gateway/dist/src/main.js
node scripts/phone-check.mjs ./shots   # phone-width browser check (needs Playwright's Chromium)
```
Put TLS in front (`GATEWAY_TLS_CERT`/`GATEWAY_TLS_KEY` or a reverse proxy) before exposing it. For development `npm run dev` proxies `/v1` to `127.0.0.1:8080`.

`scripts/phone-check.mjs` starts a mock Ollama and the gateway, opens the app in Chromium at 390x844 (touch, mobile), and fails on horizontal scroll, touch targets under 44 px, console errors, CSP violations, a missing streamed answer or search hit. It writes screenshots.

## 5. Dependencies
`react` 19.3.1, `react-dom` 19.3.1; dev: `vite` 8.3.7, `@vitejs/plugin-react` 6.3.0, `typescript` 5.9.3, `vitest` 5.1.0, `jsdom` 31.0.0, `@testing-library/react` 16.3.3. Checked with `npm audit` (live registry) on 2026-11-09: 0 vulnerabilities. OSV and CISA KEV were not consulted separately.

## 6. Limitations and known risks
- Sign-in is an API key, or an email account when the gateway has `DGW_ACCOUNTS=on` (sign-up only when the operator opens it). The Admin tab is only a view; the server enforces the role.
- Chat history is not stored (only the draft); saved conversations from P2P-Web are not ported; no file download button in the UI yet (the API has it).
- Browser check covers Chromium at phone width only; other browsers are untested here.

## 7. Troubleshooting
- Blank page and a CSP message in the console: a build that adds inline scripts was served; rebuild with `npm run build`.
- `DGW_WEB_DIR must contain index.html`: run `npm run build` in `decentralized/web` first.
- "Projects are not enabled on this gateway": set `DGW_PROJECTS_DIR`.

## 8. Test evidence
- [Suggestions in fields: 51 unit tests and 35 phone checks, npm audit](../../HistoryTest/runs/2026-12-26_154755Z_web-easy_541d9eb/RUN.md) (2026-12-26). Earlier runs are linked in the changelog.
