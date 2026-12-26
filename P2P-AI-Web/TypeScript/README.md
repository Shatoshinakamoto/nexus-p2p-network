# P2P-AI Web Front-end

Next.js 16 (App Router, React 19) application for P2P-AI (Distributed AI Inference Network): accounts, chat, projects, API keys, usage, and admin pages. It can send chats to a real P2P-AI gateway (gateway mode), straight to Ollama (direct mode), or to a built-in simulated network for demos and tests.

## Project structure
```
P2P-AI-Web/TypeScript/
├── src/
│   ├── app/
│   │   ├── page.tsx, layout.tsx   # landing and root layout
│   │   ├── login/                 # sign-in page
│   │   ├── app/                   # signed-in pages: chat (page.tsx), projects, keys, usage, join, admin (incl. admin/network: the decentralized gateway's view)
│   │   └── api/                   # route handlers: auth, chat, generate, models, tags, projects, conversations, artifacts,
│   │                              #   api-keys, usage, users, admin, settings, clusters, peers, network, join,
│   │                              #   gateway, health, version, ui, v1 (OpenAI-compatible)
│   ├── components/                # shell, session, UI primitives, usage hook
│   └── lib/                       # config, db (SQLite), auth, crypto, http (CSRF, limits), ratelimit, usage,
│                                  #   engine (simulated pipeline), gateway client, Ollama compat, scoring, seed
├── public/                        # static assets and demo seed CSVs (clusters, peers, gateway config)
├── tests/unit, tests/e2e          # vitest unit and security tests, Playwright smoke test
├── docs/                          # SECURITY.md (auth, sessions, quotas), CHANGELOG.md, TEST_RESULTS.md
├── Dockerfile, .dockerignore      # production image (standalone server, non-root)
└── .env.example                   # local configuration template (no secrets)
```

## Data storage
The app stores everything in **SQLite** through Node's built-in `node:sqlite` module, at `DB_PATH` (default `./data/p2p.sqlite`; the Docker image uses `/data/p2p.db`). The file is readable by the app's user only (0600, set at every start). Tables: `users`, `sessions`, `api_keys`, `projects`, `conversations`, `messages`, `usage_events`, `settings`, `audit_log`, plus `clusters`, `models`, `peers` and `peer_models` for the simulated network. The schema is created on first start. There is no PostgreSQL dependency, and `DATABASE_URL` is not read.

Run one instance per database file. SQLite on a local volume does not support several writers on different hosts, and the rate limiter and quotas are per process (see [docs/SECURITY.md](docs/SECURITY.md)).

## Getting started (local development)
Requires Node.js 22.
```bash
cd P2P-AI-Web/TypeScript
npm ci                      # exact versions from package-lock.json
cp .env.example .env        # then edit; never commit .env
npm run dev                 # http://localhost:3000, this computer only
```
The development server listens on `127.0.0.1` only (since 2026-12-22; Next.js would use every network address by default). It is not hardened for a network: to look at the app from another device, build it and use `npm run start` behind a reverse proxy with TLS.

For the first start, set `ADMIN_EMAIL` and a 12+ character `ADMIN_PASSWORD` in `.env`. An admin is created only if none exists. Remove both lines afterwards.

To run with the gateway and Ollama in containers, use the root compose stack instead: [DEPLOYMENT.md](../../DEPLOYMENT.md).

## Configuration
Every variable is read in `src/lib/config.ts` and documented, with its security impact, in [DEPLOYMENT.md](../../DEPLOYMENT.md#configuration). The most important ones:

| Variable | Default | Purpose |
|---|---|---|
| `DB_PATH` | `./data/p2p.sqlite` | SQLite database file. |
| `ENGINE_MODE` | `auto` | `auto`, `simulated` or `ollama`. |
| `OLLAMA_URL` | empty | Ollama for direct mode. |
| `GATEWAY_URL`, `GATEWAY_API_KEY` | empty | Gateway mode. The key is a secret. |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | empty | One-time first-admin bootstrap. |
| `ALLOW_REGISTRATION` | `false` | Self-registration stays closed unless exactly `true`. |
| `COOKIE_SECURE`, `TRUST_PROXY` | production: `true`, `false` | Cookie and proxy settings. |

## Accounts and security
There are no default credentials, and registration is closed by default. Passwords are hashed with scrypt; sessions are opaque server-side tokens; cookie requests need same-origin plus a CSRF token; quotas and rate limits fail closed. Details: [docs/SECURITY.md](docs/SECURITY.md).

## Tests
```bash
npm run lint
npm run typecheck
npm test                # vitest: tests/unit (core and security)
npm run test:e2e        # Playwright smoke test (needs browsers installed)
```

## Production image
`Dockerfile` builds a Next.js standalone server (`NEXT_OUTPUT_STANDALONE=1`) on a digest-pinned `node:22-alpine`, installs dependencies with `npm ci`, removes npm and other package managers from the runtime stage, and runs as the unprivileged `p2p` user, which can write only `/data`. `.dockerignore` keeps `.env*`, keys and local data out of the build context (see [docs/files/web-dockerignore.md](../../docs/files/web-dockerignore.md)).

## License
Apache License 2.0. Copyright 2026 Johnathan Edward Brown. See the repository [LICENSE](../../LICENSE).
