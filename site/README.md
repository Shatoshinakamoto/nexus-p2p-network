# P2P-AI Documentation Site (`site/`)

Static public documentation hub for **P2P-AI** (Distributed AI Inference Network), deployed to Vercel project **`p2p-ai-docs`**. Every page is built deterministically from hand-written guides (`site/content/**/*.page`), repository source code (Go gateway, account service, federation hub, environment variables), archived test history (`HistoryTest/`), real benchmark runs, and allow-listed `docs/` documents — with zero client-side frameworks, zero third-party network loads, and a strict `script-src 'self'; style-src 'self'` Content Security Policy.

## Directory layout

| Path | Role | Published? |
|---|---|---|
| `site/content/` | Hand-written `.page` sources and `_section.json` navigation files | Source only (excluded by `.vercelignore`) |
| `site/tools/` | Deterministic Node.js site builder (`build.mjs`), link/CSP/privacy checker (`check.mjs`), local loopback server (`serve.mjs`), and vendored asset copier (`vendor.mjs`) | Build tools only (excluded by `.vercelignore`) |
| `site/examples/apps/` | Runnable, zero-mock static web clients (`p2p-web-chat`, `peer-mesh-console`) talking directly to a local P2P-AI Go Gateway on loopback | Yes |
| `site/assets/` | Site CSS, UI interaction scripts, Three.js Visual Lab scenes, and build-generated search/history JSON | Yes |
| `site/vendor/` | Locally vendored third-party libraries (Three.js, etc.) copied by `vendor.mjs` so zero CDN requests occur | Yes |
| `site/diagrams/` | Pre-rendered light and dark Mermaid SVGs generated at build time | Yes |
| `site/*.html`, `site/*/*.html` | Generated static HTML output and `sitemap.xml` | Yes |
| `site/vercel.json` | Security headers, strict CSP (`connect-src 'self' http://127.0.0.1:* http://localhost:*`), and framing rules | Yes |

## Prerequisites

- **Node.js 20+** (Node.js 22+ recommended to match `P2P-AI-Web`).
- Install build-time dependencies once inside `site/tools/`:

```bash
cd site/tools
npm ci
```

## Build, check, and serve locally

### 1. Vendor local browser libraries (if `site/vendor/` is empty)

```bash
node site/tools/vendor.mjs
```

### 2. Build the static site

```bash
node site/tools/build.mjs
```

Pass `--no-diagrams` if headless Chromium is unavailable and you want Mermaid blocks rendered as source text temporarily:

```bash
node site/tools/build.mjs --no-diagrams
```

`build.mjs` reads:
- All `.page` files under `site/content/`, validating KaTeX math (`throwOnError: true`), substituting exact `{{fact}}` placeholders, and executing `gen` blocks.
- Route inventories for the Go Gateway, Account Service (`p2p-accounts`), and Federation Hub.
- Environment variable references across the codebase (`reference/environment-index.html`).
- Archived test history (`HistoryTest/INDEX.csv` and `HistoryTest/runs/`), TandemForge and sharded benchmark runs, and roadmap phases.
- Allow-listed `docs/` Markdown files rendered into `site/reference/`.

### 3. Run the public-release gate (`check.mjs`)

Always run the checker before committing or deploying:

```bash
node site/tools/check.mjs
```

`check.mjs` fails (exit code `1`) if ANY of the following fail:
1. **Links & anchors**: every relative link, image, and `#fragment` points to an existing built target.
2. **CSP cleanliness**: zero inline `<script>`, zero inline `<style>`, zero `style="..."` attributes, zero `on*=` event handlers, and zero cross-origin `src`/`<link>` loads.
3. **Privacy & secrets**: zero personal email addresses, machine names, local user home folders, non-textbook private IPs, private keys, or API key / bearer token strings in any published file.
4. **HTML structure**: every page has `lang`, `<title>`, and exactly one `<h1>`.
5. **Response headers**: `vercel.json` enforces `script-src 'self'`, `style-src 'self'`, loopback-only `connect-src`, and `frame-ancestors 'none'` on documentation pages.

### 4. Verify runnable example JavaScript syntax

```bash
node --check site/examples/apps/p2p-web-chat/app.js
node --check site/examples/apps/peer-mesh-console/app.js
```

### 5. Preview locally with production security headers

```bash
node site/tools/serve.mjs --port 8099
# Open http://127.0.0.1:8099/
```

`serve.mjs` binds exclusively to `127.0.0.1`, refuses access to `tools/` and `content/`, and applies the same CSP headers declared in `site/vercel.json`. Serving from `http://127.0.0.1:<port>` also unlocks the interactive **Run against my engine** live API panels and both loopback example apps (`examples/apps/p2p-web-chat/` and `examples/apps/peer-mesh-console/`).

## Deploying to Vercel (`p2p-ai-docs`)

Vercel serves the pre-built static files inside `site/` directly (no remote build step; `site/.vercelignore` excludes `tools/` and `content/`).

The Vercel project `p2p-ai-docs` is connected to this repository with the root folder `site`. A merge to `main` that changes something under `site/` is deployed to production. Other branches are not deployed, except branches named `site-preview/<topic>`, which get a preview address. A push that changes nothing under `site/` makes no deployment. The rules and every header are explained in [`docs/configuration/site-vercel.md`](../docs/configuration/site-vercel.md).

```bash
# 1. Build and pass every check locally
node site/tools/build.mjs
node site/tools/check.mjs

# 2. Merge to main (or push a site-preview/<topic> branch to look at a preview first)

# 3. After the deployment, confirm the NEXUS sites still fit together
node site/tools/check-ecosystem.mjs --site p2p --live
```

After deploying, verify:
- Strict security headers (`Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`) on `/` and `/examples/apps/p2p-web-chat/`.
- Interactive 3D scenes under `/lab/` load cleanly from same-origin `/vendor/`.
- Search index and TestHistory explorer load from `/assets/`.

## Links to the other NEXUS sites

The project bar under the page header, the "NEXUS projects" row of the footer, the project cards on the home page and the repository table on the credits page are written from `site/tools/ecosystem.json`. The same file is kept in the four repositories that publish a site. Link to another NEXUS site only through a page that site promises there; `check.mjs` fails on any other cross-site link and on a link to a repository outside the public allow-list. See [`docs/files/site-ecosystem.md`](../docs/files/site-ecosystem.md) and [`docs/commands/site-check-ecosystem.md`](../docs/commands/site-check-ecosystem.md).

## Authoring rules for `.page` files and examples

- Every `.page` file must have YAML front matter (`title`, `description`, optional `group`, `order`, `layout`, `scene`) and **exactly one `# H1`**.
- Never place inline `<script>`, `<style>`, `style="..."`, or `on*=` attributes in `.page` files or `examples/apps/*`.
- Never use `innerHTML` in example JavaScript; construct DOM nodes with `document.createElement` and write untrusted strings with `textContent`.
- Keep all example network calls strictly confined to `/^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?$/` and never ship mocked/simulated gateway responses.
- Keep all math expressions valid KaTeX (`$...$` inline, `$$...$$` display); wrap shell variables such as `$GATEWAY_ADMIN_KEY` in backticks or code blocks so `$` is never misinterpreted as math.
- Never include personal emails, hostnames, local machine paths, or real credentials; use `@example.org`, `/home/user`, and `127.0.0.1`.
