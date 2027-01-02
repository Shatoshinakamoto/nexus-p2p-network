# `site/vercel.json`: how the public site is deployed and which headers it sends

*Added 2026-12-22. The file cannot hold comments (JSON), so every key is explained here.*

`site/vercel.json` configures the Vercel project `p2p-ai-docs`, which serves the folder `site/` of this
repository at `https://p2p-ai-docs.vercel.app/`. Vercel reads the file from the commit it deploys. Since 2027-01-02 Vercel builds the pages at
publish time from `site/content/`, `site/tools/` and the repository's documents, so the published pages always match the
commit. The reference pages (`site/reference/`) are no longer committed. Diagram pictures still are, because the
publishing machine has no browser: run `node site/tools/build.mjs` after adding a diagram and commit the new files in
`site/diagrams/` (without them the page shows the diagram's source text).

The build reads folders above `site/`, so the Vercel project setting **Include source files outside of the Root Directory**
must stay on.

## Location, load order and reload

| Question | Answer |
|---|---|
| Where | `site/vercel.json`. The project setting **Root Directory** is `site`, so this is the project's `vercel.json`. |
| Format | JSON, checked against the schema named in `$schema`. No comments. |
| Precedence | A key in this file wins over the same setting in the Vercel dashboard. Settings that are not in the file (Root Directory, the connected repository, the production branch, which must be `site-live`) live in the dashboard. |
| Reload | Merge the change to `main`. The [`site-live` workflow](site-live-workflow.md) then moves the branch `site-live` to that commit and Vercel deploys it. Nothing is reloaded in place. |
| Local preview | `node site/tools/serve.mjs` serves the files in `site/` with these redirects, slashes and headers. `node site/tools/check.mjs` tests the header rules, and `node --test site/tools/browse.test.mjs` follows every old address to a page. |
| Secrets | None. The file must never hold a token, a key or a private host name. |

## Keys

| Key | Type | Default (Vercel) | Value here | Required | What it does | Security impact |
|---|---|---|---|---|---|---|
| `$schema` | string | none | `https://openapi.vercel.sh/vercel.json` | no | Lets editors check the file. | None. |
| `cleanUrls` | boolean | `false` | `false` | no | `false` keeps the `.html` in page addresses, which is what every link on the site uses. | None. |
| `trailingSlash` | boolean | not set | `true` | no | Folder addresses end in `/`, so relative links inside a folder resolve the same way everywhere. | None. |
| `installCommand` | string | detected | `cd tools && npm ci --ignore-scripts` | yes | Installs the six build packages of `site/tools/package.json` from the lock file. | `npm ci` installs only the locked versions with their integrity hashes, and `--ignore-scripts` stops packages running code while installing (CWE-1357, NIST SA-12/SR-3). |
| `buildCommand` | string | detected | `cd tools && node build.mjs && cd .. && rm -rf tools content README.md .generated.json diagrams/*.failed diagrams/.style-version` | yes | Builds the pages, then removes the builder and page sources so they are not served. | Only fixed names are removed, inside the deployment's own copy. No secret is read; the build uses only `VERCEL` and `VERCEL_GIT_COMMIT_SHA`. |
| `outputDirectory` | string | detected | `.` | yes | Serves the folder `site/` itself. | Everything left in `site/` after the build is public. |
| `git.deploymentEnabled` | object of branch pattern to boolean | every branch `true` | `{"**": false, "site-live": true, "site-preview/**": true}` | no | Which branches Vercel deploys. Patterns use minimatch; a branch is deployed when any matching pattern is `true`. Here: only `site-live` (production; a workflow moves it when `site/` changed on `main`) and branches named `site-preview/...` (previews on request). A push to `main` itself makes no deployment. | Fewer public preview copies of unfinished pages (CWE-200), and pushes that do not touch the site cannot use up the daily deployment allowance (CWE-400, NIST SC-5). Recommended: keep `"**": false` and keep `main` out of the list. |
| `redirects` | array | none | see the table below | no | Old addresses that still have links on the web are sent to the page that replaced them. | Every destination is a fixed path on this site, so none can be used to send a visitor elsewhere (CWE-601). Keep destinations relative. |
| `headers` | array | none | see the table below | yes for this site | Response headers per path pattern. | These are the site's main browser-side controls. `check.mjs` fails when the policy is weakened. |

### Why `main` is not deployed directly

Vercel makes one deployment for every push to a branch it watches, and its Hobby plan allows 100 deployments a day
for the whole account ([limits](https://vercel.com/docs/limits)). A deployment that a build rule skips still counts:
Vercel's page on the Ignored Build Step says canceled builds "will still count towards your deployment quotas"
([project settings](https://vercel.com/docs/project-configuration/project-settings)).

On 2026-12-22 the allowance ran out and Vercel refused new deployments of all four NEXUS sites. Counted at 12:10 UTC
that day, the four repositories had 134 first-parent commits on `main` in the 24 hours before (engine 33, database
24, P2P network 63, IDE 14), and 3 of them changed a file under `site/`. A rule that runs inside a deployment cannot
help, because the deployment already counts when the rule runs. The deployment must not be created at all. That is
what `git.deploymentEnabled` does, and it knows only branch names. Hence the branch `site-live`: the
[`site-live` workflow](site-live-workflow.md) moves it only when a push to `main` changed something under `site/`,
and it is the only branch Vercel deploys to production.

An earlier version of this file, from the same day, deployed `main` and used the key `ignoreCommand` to skip pushes
without site changes. The key was removed because skipped deployments count.

The Vercel project setting **Production Branch** must be `site-live` (project Settings, Environments, Production,
Branch Tracking). While it is still `main`, a deployment of `site-live` is a preview and has to be promoted by hand.

### `redirects`

| `source` (path pattern) | `destination` | `permanent` | Why |
|---|---|---|---|
| `/wiki(\.html\|/)?` | `/reference/` | `false` | An address of an earlier version of the site. |
| `/visuals(\.html\|/)?` | `/lab/` | `false` | An address of an earlier version of the site. |
| `/status(\.html\|/)?` | `/roadmap/` | `false` | An address of an earlier version of the site. |
| `/screenshots(\.html\|/)?` | `/gallery/` | `false` | An address of an earlier version of the site. |
| `/architecture(\.html\|/)?` | `/learn/full-stack-architecture.html` | `false` | An address of an earlier version of the site. Until 2026-12-22 it led to a page that does not exist. |
| `/whitepaper(\.html\|/)?` | `/learn/` | `false` | An address of an earlier version of the site. |
| `/(api\|tutorials\|examples)\.html` | `/$1/` | `false` | An address of an earlier version of the site. |
| `/example/(.*)` | `/examples/` | `false` | An address of an earlier version of the site. |
| `/lab/p2p-nxdb-remote-snapshot(\.html\|/)?` | `/lab/p2p-artifact-merkle-store.html` | `false` | The lab was removed on 2026-12-22: no code in this repository reads a remote database snapshot. The target shows how pieces of a package are checked. |
| `/lab/p2p-site-bundle-federation(\.html\|/)?` | `/lab/p2p-lesson-bundle-federation.html` | `false` | The lab was removed on 2026-12-22: no code in this repository shares learned websites. The target shows what gateways do share. |
| `/lab/p2p-cold-slice-prefetch(\.html\|/)?` | `/lab/p2p-pipeline-stage-split.html` | `false` | The lab was removed on 2026-12-22: no code in this repository fetches model layers ahead of time from a peer. The target shows how layers are split over computers. |
| `/lab/p2p-dp-clip-noise(\.html\|/)?` | `/lab/p2p-multi-krum-filter.html` | `false` | The lab was removed on 2026-12-26: no code in this repository limits updates and adds noise to them (differential privacy). The target shows the checks on an update that do exist. |

Vercel does the slash step of `trailingSlash` first: `/wiki` becomes `/wiki/`, and only then the redirects are looked at.
A pattern must therefore allow the slash at the end, `(\.html|/)?`. Until 2026-12-26 it did not, and every old address
without `.html` ended at "not found".

`permanent: false` answers 307, so a redirect can be changed later without browsers remembering the old one.

### `headers`

| Paths (`source`) | Header | Value | What it does | Secure value | Reference |
|---|---|---|---|---|---|
| `/(.*)` | `X-Content-Type-Options` | `nosniff` | Browsers must not guess a file type, so a text file cannot be run as script. | `nosniff` | CWE-430, ASVS V14.4 |
| `/(.*)` | `X-Frame-Options` | `DENY` | The page cannot be shown inside a frame on another site (clickjacking). | `DENY` | CWE-1021, ASVS V14.4 |
| `/(.*)` | `Referrer-Policy` | `strict-origin-when-cross-origin` | Other sites learn only the origin a visitor came from, not the page. | `strict-origin-when-cross-origin` or stricter | CWE-200, ASVS V14.4 |
| `/(.*)` | `Cross-Origin-Opener-Policy` | `same-origin` | A window opened from another origin gets no handle on this page. | `same-origin` | CWE-1021 |
| `/(.*)` | `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()` | Camera, microphone, location, payment, USB and interest cohorts are off for the page and its frames. | every unused feature set to `()` | NIST CM-7 (least functionality) |
| `/(.*)` | `Strict-Transport-Security` | `max-age=63072000; includeSubDomains` | Browsers use HTTPS only for two years. | `max-age` of at least one year | CWE-319, NIST SC-8, ASVS V14.4 |
| `/(.*)` | `Content-Security-Policy` | `default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'none'` | Only files from this site may load as script or style; no inline script or style runs. A page can connect to this site only. | `script-src 'self'; style-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'` | CWE-79, OWASP A03, ASVS V14.4 |
| `/diagrams/(.*)` | `Content-Security-Policy` | `default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'` | Generated diagram files are plain SVG pictures with a style block inside. This rule lets that style apply and allows nothing else: no script, no network, no framing. | `script-src 'self'; style-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'` | CWE-79, OWASP A03, ASVS V14.4 |
| `/(assets|vendor|diagrams|screenshots)/(.*)` | `Cache-Control` | `public, max-age=3600, must-revalidate` | Static files are cached for an hour and then checked again, so a fix reaches readers within the hour. | short `max-age` with `must-revalidate` | none (availability) |

A later rule adds to or replaces the header of an earlier rule for the paths it matches.

Until 2026-12-22 `connect-src` also allowed `http://127.0.0.1:*` and `http://localhost:*`, and `/examples/apps/` had a rule
of its own that allowed framing. They were meant for buttons and example apps that call a gateway on the reader's own
computer. That could not work, because the gateway sends no permission for pages of other addresses
([features/site-pages.md](../features/site-pages.md)). Both were removed, so a page of the site cannot probe programs on a
reader's computer even if a mistake let foreign text into it.

## Annotated example

The comments are for this page only; remove them in a real file.

```jsonc
{
  "$schema": "https://openapi.vercel.sh/vercel.json",
  "cleanUrls": false,            // keep .html in addresses
  "trailingSlash": true,         // folder addresses end in /
  "git": { "deploymentEnabled": { "**": false, "site-live": true, "site-preview/**": true } }, // deploy site-live and asked-for previews only
  "redirects": [ { "source": "/old(\\.html|/)?", "destination": "/new/", "permanent": false } ],
  "headers": [ { "source": "/(.*)", "headers": [
    { "key": "Content-Security-Policy", "value": "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'" }
  ] } ]
}
```

## How to change it safely

1. Edit `site/vercel.json` on a branch.
2. Run `node site/tools/check.mjs`. It fails if the Content-Security-Policy allows inline or remote script or style, a
   connection to another address or framing, if a rule for a sub-folder is looser than the general one, and if a redirect
   leads to a page of this site that does not exist.
3. To see a preview before merging, push the branch under the name `site-preview/<topic>`.
4. Merge to `main`, wait for the `site-live` workflow and the deployment, then open the site and run `node site/tools/check-ecosystem.mjs --site p2p --live`
   ([command page](../commands/site-check-ecosystem.md)).

The owner approves changes to this file. Loosening a header is a security change and needs an entry in
[`SECURITY-LOG.md`](../SECURITY-LOG.md).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| A push to `main` made no deployment | Intended when nothing under `site/` changed. If `site/` did change, open the run of the `site-live` workflow in the repository's Actions tab; see [site-live-workflow.md](site-live-workflow.md). |
| A work branch has no preview | Only `site-live` and `site-preview/...` branches are deployed. Push the work under the name `site-preview/<topic>`. |
| `site-live` moved but the site still shows the old pages | The project's Production Branch is not `site-live`, so the new deployment is a preview. Set the Production Branch, or promote that deployment. |
| Vercel answers "more than 100 deployments" (code `api-deployments-free-per-day`) | The account's daily allowance is used up. Wait for the 24-hour window to move on; do not retry in a loop. |
| Every address answers "not found" | Check that the project's Root Directory is `site`. |

