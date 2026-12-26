# Site tools: `build.mjs`, `check.mjs`, `serve.mjs`, `vendor.mjs`

*Page added 2026-12-22. Code: `site/tools/`. The checkers with their own pages are
[`check-pages.mjs`](site-check-pages.md), [`check-ecosystem.mjs`](site-check-ecosystem.md) and
[`check-labs.mjs`](site-check-labs.md). How pages are written: [features/site-pages.md](../features/site-pages.md).*

The public documentation site is a static site built from this repository. None of the scripts needs root, none
listens beyond the own computer, and none calls an API.

| Script | Purpose | Network | Writes |
|---|---|---|---|
| `build.mjs` | Builds every page into `site/` | none (a local headless browser draws new Mermaid diagrams) | `site/**.html`, `site/diagrams/`, `site/assets/search-index.json`, `site/assets/history-runs.json`, `site/sitemap.xml`, `site/.generated.json`, the generated lab scenes and lab pages |
| `check.mjs` | Checks links, page policy, privacy patterns, page structure, headers, the links to the other NEXUS sites, the Visual Labs, and that every diagram was drawn | none | nothing |
| `serve.mjs` | Serves `site/` on the own computer with the production headers | listens on `127.0.0.1` or `localhost` only | nothing |
| [`browse.mjs`](site-browse.md) | Opens every page and every Visual Lab in Chromium, desktop and phone, and reports errors and things that do not fit | nothing but its own page server; with `--live` the public site | nothing; with `--shots` pictures in the folder you name |
| `vendor.mjs` | Copies the pinned three.js build into `site/vendor/three/` with SHA-256 sums | none | `site/vendor/three/` |

Requirements: Node.js 20 or newer. Install the pinned build dependencies once with `cd site/tools && npm ci`
(`npm ci` verifies the integrity hashes of the lock file). New diagrams need the Chromium of Playwright.

## `build.mjs`

```text
node site/tools/build.mjs [--no-diagrams] [--quiet]
node site/tools/build.mjs --page <section>/<id>
```

| Flag | Default | Meaning |
|---|---|---|
| `--no-diagrams` | off | Do not start a browser for new Mermaid diagrams; they are shown as source text, and `check.mjs` keeps the marks of an earlier build |
| `--quiet` | off | Print only warnings and the summary |
| `--page <section>/<id>` | off | Render one hand-written page as a trial, for example `learn/glossary`, and write nothing. Takes 3 to 5 seconds. The value must match a fixed pattern (CWE-22) |

There are no short forms and no environment variables. Exit codes: `0` built; `1` a page failed (the message names
the file and the generator); `2` wrong value after `--page`.

### Diagrams

Every Mermaid block becomes two SVG files, `site/diagrams/<hash>-dark.svg` and `-light.svg`, named after the SHA-256
of the block. Two faults are handled since 2026-12-22:

* **A block that Mermaid cannot read.** The build leaves `site/diagrams/<hash>.failed` with the parser's message and
  the first lines of the block, the page shows the source text, and `check.mjs` fails (kind `diagram`). Search for the
  quoted lines, correct the block and rebuild. Usual causes: a `;` inside a message of a sequence diagram (use a
  comma), and a bracket, slash, comma or `|` inside flowchart text without double quotes (write `A["text (x)"]` and
  `-->|"label (x)"|`). The marks are not uploaded to the public site.
* **A lost `<` or `>`.** Mermaid drops a `>` in a flowchart label and takes `<id>` for a tag, so "TLS >= 1.2" was
  drawn as "TLS = 1.2". The build now hands both signs over as text, and it refuses a drawing in which one is
  missing. You can write the signs as they are.

## `check.mjs`

```text
node site/tools/check.mjs [--links-only] [--json]
```

| Flag | Default | Meaning |
|---|---|---|
| `--links-only` | off | Check only links and anchors |
| `--json` | off | Print `files`, `pages`, `links` and `problems[]` as one JSON object |

Exit codes: `0` no problem; `1` at least one problem, printed as `kind file: message`; `2` the site has not been
built.

| Kind | Fails when |
|---|---|
| `links`, `anchors` | a relative link or image, or an `#anchor`, has no target |
| `policy` | a page holds an inline script, an inline style, an event handler, or loads something from another origin |
| `privacy` | a published file holds an e-mail address, a machine name, a user-name path, a private address or something shaped like a credential |
| `structure` | a page has no title, no main heading or no language |
| `pages` | a hand-written page breaks a rule of [`check-pages.mjs`](site-check-pages.md) |
| `headers` | `site/vercel.json` lets a page load scripts or styles from elsewhere, connect to another address or be framed, a rule for a sub-folder is looser than the general one, or a redirect leads to a page that does not exist (kind `links`) |
| `ecosystem` | a link to another NEXUS site breaks a rule of [`site/tools/ecosystem.json`](../files/site-ecosystem.md) |
| `labs` | a Visual Lab breaks a rule of [`check-labs.mjs`](site-check-labs.md), or its generated files are out of date |
| `diagram` | a diagram could not be drawn, so the page would show its source text |

## `serve.mjs`

```text
node site/tools/serve.mjs [--port 8080] [--host 127.0.0.1]
```

| Flag | Default | Allowed | Meaning |
|---|---|---|---|
| `--port` | `8080` | 1024 to 65535 | TCP port |
| `--host` | `127.0.0.1` | `127.0.0.1`, `localhost` | Listen address; anything else is refused with exit code 2 |

Exit codes: `0` stopped with Ctrl-C; `1` the port is in use; `2` bad argument. Only `GET` and `HEAD` are answered.
The redirects of `site/vercel.json` work here too. Like Vercel, the server puts the missing slash behind a folder address
before it looks at them.

## `vendor.mjs`

```text
cd site/tools && npm ci && node vendor.mjs
```

No flags. It refuses to copy when the installed three.js version differs from the pinned one, and writes the SHA-256
of every copied file to `site/vendor/three/VERSION`.

## Security notes

| Script | Risk | Control |
|---|---|---|
| `build.mjs` | Documents of this repository become public | Allow-list of documents and redaction (CWE-200), then `check.mjs` again; text is escaped, no inline script or style (CWE-79); `git` runs with a fixed argument list and no shell (CWE-78) |
| `build.mjs` | A drawing could carry a script | A drawing with a script, an event handler, a `javascript:` address or an outside reference is refused (CWE-79); `<` and `>` of a label only ever become text |
| `check.mjs` | A finding could repeat a secret | It prints the name of the pattern and a masked sample; text of a diagram mark is cut to 240 characters without control characters (CWE-532, CWE-117) |
| `serve.mjs` | A local web server could be reached from outside | It listens on the own computer only; dot-files, `tools/` and `content/` are never served (CWE-22) |
| `vendor.mjs` | A changed library | Version and SHA-256 are compared and written down (NIST SP 800-161) |

No flag turns a rule off.

## Examples

```sh
# Basic: build and check
node site/tools/build.mjs && node site/tools/check.mjs

# Common: look at the result on this computer
node site/tools/serve.mjs --port 8080

# Advanced: the names of all pages whose diagram was not drawn, as data
node site/tools/check.mjs --json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).problems.filter(p=>p.kind==="diagram")))'

# Tests (no network; they write only to a temporary folder)
node --test site/tools/*.test.mjs
```
