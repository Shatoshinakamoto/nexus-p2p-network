# Hand-written pages of the documentation site

*Page added 2026-12-22.*

## 1. Overview

The guides, tutorials, examples and index pages of the public site are text files in `site/content/`. The builder turns
them into HTML. Until 2026-12-22 nothing compared them with the programs, and it showed: the first run of the new checker
found 95 problems in 40 pages, among them options and routes that do not exist.

One fault was larger. Every API page and four example web apps offered to call a gateway on the reader's own computer
from the browser. That could never work: neither the gateway nor the account service sends the header
`Access-Control-Allow-Origin`, so a browser hides the answer from a page of another address. This was tested with the
real gateway (`GET /health` with an `Origin` header has no such header, `OPTIONS` is answered with 404). The pages now
show a `curl` command for each route.

## 2. How it works

```mermaid
flowchart LR
  P["site/content/SECTION/ID.page"] --> B["build.mjs: header, links, facts"]
  G["Go source of the gateway, the account service and the programs"] --> A["lib/api.mjs: routes"]
  G --> F["lib/goflags.mjs: options"]
  G --> E["lib/envscan.mjs: environment variables"]
  A --> N["lib/gen.mjs: tables"]
  F --> N
  E --> N
  N --> B
  A --> Q["lib/apipages.mjs: API pages with curl commands"]
  B --> O["site/SECTION/ID.html"]
  Q --> O
  P --> C["lib/page-checks.mjs"]
  O --> K["check.mjs"]
  C --> K
```

A page starts with a header between two lines of `---`:

| Header key | Required | Meaning |
|---|---|---|
| `title`, `description` | yes | The title in lists and in the browser tab; one sentence for cards and search results |
| `group` | all but index pages | One of the groups in `site/content/<section>/_section.json` |
| `order` | no | Number, sorts pages inside a group |
| `status` | guides | `tested`, `partial`, `untested` or `planned`. Shown as a badge under the title |
| `status_note` | no | What the badge leaves out, for example what was never run on Windows |

The body is Markdown with these additions:

| Written as | Gives |
|---|---|
| `:::plain`, `:::honest`, `:::note`, `:::warn` ... `:::` | A box. Every guide needs `plain` (the subject in plain words) and `honest` (what does not work or was not tried) |
| `[text](repo:P2P-AI-Gateways/Go/internal/gateway/config.go)` | A link to the file on GitHub. The path must exist |
| `[text](doc:docs/features/reach-post-quantum.md)` | A link to that document's page on the site |
| `{{routes.gateway}}` and other facts | A number counted while building. An unknown name stops the build |
| a code block `gen flags program=p2preach cmd="serve"` | The options of a Go program with type, default and help text, from its source. `cmd=shared` shows the options that all its commands share; `names=a,b` picks some, and a name that is not under `cmd` stops the build |
| `gen routes service=gateway prefix=/v1/models` | Routes with method, access and source file |
| `gen env prefix=GATEWAY_NODE_` | Environment variables with the files that read them |
| `gen source path=... from="..." to="..."` | A real file of the repository, whole or in part |
| `gen pages`, `gen doc-list`, `gen gallery`, `gen api-summary` | Cards and lists |

A `live` block is refused with a message that says why.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Script or markup reaches a reader | Page text is escaped; the policy of the site allows no inline script or style | CWE-79, OWASP ASVS V5.3 |
| A page of the site talks to a server on the reader's computer | `connect-src 'self'`: no page can open a connection to another address. `check.mjs` fails if this is loosened | CWE-693, CWE-200 |
| A reader copies a command that prints a key into the shell history | The commands name a shell variable (`$P2P_KEY`, `$GATEWAY_ADMIN_KEY`), never a value | CWE-798, CWE-214 |
| A body with a quote ends the quoted part of a command early | The body of a curl example is quoted for the shell, tested in `api-pages.test.mjs` | CWE-78 |
| A page or generator reads a file outside its folder | Fixed patterns for every path, no `..`, a list of allowed folders | CWE-22 |
| A page keeps a wrong command, option or route | Missing names stop the build or the check | NIST SP 800-53 SI-7 |
| A private name, an inner address or a key is published | Text rules in `lib/page-checks.mjs`, and `hidePrivate` over everything the builder writes | CWE-200, CWE-798, NIST SP 800-53 AC-22 |

## 4. How to use it

```sh
cd site/tools && npm ci --ignore-scripts && cd ../..        # once
node site/tools/build.mjs --page learn/glossary              # renders one page as a trial, writes nothing
node site/tools/check-pages.mjs --only learn/glossary        # the same, plus the text rules
node site/tools/build.mjs                                    # writes the HTML and draws new diagrams
node site/tools/check.mjs                                    # everything, before a merge
node --test site/tools/*.test.mjs
```

To add a page, create `site/content/<section>/<id>.page`, run the commands and commit the page together with the built
files. To remove one, delete its file and add a redirect in [`site/vercel.json`](../configuration/site-vercel.md) if
people may have linked to it; `check.mjs` fails when a redirect leads to a page that does not exist.

## 5. Dependencies

The packages of the builder (`site/tools/package.json`, exact versions with integrity hashes in the lock file) did not
change. They run only while building; a reader's browser loads none of them except the style sheet of the math package.
`npm audit` of 2026-12-22 in `site/tools`: no known vulnerability.

## 6. Limitations and known risks

- The checker knows whether a command, an option or a route exists, not whether they fit together. The commands on a page
  are run by hand when the page is written; the build does not run them.
- Options are read from Go's `flag` calls. A program that reads its arguments in another way is not covered.
- The checks for wording and for keys are pattern lists. They catch the usual mistakes, not every one.
- A curl command cannot stand in for the signed messages of nodes and member gateways; those routes have no example.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `Cannot find package 'markdown-it'` | Run `npm ci --ignore-scripts` in `site/tools`. |
| `p2preach has no option --...` | Look at `p2preach -h` or at the `gen flags` table and correct the page. |
| `no server answers GET /...` | The route has another name or method. The API pages list every route. |
| `live blocks are not available` | Replace the block with a `curl` command. |
| `redirect to a page that does not exist` | Correct the destination in `site/vercel.json`. |

## 8. Test evidence

`HistoryTest/runs/2026-12-26_132601Z_site_5ab818c` (all tests of the site tools, the build check and the links between the sites).
