# `scripts/build_docs_bundle.py` - all the documentation in one file

## Purpose

Builds [DOCUMENTATION.md](../../DOCUMENTATION.md): every documentation page of the repository in one file, in parts,
with a table of contents. It is for reading offline, printing, searching, or giving the whole documentation to a model.
The pages themselves stay the place to edit. This is a documentation tool; product code never calls it.

One kind of page is not copied in: the bulk goal lists. The file links to each of them instead
([Pages that are linked, not included](#pages-that-are-linked-not-included)).

```
python3 scripts/build_docs_bundle.py [--root DIR] [--out FILE] [--with-history] [--check] [--list]
python3 -I scripts/test_build_docs_bundle.py      # its own unit tests
```

**Privileges.** An ordinary user. It reads Markdown files and writes one file. It runs `git ls-files` to find the pages.
No network.

## How it works

1. It lists the Markdown files git knows about, tracked or untracked but not ignored. Without git it walks the folder.
   It never includes `HistoryTest/`, dependency folders such as `node_modules/`, or build output.
2. It sorts them into parts, in this order. Each page appears once, in the first part that claims it. A page on the
   link-only list is taken out first, whatever part would have claimed it, and goes to the last part.

| Part | Pages |
|---|---|
| Start here | `README.md`, `tutorial.md`, `dockers.md` |
| Overview, design and security | `docs/*.md`, starting with the index, glossary, architecture, security model and decisions |
| Developer API reference | `docs/api/` |
| Tutorials | `docs/tutorials/` |
| Features, Commands, Configuration, Supporting files | `docs/features/`, `docs/commands/`, `docs/configuration/`, `docs/files/` |
| Projects | every Markdown file in `P2P-AI-Gateways/`, `P2P-AI-Nodes/`, `P2P-AI-Web/`, `decentralized/`, `P2P-AI-Distributed/`, `protocol/` |
| Deployment, scripts and repository guides | `deploy/`, `scripts/`, `DEPLOYMENT.md`, `BUILD.md`, `CONTRIBUTING.md`, `STATUS.md`, `NEXT_TODO.md`, `AI_INSTRUCTIONS.md`, `CLAUDE.md` |
| Policies and test plans | `docs/policies/`, `docs/testing/` |
| Other pages | anything in a folder the parts above do not name yet, so no page is dropped silently |
| History (only with `--with-history`) | `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md`, `docs/history/` |
| Goal lists (linked, not included) | the pages on the link-only list, one line each with a link and the size; always the last part, and left out when no page matches |

3. Each page is copied in with two changes, and the source page is never modified:
   * Headings move down one level, so a page's `# Title` becomes `## Title` under its part. Headings in code blocks stay.
   * Relative links are rewritten from the repository root, so they still work from `DOCUMENTATION.md`. A link to a
     heading of the same page points at that heading of the original page, because headings repeat across pages.
     Web links and links shown inside code stay as they are.

The output has no date or commit inside, so the same pages always give the same bytes.

## Pages that are linked, not included

A few pages are bulk goal lists: generated files with thousands of one-line goal rows each. The bundle does not copy
them in. Its last part, "Goal lists (linked, not included)", gives each of them one line:

```
- [`docs/roadmap/universal-100k/D01.md`](docs/roadmap/universal-100k/D01.md): 2356634 bytes
```

The line holds a link that works from `DOCUMENTATION.md` and the size of the page in bytes. The tool takes the size
from `stat` and never opens the page. The lines are in path order. The pages themselves are not changed and no row is
lost: every goal stays in its own page, one click away. The first paragraph of the bundle and its table of contents
say how many pages are linked this way.

Which pages these are is set by the list `LINK_ONLY` near the top of the script. It uses the same patterns as the
parts: `*` stays inside one folder. A page that matches is linked whatever its size.

| Entry | Pages today | Why it is there | Requested by | Date added |
|---|---|---|---|---|
| `docs/roadmap/universal-100k/*.md` | `D01.md` to `D12.md`, the pages behind [UNIVERSAL-100K-EXPANSION-INDEX.md](../roadmap/UNIVERSAL-100K-EXPANSION-INDEX.md) | Generated goal lists of 8,500 rows each, about 2.3 MB a page and 28 MB together. Copied in, they would make the bundle about 40 MB, and every rebuild commits that whole file again. | The repair of the bundle on 2026-12-22: these pages, added on 2026-12-17, are over the size cap, so the tool stopped and `DOCUMENTATION.md` could not be rebuilt. | 2026-12-22 |
| `docs/roadmap/UNIVERSAL-10K-P2P-EXPANSION-MATRIX.md` | that one page | A generated goal list of 10,200 rows, 2.3 MB. Over the cap, and left out for the same reason. | same | 2026-12-22 |

**The size cap is unchanged.** `MAX_FILE_BYTES` is still 2 MiB. A page over it that is not on this list still stops the
tool with exit code 2, when it writes and with `--check`. The list does not raise the cap for any page: a listed page
is not read at all.

### Changing the list safely

1. First try to keep the page under the cap: split it, or do not generate it as Markdown. The list is only for bulk
   generated lists that nobody reads from top to bottom.
2. Add one pattern to `LINK_ONLY`, with a comment that gives the date and the reason. Make it as narrow as possible:
   one file, or the `*.md` files of one folder that holds nothing else. Do not use `**/`.
3. Add the same pattern to `.gitattributes` with `text eol=lf`. The size in the listing is the size on disk, and a
   checkout with CRLF line endings would list other sizes (see [Limitations](#limitations)). A unit test fails when
   this line is missing.
4. Add a row to the table above, and the pattern to `test_shipped_link_only_list` in
   `scripts/test_build_docs_bundle.py`.
5. Run `python3 scripts/build_docs_bundle.py --list` and check that only the pages you mean end in `(link only)`.
   Then run the unit tests and rebuild the bundle.
6. A maintainer approves the change in review, like any change to the tool. Record it in `docs/CHANGELOG.md`.

### Risks of getting it wrong

* **A pattern that is too broad leaves pages out of the bundle.** A matched page is linked whatever its size, so a
  pattern such as `docs/roadmap/*.md` would turn every roadmap page into one line without any error. The marks in
  `--list`, the page counts in the first paragraph of the bundle and the test of the shipped list are there to show it.
* A new Markdown page in `docs/roadmap/universal-100k/` is linked, not included, even when it is small. Put a page
  that should be read in the bundle into another folder.
* The text of a linked page cannot be searched in `DOCUMENTATION.md`. Search the page itself.

## Options

| Option | Type, default | What it does |
|---|---|---|
| `--root DIR` | folder, the repository | The repository to read. |
| `--out FILE` | path, `DOCUMENTATION.md` | Where to write, relative to the root. It must stay inside the root. |
| `--with-history` | flag, off | Also include the change log, the security log and `docs/history/`, about 1.2 MB more. |
| `--check` | flag, off | Write nothing. Exit 1 when the file differs from what would be written. |
| `--list` | flag, off | Print the parts and their pages in bundle order, then exit. A page that the bundle only links to ends in `(link only)`. |

**Environment variables:** none. **Exit codes:** 0 written, or up to date with `--check`; 1 out of date with `--check`;
2 bad usage, a page over the size cap that is not on the link-only list, an unreadable page, or an output path outside
the root or through a symbolic link.

**Output of `--list`:** one `# Part title (number of pages)` line for each part, then its pages, each after two
spaces. A page that is linked and not included has the mark `(link only)` after its path, so
`--list | grep 'link only'` shows exactly those pages:

```
# Other pages (117)
  CREDITS.md
  ...
# Goal lists (linked, not included) (13)
  docs/roadmap/universal-100k/D01.md  (link only)
  ...
```

**Warnings:** when the size of a link-only page cannot be taken, because the file is missing or cannot be reached,
the tool prints `build-docs-bundle: warning: <page>: <error name>; listed without its size` on standard error. It
still lists the page, with `size not available` in place of the size, and the exit code does not change. A problem
with a page that is only linked never stops the bundle.

## How it is secure

* Pages are read as text, never run, and each is capped at 2 MiB (CWE-400). A page on the link-only list is not read
  at all: the tool only asks `stat` for its size, so the memory it uses does not grow with such a page. The list is
  the only way past the cap, and it is fixed in the script, not an option.
* A page that resolves outside the root, for example through a symbolic link, is skipped, not followed (CWE-22, CWE-59).
  The same check runs before the size of a link-only page is taken. A page that fails it gets no line and no size.
* The name of a link-only page is percent-encoded before it is written into the bundle or a warning, so a file name
  cannot end the link, start other markup or add a line (CWE-116, CWE-117).
* The link-only list cannot name a page that the bundle would leave out: a page under `HistoryTest/`, a dependency or
  build folder or the mirror of the private repository is never listed (CWE-200), and the change log and the security log only with
  `--with-history`.
* The output must be inside the root and is not written through a symbolic link (CWE-22, CWE-59).
* git runs with a fixed argument list and no shell (CWE-78).
* The bundle holds only what the pages hold. `HistoryTest/` is never included, so no test log reaches it. Pages must
  stay free of secrets, as the project rules say (CLAUDE.md section 4).

## Examples

```bash
# Basic: rebuild after changing docs.
python3 scripts/build_docs_bundle.py

# Common: see which part a new page lands in.
python3 scripts/build_docs_bundle.py --list | less

# Common: see which pages the bundle links to and does not include.
python3 scripts/build_docs_bundle.py --list | grep 'link only'

# Advanced: a full copy with the logs, for offline reading. Do not commit this copy.
python3 scripts/build_docs_bundle.py --with-history --out DOCUMENTATION-full.md
```

## Keeping it current

Rebuild the file in the same pull request as a docs change when you can. It is not required on every pull request,
because many threads change docs at once and the generated file would conflict every time. The docs cleanup and
release work rebuild it. On a merge conflict in `DOCUMENTATION.md`, do not edit it: take either side and rebuild it on
the merged tree. `.gitattributes` marks it `linguist-generated`, so GitHub folds it in diffs.

## Limitations

* The file is over 9 MB (2026-12-22), which may be too large for GitHub to show as a rendered page. Download it, or
  open it in an editor or a Markdown viewer.
* The bulk goal lists are linked, not included, so their rows are not in the file
  ([Pages that are linked, not included](#pages-that-are-linked-not-included)).
* The size shown for a linked page is its size on disk. `.gitattributes` keeps these pages on LF line endings (rule
  added 2026-12-22), so a new checkout lists the same sizes on Windows and on Linux. A working folder in which a Git
  that writes CRLF line endings (Git for Windows with `core.autocrlf=true`) checked these pages out before it had
  that rule still holds larger copies, and `--check` then reports the bundle out of date on that machine only. The
  fix is under [Troubleshooting](#troubleshooting).
* `--check` cannot see a change of a linked page that keeps its size, because nothing but the size of that page is
  in the bundle.
* A code span that wraps onto a second line can hide a link from the rewriter, so that link keeps its old relative
  path. Keep code spans on one line.
* Reference-style links (`[text][ref]`) are not rewritten.

## Troubleshooting

| Message | Fix |
|---|---|
| `DOCUMENTATION.md is out of date` | Run `python3 scripts/build_docs_bundle.py` and commit the result. |
| `--out must be inside the repository` | Pick a path under the root. |
| `<page>: larger than ... bytes` | A page grew past 2 MiB. Split it. Only a bulk generated goal list may go on the link-only list instead, in a reviewed change ([how](#changing-the-list-safely)). The cap stays at 2 MiB. |
| `warning: <page>: ...; listed without its size` | A link-only page that git still names is missing or cannot be reached. Put the file back, or finish removing it (`git rm`), then rebuild. |
| `DOCUMENTATION.md is out of date` on Windows only, and only the sizes in the last part differ | The linked pages were checked out with CRLF line endings, before the working folder had the `.gitattributes` rule for them (added 2026-12-22). Delete the files that `--list` marks `(link only)` from the working folder, then check out exactly those paths again: `git checkout -- docs/roadmap/universal-100k docs/roadmap/UNIVERSAL-10K-P2P-EXPANSION-MATRIX.md`. Git writes them again with LF. Other uncommitted work is not touched. |
| A new page is under "Other pages" | Add its folder to a part in `PARTS` at the top of the script. |

## Test evidence

| Date | Run | Result |
|---|---|---|
| 2026-11-12 | [2026-11-12_101511Z_docs_be4dff7](../../HistoryTest/runs/2026-11-12_101511Z_docs_be4dff7/RUN.md) | Unit tests: 11 passed, 0 failed |
| 2026-11-12 | [2026-11-12_101531Z_docs_be4dff7](../../HistoryTest/runs/2026-11-12_101531Z_docs_be4dff7/RUN.md) | Link and anchor check of the built file and the new pages: 0 bad |
