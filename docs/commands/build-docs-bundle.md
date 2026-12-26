# `scripts/build_docs_bundle.py` - all the documentation in one file

## Purpose

Builds [DOCUMENTATION.md](../../DOCUMENTATION.md): every documentation page of the repository in one file, in parts,
with a table of contents. It is for reading offline, printing, searching, or giving the whole documentation to a model.
The pages themselves stay the place to edit. This is a documentation tool; product code never calls it.

```
python3 scripts/build_docs_bundle.py [--root DIR] [--out FILE] [--with-history] [--check] [--list]
python3 -I scripts/test_build_docs_bundle.py      # its own unit tests
```

**Privileges.** An ordinary user. It reads Markdown files and writes one file. It runs `git ls-files` to find the pages.
No network.

## How it works

1. It lists the Markdown files git knows about, tracked or untracked but not ignored. Without git it walks the folder.
   It never includes `HistoryTest/`, dependency folders such as `node_modules/`, build output, or the machine-made goal
   lists `docs/roadmap/universal-*/` and `UNIVERSAL-10K-*.md` (over 200 MB).
2. It sorts them into parts, in this order. Each page appears once, in the first part that claims it.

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

3. Each page is copied in with two changes, and the source page is never modified:
   * Headings move down one level, so a page's `# Title` becomes `## Title` under its part. Headings in code blocks stay.
   * Relative links are rewritten from the repository root, so they still work from `DOCUMENTATION.md`. A link to a
     heading of the same page points at that heading of the original page, because headings repeat across pages.
     Web links and links shown inside code stay as they are.

The output has no date or commit inside, so the same pages always give the same bytes.

## Options

| Option | Type, default | What it does |
|---|---|---|
| `--root DIR` | folder, the repository | The repository to read. |
| `--out FILE` | path, `DOCUMENTATION.md` | Where to write, relative to the root. It must stay inside the root. |
| `--with-history` | flag, off | Also include the change log, the security log and `docs/history/`, about 1.2 MB more. |
| `--check` | flag, off | Write nothing. Exit 1 when the file differs from what would be written. |
| `--list` | flag, off | Print the parts and their pages in bundle order, then exit. |

**Environment variables:** none. **Exit codes:** 0 written, or up to date with `--check`; 1 out of date with `--check`;
2 bad usage, a page over the size cap, an unreadable page, or an output path outside the root or through a symbolic link.

## How it is secure

* Pages are read as text, never run, and each is capped at 2 MiB (CWE-400).
* A page that resolves outside the root, for example through a symbolic link, is skipped, not followed (CWE-22, CWE-59).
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

# Advanced: a full copy with the logs, for offline reading. Do not commit this copy.
python3 scripts/build_docs_bundle.py --with-history --out DOCUMENTATION-full.md
```

## Keeping it current

Rebuild the file in the same pull request as a docs change when you can. It is not required on every pull request,
because many threads change docs at once and the generated file would conflict every time. The docs cleanup and
release work rebuild it. On a merge conflict in `DOCUMENTATION.md`, do not edit it: take either side and rebuild it on
the merged tree. `.gitattributes` marks it `linguist-generated`, so GitHub folds it in diffs.

## Limitations

* The file is over 3 MB, which may be too large for GitHub to show as a rendered page. Download it, or open it in an
  editor or a Markdown viewer.
* A code span that wraps onto a second line can hide a link from the rewriter, so that link keeps its old relative
  path. Keep code spans on one line.
* Reference-style links (`[text][ref]`) are not rewritten.

## Troubleshooting

| Message | Fix |
|---|---|
| `DOCUMENTATION.md is out of date` | Run `python3 scripts/build_docs_bundle.py` and commit the result. |
| `--out must be inside the repository` | Pick a path under the root. |
| `<page>: larger than ... bytes` | A page grew past 2 MiB. Split it, or raise `MAX_FILE_BYTES` in a reviewed change. |
| A new page is under "Other pages" | Add its folder to a part in `PARTS` at the top of the script. |

## Test evidence

| Date | Run | Result |
|---|---|---|
| 2026-11-12 | [2026-11-12_101511Z_docs_be4dff7](../../HistoryTest/runs/2026-11-12_101511Z_docs_be4dff7/RUN.md) | Unit tests: 11 passed, 0 failed |
| 2026-11-12 | [2026-11-12_101531Z_docs_be4dff7](../../HistoryTest/runs/2026-11-12_101531Z_docs_be4dff7/RUN.md) | Link and anchor check of the built file and the new pages: 0 bad |
