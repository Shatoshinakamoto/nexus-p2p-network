# `scripts/dco-exemptions.txt` — DCO sign-off exemptions

## What it is
A short allow-list of commits on `main` that `scripts/check_dco.py` (the DCO gate in local CI, `scripts/local-ci.json`)
does not flag for a missing `Signed-off-by:` line. It exists only for history that was already published before the
sign-off rule was enforced in every working session. It is not a way to skip sign-off for new work.

## Who reads it
`scripts/check_dco.py` (`load_exemptions()`), on every run. Nothing in shipped code reads it.

## Format
One entry per line: `<full 40-hex commit sha>  <reason>`. `#` starts a comment.

```text
# comment
0a35079e438d96dbb5b85ebd1947198a71f9cf9d  owner-era commit before sign-off enforcement
```

- Only an exact full SHA counts. A short or malformed SHA is reported and ignored, so an entry can never exempt
  commits by prefix (SECURITY: allow-list, CWE-20).
- A reason is required. A line without one is ignored.
- A missing file means no exemptions (fails closed).

## Entries
| Entries | Why | Requested by | Added |
|---|---|---|---|
| 53 commits on `main` from 2026-12-13 to 2026-12-19 (listed in the file) | Made by the repository owner's own account and by Claude sessions working for the owner, before every session ran `git commit -s`. Adding sign-offs now would mean rewriting published `main` history, which breaks every clone and every open branch. | Thread "Sync repos and fix CI with local runs" (owner's request to get CI green before pushing) | 2026-12-19 |

## How to change it
- **Add:** only for commits that are already on `main` and cannot be rewritten. Needs the repository owner's approval in
  the commit or PR. Every new commit must be signed off instead (`git commit -s`, see `CONTRIBUTING.md`).
- **Remove:** safe at any time; the gate then reports those commits again when it scans their date range.

## Risks of misconfiguring it
- An entry weakens the provenance record for that commit: it carries no contributor certification. Keep the list
  limited to the owner's own history. Never add a third-party contributor's commit; ask them to sign off.
- The gate scans by date (`--since`), so old entries are harmless once their commits fall outside the scanned range.

See also: `docs/SECURITY-LOG.md` (2026-12-19, accepted risk).
