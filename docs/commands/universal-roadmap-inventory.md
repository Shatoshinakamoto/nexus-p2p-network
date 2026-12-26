# `scripts/universal_roadmap_inventory.py`: universal roadmap census

Purpose: counts every task entry in the documents listed in the `## Sources` table of
[`docs/roadmap/UNIVERSAL-ROADMAP.md`](../roadmap/UNIVERSAL-ROADMAP.md) and writes the totals and a line-by-line
checklist beside it. It gives this repository the same "universal roadmap with totals" that nexus-engine has
(maintainer request, 2026-12-05). The same script, unchanged, is used in P2P-AI-IDE and the private master repository.

```sh
python3 scripts/universal_roadmap_inventory.py          # regenerate the totals and checklist
python3 scripts/universal_roadmap_inventory.py --check  # exit 1 if the committed files are stale
python3 -m unittest scripts/test_universal_roadmap_inventory.py
```

| Option | Type | Default | What it does |
|---|---|---|---|
| `--check` | flag | off | Build in memory and compare with the committed files; write nothing |
| `-h`, `--help` | flag | off | Show help |

* **What counts:** checkbox items (`[x]` done, `[~]` partial, `[ ]` open, `[-]` deferred) and rows of tables with a
  `Status` or `State` column, classified by emoji or leading keyword (`Done`, `Built`, `Partial`, `Designed`, `Open`,
  `Proposed`, `Next`, `Deferred`...). Code fences and HTTP status-code tables are skipped. Unknown cells are `unmarked`.
* **Outputs:** `docs/roadmap/UNIVERSAL-ROADMAP-TOTALS.txt`, `docs/roadmap/UNIVERSAL-ROADMAP-CHECKLIST.txt`.
* **Privileges:** a normal user; reads and writes only inside the checkout. No network access.
* **Environment read:** none.
* **Exit codes:** 0 success; 1 `--check` found stale output; 2 the index page is missing.
* **Security:** source links that resolve outside the repository are refused (CWE-22); files over 8 MiB are skipped
  (CWE-400); entry text has control and bidi characters removed before it is written (CWE-117); document content is
  never executed. Standard library only, so there is no dependency to audit (NIST SP 800-218 PW.4).
* **Limits:** the numbers are source entries, not deduplicated work, and "done" is the document's own claim.
