# `scripts/setup_bundle.py`

**Purpose.** Keeps `P2P-AI-Desktop/core/setup-bundle.list`, the files the desktop app embeds ([files/setup-bundle-list.md](../files/setup-bundle-list.md)), in step with the repository.

**Synopsis.** `python3 -I scripts/setup_bundle.py update|check`

**Privileges.** None; it reads the git index and writes one file in the checkout.

| Argument | Effect |
|---|---|
| `update` | writes the list from `git ls-files -s` (only tracked files; new files must be `git add`ed first) |
| `check` | compares the list with what `update` would write |

**Exit codes.** 0 ok; 1 `check` found the list stale; 2 usage error, or a listed file is a symbolic link, has an unsafe path, or looks like a key or secret (the message names it).

**Environment.** None. Output: one line on stdout (or the error on stderr).

**Security.** Fixed `git` argument list, no shell (CWE-78); NUL-separated output so odd names cannot break parsing; paths checked (CWE-22); secret-shaped names refused (CWE-200, CWE-538).

**Examples.**

```bash
git add deploy/volunteer/new-overlay.yml
python3 -I scripts/setup_bundle.py update   # setup_bundle: wrote 783 files to P2P-AI-Desktop/core/setup-bundle.list
python3 -I scripts/setup_bundle.py check    # in local CI (desktop check) and first in release.yml
```

After `update`, rebuild the app (`npm run release` in `P2P-AI-Desktop/app`); `build.rs` embeds the listed files.
