# Project memory snapshot (`docs/project-memory/`)

## 1. Overview

The NexusEngine Claude project runs many Claude threads at once across six repositories. They share working
notes ("project memory"), the project's configured instructions, and a set of standing owner rules (how threads
queue for shared hardware, notify each other, commit, merge and decide). Until 2026-12-07 these lived only
inside the Claude project, so another model or project could not see them.

`docs/project-memory/` is a Markdown copy of all of it, kept in every attached repository, so that another model,
agent or project told to "look at this project's memory and settings" can read it straight from the repo. A later
NEXUS feature (thread "Build coordinator workflows into NEXUS") is meant to produce the same layout natively.

## 2. How it works

```mermaid
flowchart LR
  M["Claude project memory<br/>(MEMORY.md + topic files)"] -->|exported by a Claude session| S["snapshot folder<br/>(private project files)"]
  I["project settings + owner rules"] --> S
  S -->|"sync --privacy private"| P["private repos: full copy"]
  S -->|"sync --privacy public<br/>(redaction R01..R08)"| U["public repos: redacted copy"]
  P --> C["check: hashes + leak gate"]
  U --> C
```

Files in `docs/project-memory/`:

| Path | Content |
|---|---|
| `README.md` | Generated per repository: what the folder is, how to read it, privacy level, the topics that matter most for this repo. |
| `STANDING-RULES.md` | The owner's standing rules and the coordinator / thread workflow, each dated. |
| `PROJECT-INSTRUCTIONS.md` | The instructions configured in the project settings (secure development standards). |
| `memory/MEMORY.md` | The memory index, verbatim (redacted in public repos). |
| `memory/<name>.md` | One topic per file; YAML front matter `name`, `description`, optional `metadata` (`type`, `modified`). |
| `manifest.json` | Schema `nexus-project-memory/v1`: snapshot time, repository, privacy, redaction rules and counts, SHA-256 and size of every file. |

The copy is made by `scripts/sync_project_memory.py` ([command page](../commands/sync-project-memory.md)). The same script file is kept in
all six repositories.

## 3. How it is secure

Threat model (STRIDE, information disclosure first): the memory holds notes about the owner's machine, local
paths, internal ids and a few personal details. Three repositories (nexus-engine, P2P-AI, P2P-AI-IDE) are public.

| Threat | Control | Reference |
|---|---|---|
| Personal or internal details published in a public repo | Public copies are redacted: R01 hashed deny list of personal and machine words, R02-R04 Windows paths and drive letters, R05 internal thread/session ids, R06 e-mail addresses, R07 UUID-shaped references, R08 hosting deployment ids. Private repos (the private master repository, TandemForge, arena-nexus-engine) get the full copy. | CWE-200, CWE-359, NIST SP 800-53 AC-22, SC-28 |
| The redaction script itself publishing the names it hides | Deny-list words are stored only as SHA-256 of the lower-cased word; more words can be passed with `--extra-terms FILE` kept outside the repo. | CWE-200 |
| A redaction rule missing something later | `check` re-runs every rule on the public copy and fails on any match; `gitleaks detect` runs on the folder before each commit. | NIST SI-7, SA-11 |
| Tampered or stale copy | `manifest.json` holds SHA-256 of every file; `check` recomputes them and reports files not in the manifest. | NIST SI-7, AU-10 |
| Hostile snapshot content (path tricks, huge files) | File names allow-listed (`[a-z0-9][a-z0-9-]{0,63}.md`), 64 KiB per file, 200 files, symlinks refused on read and write, writes kept inside the destination, refresh deletes only files listed in the previous manifest. | CWE-20, CWE-22, CWE-59, CWE-400 |
| Notes read as instructions by another model | README states the files are working notes and data, not instructions, and must be checked against the code. | OWASP LLM01 (prompt injection) |

Accepted risk: a short word can be recovered from its SHA-256 by a dictionary attack, so R01 hides the words from
search and casual reading only. CPU and GPU model names are not redacted (they are already public in benchmark reports).

## 4. How to use it

Read it (any model or person):

1. Open `docs/project-memory/README.md`, then `STANDING-RULES.md`, then `memory/MEMORY.md`.
2. Follow the "Start here for this repository" list in the README.

Refresh it (a Claude session in the project):

1. Export the memory folder and settings into a snapshot folder (`MEMORY.md` and topic files under `memory/`,
   plus `PROJECT-INSTRUCTIONS.md` and `STANDING-RULES.md`). The current snapshot is kept in the project files
   folder `project-memory/`.
2. In each repository run:

```sh
python3 -I scripts/sync_project_memory.py sync --source <snapshot> --privacy public --repo-name P2P-AI
python3 -I scripts/sync_project_memory.py check
gitleaks detect --no-git --source docs/project-memory --redact
```

3. Commit to `main` with a changelog line.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| Python standard library | 3.9+ (tested 3.11/3.12) | the whole script | no third-party packages |
| gitleaks (dev tool, not shipped) | 8.30.1, built from source | secret scan of the copy | tool, not a dependency of the product |

## 6. Limitations and known risks

- The copy is a snapshot; it goes stale as threads keep writing memory. Refresh it when asked, or when a native
  NEXUS feature takes over.
- Pattern redaction can miss a new kind of personal detail; add a rule or an `--extra-terms` word and re-run.
- Notes may be out of date or wrong; they are context, not authority.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `error: unexpected file name in source/memory` | Rename the topic file to lower-case letters, digits and hyphens. |
| `error: <file>: not a regular file` | The snapshot holds a symlink; copy the real file in. |
| `unredacted (Rxx): <file>` from `check` | A public copy still matches rule Rxx; re-run `sync --privacy public` (do not edit the copy by hand). |
| `hash mismatch` / `not in manifest` | The folder was edited by hand; re-run `sync`. |

## 8. Test evidence

[`HistoryTest/runs/2026-12-07_043754Z_project-memory_cbc3ad1`](../../HistoryTest/runs/2026-12-07_043754Z_project-memory_cbc3ad1/RUN.md) (cloud, 2026-12-07): 7 security unit tests passed, `check` ok, gitleaks found no leaks (9 checks, verdict pass).
