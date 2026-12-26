# `.p2p/checks.json` — a project's check commands

## What it is

An optional file in a project's workspace that lists the commands which check the project (tests, linters, type
checks). The Go gateway reads it, together with the `run` lists of the project's flow file stages
([flow-file.md](flow-file.md)), when an approval window in mode `writes_checks` decides a `run_command` call
([approval-window-run-trees.md](../features/approval-window-run-trees.md), ADR-060). Only a call whose argument list is
exactly one of these commands is approved by the window; everything else goes to a person.

* Location: `.p2p/checks.json` at the root of the project's **main version** (drafts and copies are not read).
* Read by: `approval_window.go` (`projectChecks`), when a window is opened and at every window decision.
* Changed by: the project's owner only, with `confirm_flow_change: true` (`flow_guard.go`), like the flow file.
* Added: 2026-12-07, requested by the maintainer's ADR-060 B1 answer ("writes plus checks by default").

## Format

JSON with one key, `checks`: a list of argument lists. Each list has 1 to 64 non-empty strings without control
characters, at most 4096 bytes in all. The file is at most 16 KiB; at most 32 commands are read (flow file stages
first). Invalid entries are skipped; an unreadable file counts as empty.

```json
{
  "checks": [
    ["go", "test", "./..."],
    ["npm", "test"],
    ["python3", "-m", "pytest", "-q"]
  ]
}
```

There is no shell: `["make", "test", "&&", "curl", "x"]` is one command with five arguments, and `"make test"` as a
single string is never matched against `["make", "test"]`.

## Entries

Projects own their entries. When you add one, note in the commit message why the command is safe to run without a
person watching (it should only read the workspace and print results).

## How to change it safely

* Only the **project owner** can change it, and only with `confirm_flow_change: true` in the request. This holds for a commit, a
  snapshot restore, the promote of a draft and the changes collected from a node's copy
  ([project-drafts.md](../features/project-drafts.md)). An editor gets 403 `flow_change_needs_owner`. The owner's first commit
  into an empty project needs no confirmation.
* Up to 2026-12-26 editors could change it too. After the update, the owner should read the file once: the commands that are in it
  stay in force.
* A change does not reach windows that are open: they hold every check command for a person (reason `checks_changed`) until a new
  window is opened.
* Review changes to this file like CI configuration.
* Keep commands narrow: a test runner, not an interpreter that runs any script (`["bash", "-c", "..."]` would let a
  model run anything a window approves).

## Risks of misconfiguring it

* A broad command (a shell, `python3` with no fixed script, `make` targets that download and run code) turns the
  window into an any-command window for that command.
* A command such as `make test` runs what the workspace copy says, and a run may edit that. Name commands whose steps you would let
  the run write itself.
* A command that writes outside the workspace or reaches the network is only limited by the sandbox runner.
