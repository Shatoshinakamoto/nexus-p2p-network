# `scripts/offline_lab_e2e.py` — offline security lab end-to-end check

Checks the offline security lab's engine and its fail-closed guard without a container stack (ADR-063,
[features/offline-security-lab.md](../features/offline-security-lab.md)). It builds `p2plab` and `p2psandbox` from
this checkout, writes a throw-away target with planted issues (Python eval, MD5, a fake AWS key; Go
`InsecureSkipVerify`; a C `strcpy`; an unquoted shell `rm`), and checks:

1. `p2plab catalog` and `p2plab plan` print JSON (schema `p2p-lab-tools/v1`, a plan with items);
2. `p2plab scan` writes `findings.json`, `findings.sarif` (SARIF 2.1.0) and `report.md`, flags eval, MD5 and
   InsecureSkipVerify, and **no report file holds the planted secret or the target's absolute path**;
3. the report carries a tool plan with a reason for every catalogue tool (and a "Tool plan" section in `report.md`);
4. with `--offline`, the scan runs in a fresh network namespace and must have **no tool errors**;
5. with `--require-tools`, the named catalogue tools must have run;
6. `p2psandbox` in lab mode refuses to start in this networked environment (the guard fails closed).

## Synopsis

```
python3 -I scripts/offline_lab_e2e.py [--keep] [--offline] [--require-tools ID[,ID...]]
```

Privileges: none (run as a normal user). `--offline` uses `unshare -rn` (an unprivileged user + network namespace),
so it needs Linux with util-linux and unprivileged user namespaces enabled.

## Options

| Option | Argument | Default | What it does | Security note |
|---|---|---|---|---|
| `--keep` | none | off | Keep the temporary working folder (`.offline-lab-e2e-*` in the repo root) for inspection. | It holds the fake secret and the reports; delete it afterwards. |
| `--offline` | none | off | Run `p2plab catalog`, `plan` and `scan` inside `unshare -rn` (no network interfaces at all), the way the lab runs, and fail on any tool error. | Proves the selected tools work with no network; a tool that silently needs the network fails here. |
| `--require-tools` | comma-separated catalogue ids (letters, digits, `-`) | none | Fail unless every named tool ran (see the tool plan in `report.md` for why one did not). Use it in the toolbox image: `semgrep,bandit,gosec,gitleaks,flawfinder,shellcheck`. | Input is pattern-checked. |

## Environment

The script passes its own environment to `p2plab`, minus `P2P_LAB_TARGET`, with `P2P_LAB_OUT` set to its temp folder,
`P2P_LAB_INFER_SOCKET` empty (no model triage) and `P2P_LAB_SEMGREP_RULES` defaulting to the repo's
`deploy/lab/semgrep-rules`. `PATH` decides which external tools are available (see `p2plab plan`). It needs `go` to
build the binaries.

## Exit codes and output

`0` every check passed (one `PASS:` line); `1` a check failed (`FAIL:` and one line per failure); `2` a usage or
build error. It also prints the external tools that ran, the number of findings and any tool errors.

## Examples

```bash
# Basic (whatever tools are on PATH; networked):
python3 -I scripts/offline_lab_e2e.py

# The lab's way: no network at all:
python3 -I scripts/offline_lab_e2e.py --offline

# Verify a toolbox build (inside the image or with its tools on PATH):
python3 -I scripts/offline_lab_e2e.py --offline \
  --require-tools semgrep,bandit,gosec,gitleaks,flawfinder,shellcheck
```

## Dependencies

Python standard library; `go` (to build); `unshare` for `--offline`. The fixture's secret is a documented AWS
example key, never a real credential.
