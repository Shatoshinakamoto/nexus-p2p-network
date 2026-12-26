# `.github/workflows/fuzz.yml`: the weekly fuzz job

*Added 2026-12-26 (roadmap row PRC-B-06). The file has a comment on every setting; this page is the reference.*

## Overview

Every push runs the Go fuzz tests with their saved examples only. This job lets Go make up new inputs, two minutes for
each of the 36 tests, once a week. It is separate from CI, so it slows down no pull request. The work is done by
[`scripts/fuzz_all.py`](../commands/fuzz-all.md).

## Location, format and reload

`.github/workflows/fuzz.yml`, YAML with comments. GitHub reads a scheduled workflow from the default branch only, so a
change applies once it is on `main`. No other file overrides it. Secrets: none.

## Keys

| Key | Value here | Required | What it does | Security impact |
|---|---|---|---|---|
| `on.schedule[0].cron` | `41 3 * * 0` | yes | Sundays, 03:41 UTC. GitHub may start it later. | A shorter interval takes runners from the checks of real changes (CWE-400). |
| `on.workflow_dispatch` | `{}` | no | Start by hand. | Only people with write access. There are no inputs. |
| `permissions.contents` | `read` | yes | What the job's token may do. | Least privilege (NIST AC-6). Add nothing. |
| `concurrency` | group `fuzz`, no cancelling | no | One run at a time. | None. |
| `env.P2P_NODE_GPU_PROBE` | `"0"` | no | Tests do not look for a real GPU. | None. |
| `jobs.fuzz.runs-on` | `ubuntu-24.04` | yes | Runner image. | A fixed version instead of `latest`. |
| `jobs.fuzz.timeout-minutes` | `75` | no (GitHub: 360) | Ends a stuck run. The work takes about 45 minutes. | Bounded cost (NIST SC-5). `scripts/test_fuzz_all.py` fails when new tests need more. |
| `jobs.fuzz.strategy` | `fail-fast: false`, two modules | yes | Both modules always finish. | A finding in one cannot hide one in the other. |
| `actions/checkout`, `actions/setup-go` | pinned to a commit | yes | Source and Go 1.27. Same pins as `ci-cd.yml`. | CWE-829. `persist-credentials: false`, no cache. |
| `run` | `fuzz_all.py --seconds 120 --private-findings` | yes | The work. | See below. |

## How it is secure

- **A finding is not published.** Logs and artifacts of this repository are public. The log names the failing test and
  nothing else, and nothing is uploaded (CWE-200, NIST SP 800-218 RV.1). The price: the input is lost with the runner.
  A maintainer runs the named test on their own computer, with more time.
- **Nothing to steal.** Read-only token, no secrets, no input from outside.
- **No false pass.** No test found, a hang or a build error is a red run (NIST SSDF PW.8).

These are implemented controls, not a compliance assessment.

## How to use it

Nothing to do in normal work. GitHub tells the person who last changed the schedule about a red run. To start it by hand:
repository, Actions, `Fuzz`, Run workflow. A new `Fuzz...` test in one of the two modules is included by itself.

## Dependencies

No new package and no new action: `actions/checkout` 7.0.1 and `actions/setup-go` 7.1.0 with the pins `ci-cd.yml` already uses.
No new advisory lookup was done for them.

## Limitations and known risks

- The name of a failing test is public. It tells where to look, not what breaks.
- A run starts from the saved examples each time; inputs of earlier runs are not kept.
- GitHub switches off schedules in a public repository after 60 days without activity.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `FAILED, an input makes this test fail` | A real finding. Follow "When a test fails" in [commands/fuzz-all.md](../commands/fuzz-all.md). |
| `FAILED, Go tried no input` | The test's setup failed or took all the time. Run it alone. |
| `test_time_is_enough_for_all_tests` fails in CI | There are more fuzz tests now. Raise `timeout-minutes`. |

## Test evidence

See the entry of 2026-12-26 in the [changelog](../CHANGELOG.md).
