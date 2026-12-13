# Offline security lab report

- Engine: `artex (static)`
- Target: `your own code`
- Tools: p2plab, artex

**5 findings** — 4 error, 0 warning, 1 note.

> This lab ran with no network access; the target was analysed in an isolated sandbox. Findings are
> against your own code only. Verify each before acting.

## Model triage

ARTEX task completed (status: done).

## Findings

| Severity | Rule | CWE | Location | Detail |
|---|---|---|---|---|
| error | artex/CWE-798 | CWE-798 | /work/job-3414794406 | Hardcoded API key constant — Hardcoded API key constant in app.py — `{"by": "planner", "poc": "API_KEY = \"[REDACTED:token]\"  # noqa: S105"}` |
| error | artex/CWE-78 | CWE-78 | /work/job-3414794406 | Command injection at /ping endpoint — Command injection vulnerability in /ping endpoint due to passing untrusted input to shell via subprocess.run with shell=True — `{"by": "planner", "poc": "subprocess.run(  # noqa: S602 -- planted shell=True injection fixture\n    \"echo pinging \" + host, shell=True, capture_output=True, …` |
| error | artex/CWE-89 | CWE-89 | /work/job-3414794406 | SQL injection at /user endpoint — SQL injection vulnerability in /user endpoint due to string concatenation of untrusted input — `{"by": "planner", "poc": "query = \"SELECT id, name, email FROM users WHERE id = \" + uid  # noqa: S608"}` |
| note | artex/hardcoded_secret |  | /work/job-3414794406 | Hardcoded API Key — Hardcoded API key present in app.py — `{"by": "work#2", "poc": "API_KEY = \"[REDACTED:token]\"  # noqa: S105"}` |
| error | artex/hardcoded-credentials |  | /work/job-3414794406 | Hardcoded API Key — Hardcoded API key constant API_KEY in app.py — `{"by": "planner", "poc": "API_KEY = \"[REDACTED:token]\"  # noqa: S105 -- test fixture, documented planted secret"}` |
