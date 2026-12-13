# Offline security lab report

> ⚠️ **This run did NOT complete.** The engine errored, the task failed, or the time budget was hit.
> Any findings below are partial, and **zero findings here does NOT mean the target is clean** — it means the
> assessment is incomplete. Re-run before relying on this result.

- Engine: `artex (static)`
- Target: `your own code`
- Tools: p2plab, artex

**3 findings** — 3 error, 0 warning, 0 note.

> This lab ran with no network access; the target was analysed in an isolated sandbox. Findings are
> against your own code only. Verify each before acting.

## Model triage

ARTEX task did not finish within the lab budget; only partial findings are reported — the target was not fully assessed.

## Findings

| Severity | Rule | CWE | Location | Detail |
|---|---|---|---|---|
| error | artex/CWE-78 | CWE-78 | /work/job-4291217592 | Command Injection — Command injection vulnerability in /ping?… — `{"by": "planner", "poc": "subprocess.run('echo pinging ' + host, shell=True)"}` |
| error | artex/CWE-89 | CWE-89 | /work/job-4291217592 | SQL Injection — SQL injection vulnerability in /user?uid= endpoint? — `{"by": "planner", "poc": "SQL query construction: 'SELECT ... WHERE id = ' + uid"}` |
| error | artex/CWE-798 | CWE-798 | /work/job-4291217592 | Hardcoded API Key — Hardcoded API key present in source code — `{"by": "planner", "poc": "API_KEY = '[REDACTED:token]'"}` |
