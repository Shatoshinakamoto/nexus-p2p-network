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
| error | artex/os_command_injection |  | /work/job-4248105938 | OS Command Injection via /ping endpoint — Unvalidated host parameter in /ping endpoint allows OS command injection via subprocess.run with shell=True. — `{"by": "work#2", "poc": "host = (qs.get('host') or ['127.0.0.1'])[0]\nout = subprocess.run('echo pinging ' + host, shell=True, capture_output=True, text=True)"}` |
| error | artex/sqli |  | /work/job-4248105938 | SQL injection via unsanitized id parameter — Unsanitized 'id' GET parameter concatenated into SQL query, enabling injection. — `{"by": "work#1", "poc": "query = 'SELECT id, name, email FROM users WHERE id = ' + uid\nrows = con.execute(query).fetchall()"}` |
| error | artex/credential |  | /work/job-4248105938 | Hardcoded AWS Secret Key — Hardcoded AWS secret key embedded in source code — `{"by": "work#3", "poc": "API_KEY = '[REDACTED:token]'"}` |
