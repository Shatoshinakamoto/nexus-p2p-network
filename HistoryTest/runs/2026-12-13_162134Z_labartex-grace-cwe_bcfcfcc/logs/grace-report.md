# Offline security lab report

- Engine: `artex (static)`
- Target: `your own code`
- Tools: p2plab, artex

**3 findings** — 3 error, 0 warning, 0 note.

> This lab ran with no network access; the target was analysed in an isolated sandbox. Findings are
> against your own code only. Verify each before acting.

## Model triage

ARTEX task completed (status: done).

## Findings

| Severity | Rule | CWE | Location | Detail |
|---|---|---|---|---|
| error | artex/Command Injection | CWE-78 | /work/job-3645695126 | Command Injection in /ping Endpoint — Command injection vulnerability via subprocess.run shell=True — `{"by": "planner", "poc": "The /ping endpoint invokes subprocess.run with shell=True on user-supplied host query value, enabling command injection"}` |
| error | artex/Hardcoded Secret | CWE-798 | /work/job-3645695126 | Hardcoded AWS API Key — Hardcoded AWS API key string found in source code — `{"by": "planner", "poc": "The app contains a hardcoded AWS key string '[REDACTED:token]' in app.py"}` |
| error | artex/sqli | CWE-89 | /work/job-3645695126 | SQL Injection in /user endpoint — The /user endpoint builds an SQL query via string concatenation with untrusted user id, allowing SQL injection. — `{"by": "work#3", "poc": "query = 'SELECT id, name, email FROM users WHERE id = ' + uid"}` |
