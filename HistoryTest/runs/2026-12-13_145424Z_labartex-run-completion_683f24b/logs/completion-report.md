# Offline security lab report

- Engine: `artex (static)`
- Target: `your own code`
- Tools: p2plab, artex

**1 findings** — 1 error, 0 warning, 0 note.

> This lab ran with no network access; the target was analysed in an isolated sandbox. Findings are
> against your own code only. Verify each before acting.

## Model triage

ARTEX stopped after recording 1 finding(s) (it did not formally close its goal — expected for a static review, which has no network traffic to attach). Treated as a settled review.

## Findings

| Severity | Rule | CWE | Location | Detail |
|---|---|---|---|---|
| error | artex/CWE-798 | CWE-798 | /work/job-2060376260 | Hardcoded AWS API Key — Hardcoded AWS API key present in app.py — `{"by": "planner", "poc": "API_KEY = '[REDACTED:token]'"}` |
