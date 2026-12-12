# Tier prompt check (Jidoka) in the Go gateway (PRC-G-08)

Code: `internal/gateway/prompt_check.go`, hook in `preStages` (`server.go`); tests `prompt_check_test.go`. Setting `GATEWAY_TIER_PROMPT_CHECK`.

## 1. Overview
In tiered mode lower clusters write short notes that the final node receives as untrusted context. As in the C++ ladder (PromptVerifier, PRC-D-04), each note is now checked against the **original** prompt; a note that drifted is dropped and the climb stops, so it never reaches the final model.

## 2. How it works
Heuristic, deterministic, no model call: the keywords of the user's last message (letters, 4+ characters, lower case, first 64 distinct) must appear in the note in at least 15% (rung 0), 20%, 25%, then 30% of cases (same thresholds as the C++ verifier). Empty note: fail. A note of over 128 words and over ten times the prompt length is a hallucination risk: fail. On failure the gateway logs the cluster name and confidence only (no text) and stops asking higher tiers; notes already accepted are kept. The request still completes with the final node.

## 3. How it is secure
CWE-20/CWE-400: prompt cut at 64 KiB, note at 64 KiB, keyword count and word length bounded. CWE-532: no prompt or note text is logged. The check only removes untrusted content; `finalMessages` still labels notes untrusted. It is a heuristic: a passing note can still be wrong.

## 4. How to use it
Default on. `GATEWAY_TIER_PROMPT_CHECK=off` restores the old behaviour (all notes pass). Visible in Settings (`routing`).

| Key | Type | Default | Allowed | Security impact |
|---|---|---|---|---|
| `GATEWAY_TIER_PROMPT_CHECK` | bool | on | on, off (0/false/no/off = off) | off lets any contributor note through unchecked; keep on |

## 5. Dependencies
None new.

## 6. Limitations
Keyword overlap, not understanding. A long, multi-topic prompt may make a good short note fail; the only cost is losing that note. No retry yet (stop only). Not run against real models. This closes the gateway half of R-012 / brainstorm 01 "Jidoka" (the rows themselves are not edited here).

## 7. Troubleshooting
Log line "failed the prompt check" on every tiered request: the lower tier answers off topic, or the prompt has few keywords; check the lower node, or set the switch off.

## 8. Test evidence
[HistoryTest run 2026-12-12_141236Z_gateway-caps_9654735](../HistoryTest/runs/2026-12-12_141236Z_gateway-caps_9654735/RUN.md)
