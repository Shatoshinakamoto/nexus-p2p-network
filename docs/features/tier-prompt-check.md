# Tier prompt check (Jidoka) in the Go gateway (PRC-G-08, PRC-H-05)

Code: `internal/gateway/prompt_check.go`, hook in `preStages` (`server.go`); tests `prompt_check_test.go`. Setting `GATEWAY_TIER_PROMPT_CHECK`. Built 2026-12-14: PRC-H-05 adds one retry before the climb stops and a stronger content-word coverage check.

## 1. Overview
In tiered mode lower clusters write short notes that the final node receives as untrusted context. As in the C++ ladder (PromptVerifier, PRC-D-04), each note is now checked against the **original** prompt; a note that drifted is dropped and the climb stops, so it never reaches the final model.

## 2. How it works
Heuristic, deterministic, no model call: the keywords of the user's last message (letters, 4+ characters, lower case, first 64 distinct) must appear in the note in at least 15% (rung 0), 20%, 25%, then 30% of cases (same thresholds as the C++ verifier). Empty note: fail. A note of over 128 words and over ten times the prompt length is a hallucination risk: fail.

PRC-H-05 (2026-12-14) adds two things. **Stronger check:** when the prompt carries at least `contentWordsFloor` (12) content words after stop-word removal, the note must also carry at least `contentWordRatio` (0.8) of them, so a note that re-uses common keywords but drops the actual ask is refused. **Retry once:** a failed check re-sends the same lower tier once before the climb stops, so a transient or garbage first answer costs one extra lower-tier call; only a second failure stops the climb. On failure the gateway logs the cluster name and confidence only (no text) and stops asking higher tiers; notes already accepted are kept. The request still completes with the final node.

## 3. How it is secure
CWE-20/CWE-400: prompt cut at 64 KiB, note at 64 KiB, keyword count and word length bounded. CWE-532: no prompt or note text is logged. CWE-693: the retry is bounded (one extra lower-tier call per rung) and the new content check is defence in depth (two independent signals: a keyword set and content-word coverage). The check only removes untrusted content; `finalMessages` still labels notes untrusted. It is a heuristic: a passing note can still be wrong.

## 4. How to use it
Default on. `GATEWAY_TIER_PROMPT_CHECK=off` restores the old behaviour (all notes pass). Visible in Settings (`routing`).

| Key | Type | Default | Allowed | Security impact |
|---|---|---|---|---|
| `GATEWAY_TIER_PROMPT_CHECK` | bool | on | on, off (0/false/no/off = off) | off lets any contributor note through unchecked; keep on |

## 5. Dependencies
None new.

## 6. Limitations
Keyword overlap and content-word matching, not understanding. A long, multi-topic prompt may make a good short note fail; the only cost is losing that note (and the retry gives one more chance). The content-word check needs a prompt with at least 12 content words; shorter prompts keep the keyword rule alone. Not run against real models. This closes the gateway half of R-012 / brainstorm 01 "Jidoka" and PRC-H-05 (2026-12-14).

## 7. Troubleshooting
Log line "failed the prompt check" on every tiered request: the lower tier answers off topic on both attempts, or the prompt has few keywords; check the lower node, or set the switch off.

## 8. Test evidence
[HistoryTest run 2026-12-12_141236Z_gateway-caps_9654735](../../HistoryTest/runs/2026-12-12_141236Z_gateway-caps_9654735/RUN.md)
