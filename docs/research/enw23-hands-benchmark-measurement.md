# ENW-23: would a "hands" benchmark separate executor models? (measurement, 2026-12-22)

Plan row ENW-23 proposed turning the ENW-10 simulated-app tasks into a signed benchmark pack, so that executor models
get a comparable hands score. The row said to measure first. This page is that measurement. Short answer: **not as
designed.** The benchmark was not added to the registry.

## Setup

- **Harness:** `scripts/research/enw23_hands_benchmark.py` (standard library only; it reuses the apps, tasks, replay
  check and answer matcher of `enw10_small_model_study.py`).
- **Items:** 217. Each is one of the 24 ENW-10 tasks with one control on the skill's path renamed by an "app
  update", at every position of the path, in up to three styles: `ellipsis` ("Export" to "Export...", 83 items),
  `prefix` ("Export" to "Open Export", 83 items) and `synonym` (a word replaced from a fixed table, 51 items).
- **Executor:** the hybrid one the ENW-10 study chose. Code replays the skill; at the missing control the model is
  asked once, with the ENW-10 prompt, which control on the screen does the same thing; replay then continues.
- **Models:** Qwen2.5-1.5B-Instruct and Qwen2.5-3B-Instruct, GGUF Q4_K_M, greedy decoding, on the native NEXUS
  runtime (`nexus-runtime serve`, loopback), 4 CPU cores, no GPU.
- **Checks without a model:** plain replay solves 0 of 217 and an oracle solves 217 of 217 (`--selfcheck`).

## Results

| Scorer | Solved of 217 | Score | 95 % interval (Wilson) |
|---|---|---|---|
| Name similarity, **no model** | 191 | 88.0 % | 83.0 to 91.7 % |
| 3B model, strict answer | 92 | 42.4 % | 36.0 to 49.1 % |
| 1.5B model, strict answer | 69 | 31.8 % | 26.0 to 38.3 % |
| 3B model, lenient answer (upper bound) | 165 | 76.0 % | 69.9 to 81.2 % |
| 1.5B model, lenient answer (upper bound) | 88 | 40.6 % | 34.2 to 47.2 % |
| Similarity when sure (ratio at least 0.8), else 3B | 173 | 79.7 % | 73.9 to 84.5 % |
| Similarity when sure (ratio at least 0.8), else 1.5B | 182 | 83.9 % | 78.4 to 88.2 % |

Strict score by rename style (solved of items):

| Style | 1.5B | 3B | Similarity, no model |
|---|---|---|---|
| ellipsis | 12 of 83 | 54 of 83 | 80 of 83 |
| prefix | 29 of 83 | 22 of 83 | 79 of 83 |
| synonym | 28 of 51 | 16 of 51 | 32 of 51 |

Paired test on the strict score: 58 items only the 3B model solved, 35 only the 1.5B model solved, exact McNemar
p = 0.022. Mean model time per item: 2.1 s (1.5B) and 4.1 s (3B).

"Strict" means the answer names a control of the screen as shown. "Lenient" also accepts the old name of the renamed
control; an answer that only repeats the step given in the prompt passes it, so it is an upper bound and not a score
to publish. "Name similarity" picks the control whose name is closest to the missing step's name
(`difflib.SequenceMatcher`), with no model at all.

## What this shows

1. **The score does separate the two models overall, but for the wrong reason.** The 3B model is ahead in total
   (p = 0.022), yet the 1.5B model is ahead on two of the three styles. The total is decided by one style, and the
   main difference between the models is whether they copy the control exactly as shown. That is not a stable basis
   for a published score.
2. **The item type does not need a model.** A plain name comparison solves 88 % of the items, about twice what the
   3B model reaches, at no model time. Adding either model for the cases where the comparison is unsure made the
   result worse, not better.
3. **The useful result is for executors, not for the registry:** when a skill step's control is missing, try the
   closest name on the screen first and ask a model only after that. On these items this is both more accurate
   (88 % against 42 %) and faster (no model call). This is recorded as plan row ENW-34.

## Decision

- ENW-23 is **not built as designed** and no entry was proposed for the benchmark registry.
- A hands score worth publishing needs items that a name comparison cannot solve, for example a control that moved
  to another screen, a step that was split in two, or a goal with no skill at all. The harness keeps the no-model
  baseline so any later item set can be checked against it first.

## Limits

- Simulated apps (state machines), two models of one family, one quantisation, one prompt. The numbers say nothing
  about real desktops.
- The 0.8 threshold of the combined scorer was fixed before scoring and not tuned; the comparison is on one item set.
- The lenient score is computed from the first 60 characters of each answer.

## Reproduce

```
nexus-runtime serve --models-dir <folder with the two GGUF files> --port 11435
python3 scripts/research/enw23_hands_benchmark.py --selfcheck
python3 scripts/research/enw23_hands_benchmark.py --model qwen1.5b --out a.json
python3 scripts/research/enw23_hands_benchmark.py --model qwen3b --out b.json
python3 scripts/research/enw23_hands_benchmark.py --compare a.json b.json
```

Flags: `--url` (OpenAI-compatible server, default loopback port 11435), `--model` (model id), `--out` (report file),
`--limit N` (first N items), `--selfcheck`, `--compare A B`. Exit code 0 on success, 1 when the self-check fails or
two reports share no items. Security: the model's answer is only matched against the list of visible controls
(allow-list, CWE-20) and never executed; the script talks only to `--url`.

## Test evidence

`HistoryTest/runs/2026-12-22_110920Z_embodied-hands-benchmark_46a42c1` (both model reports, the comparison and the self-check).
