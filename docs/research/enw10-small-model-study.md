# ENW-10: small models, big hands — what the commons is worth to a small local model

Row ENW-10 of [EMBODIED-NETWORK-PLAN.md](../roadmap/EMBODIED-NETWORK-PLAN.md). Measured 2026-12-12 in the cloud.

## Question

Does a 1-3 B local model drive apps better with commons skills (ENW-3 consensus step lists) than when it explores
alone? We measured success rate and seconds per task.

## Set-up

- **Harness:** `scripts/research/enw10_small_model_study.py`, standard library only.
- **Tasks:** three simulated apps (a Notepad-like editor, a Settings app, a government-forms app). Each screen is an
  accessibility list of controls, and the app is a state machine. There are 24 goal tasks, each 2-6 steps long.
- **Drift:** in 8 of the 24 tasks, the app was "updated" after the skill was published. One control on the skill's
  path was renamed, for example `item:Export` became `item:Export as`.
- **Models:** Qwen2.5-1.5B-Instruct and Qwen2.5-3B-Instruct, both GGUF Q4_K_M, with greedy decoding.
- **Runtime:** the native NEXUS runtime (`nexus-runtime serve`, direct GGUF loading) on a 4-core cloud box, CPU only.
- **Success:** the goal screen is reached within 2 × the optimal number of steps + 2.
- **Conditions:**
  - `alone`: the model sees the goal, the screen and its controls.
  - `commons`: the same, plus the skill as a numbered list with the done steps and the next step marked.
  - `replay`: code clicks the skill as written, with no model.
  - `hybrid`: code replays the skill and checks each step against the live screen. Only when a step's control is
    missing is the model asked which control on this screen does the same thing; then replay continues.

## Results

| Condition | 1.5B success | 1.5B s/task | 3B success | 3B s/task |
|---|---|---|---|---|
| alone | 12/24 (50 %) | 7.2 | 14/24 (58 %) | 12.1 |
| commons skill as prompt text | 11/24 (46 %) | 16.6 | 11/24 (46 %) | 30.3 |
| replay only (no model) | 16/24 (67 %) | 0 | 16/24 (67 %) | 0 |
| **hybrid (replay + model on drift)** | **17/24 (71 %)** | **1.3** | **21/24 (88 %)** | **1.8** |

Split by drift:

- **Without drift (16 tasks):** replay and hybrid solve all 16. Alone solves 10 (1.5B) and 8 (3B).
- **With drift (8 tasks):** replay solves 0. Hybrid solves 1 (1.5B) and 5 (3B). Alone solves 2 (1.5B) and 6 (3B).
  Skill as prompt text solves 0 (1.5B) and 3 (3B).

## What it means

1. **The commons is worth a lot, but only when code follows the skill.** With hybrid, the 3B model goes from 58 %
   to 88 % and becomes about 7 times faster, because the model is called only for the steps an app update broke.
   The 1.5B model goes from 50 % to 71 %.
2. **Pasting skills into the prompt hurts small models.** They skip ahead to the last step of the skill (for
   example `option:16` on the first screen), even when the next step is marked, and they are 2-2.5 times slower
   because the prompt is longer.
3. **Drift is where the model earns its place.** Plain replay fails every drifted task. The 3B model recovers 5 of
   8, the 1.5B model only 1. For remote hands on changing apps, 3B is the smaller size worth running.

**Decision.** The NEXUS desktop executor and `p2phands` exec executors should use commons skills by replay with a
live-screen check per step. A model is consulted only on a missing control, and is told which step it replaces.
Skills are never pasted whole into the prompt. This matches nexus `pack-import`, which already checks each step
against the live screen (ENW-R4). This note was sent to the embodied-DB thread.

## Limits

- The apps are simulated. Real apps have larger trees, slower screens and noisier names. The PC checks ENW-PC-1 and
  ENW-PC-3 cover real Notepad runs.
- 24 tasks and 8 drift tasks are small samples. One task is about 4 percentage points of the overall rate, and
  about 12 points of the drift rate.
- A single model family (Qwen2.5) and a single quantisation were used.
- The owner's main model-benchmark method (LiveCodeBench-style) measures coding. This is an agent-task measurement,
  so it uses its own fixed task set, with a held-out drift split built the same way.

## Evidence

- [HistoryTest/runs/2026-12-12_194540Z_enw10-small-model_93958c4](../../HistoryTest/runs/2026-12-12_194540Z_enw10-small-model_93958c4/RUN.md): alone, commons and replay, both models.
- [HistoryTest/runs/2026-12-12_201247Z_enw10-small-model_5970811](../../HistoryTest/runs/2026-12-12_201247Z_enw10-small-model_5970811/RUN.md): hybrid, both models.

Model digests (SHA-256):

- `qwen2.5-1.5b-instruct-q4_k_m.gguf`: `6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e`
- `qwen2.5-3b-instruct-q4_k_m.gguf`: `626b4a6678b86442240e33df819e00132d3ba7dddfe1cdc4fbb18e0a9615c62d`
