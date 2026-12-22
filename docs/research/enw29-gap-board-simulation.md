# ENW-29: what is a gap board worth? (simulation, 2026-12-22)

Plan row ENW-29 proposed that the network says which pack closes a published "cannot do yet" gap. The rule for such
ideas is to build only what a measurement supports, on speed, accuracy or usage. No network runs yet that could be
measured, so this page is a **simulation with stated assumptions**. Its use is to compare designs under the same
demand, not to predict numbers for a real network.

Short answer: naming the intents of a pack's skills gives most of the gain. A board on top is worth it only when the
replay reports name the intent as well; closing gaps on a pack's overall vote declares many gaps solved that are not.

## Setup

- **Harness:** `scripts/research/enw29_gap_board_sim.py` (standard library, no network, no model, seeded).
- **World:** 12 apps with 10 intents each. Every day each node needs one skill, drawn from a Zipf law. If it has a way
  that works, it is served. If not, it reports the gap and tries up to 3 packs the gateway points it to; each try
  sends a report. Every day each explorer (a sandbox) works on one gap with at least 5 reporters, succeeds half the
  time and publishes a pack with that skill plus, with 30 % each, other skills of the same app.
- **Quality:** a published skill is good with 70 %. A good skill works on a node 9 times out of 10, a bad one once in
  20.
- **k = 5** for a gap to be public and for a gap to be closed. 90 days, 10 seeds, the same seeds for every gateway.

| Gateway | What nodes and explorers see |
|---|---|
| `today` | the gap list; packs per app with their overall replay score |
| `tags` | the same, and every pack names the intents its skills have |
| `board-pack` | a board; a gap closes when k keys report the *pack* as working |
| `board-intent` | the same board; a gap closes when k keys report *that intent* of the pack as working |

## Results

300 nodes, 10 explorers:

| Gateway | Needs met | Exploration days | Spent on a solved gap | Packs tried per need met | Gaps closed with a bad skill |
|---|---|---|---|---|---|
| `today` | 80.9 % | 890 | 90.8 % | 1.59 | no board |
| `tags` | 88.9 % | 169 | 14.3 % | 1.10 | no board |
| `board-pack` | 87.2 % | 183 | 24.9 % | 1.08 | 12.6 % |
| `board-intent` | 90.6 % | 167 | 0.7 % | 1.05 | 0.0 % |

60 nodes, 3 explorers:

| Gateway | Needs met | Exploration days | Spent on a solved gap | Packs tried per need met | Gaps closed with a bad skill |
|---|---|---|---|---|---|
| `today` | 72.3 % | 267 | 70.1 % | 1.53 | no board |
| `tags` | 78.9 % | 157 | 13.0 % | 1.10 | no board |
| `board-pack` | 76.7 % | 174 | 22.5 % | 1.07 | 15.1 % |
| `board-intent` | 79.8 % | 156 | 0.0 % | 1.03 | 0.0 % |

300 nodes, 10 explorers, only 40 % of the published skills good (`--good 0.4`):

| Gateway | Needs met | Exploration days | Spent on a solved gap | Packs tried per need met | Gaps closed with a bad skill |
|---|---|---|---|---|---|
| `today` | 72.0 % | 890 | 83.4 % | 1.57 | no board |
| `tags` | 83.9 % | 297 | 29.8 % | 1.23 | no board |
| `board-pack` | 78.3 % | 427 | 50.1 % | 1.10 | 23.2 % |
| `board-intent` | 86.0 % | 290 | 0.1 % | 1.05 | 0.0 % |

## What this shows

1. **Naming the intents is the large step.** Today a pack does not say what its skills do. Explorers then map again
   what is solved (9 of 10 exploration days in the first table) and nodes try packs blindly. With the intents visible,
   the share of needs met rises by 7 to 12 points and exploration falls to between a fifth and three fifths.
2. **A board on overall pack votes is worse than no board.** A pack that is good at one thing collects good votes and
   then closes gaps for skills that do not work: 13 to 23 % of the closed gaps. Fewer needs are met than with the
   intents alone.
3. **A board on reports that name the intent is the best of the four** in every setting: 1 to 2 points more needs met
   than with the intents alone, almost no exploration of solved gaps, and no gap closed with a bad skill. The worse the
   published skills are, the more the board adds.

## Decision

- Built: verified intents in pack summaries, `?intent=` on the pack list, replay reports that can name an intent, and
  `GET /v1/embodied/gaps/board` ([embodied-commons.md](../features/embodied-commons.md) section 14).
- Not built: closing gaps on overall pack votes.
- Not built: credits for the publisher of the first answer. That is a decision for the project owner.

## Limits

- Everything above is simulated. Demand, luck and quality follow the constants at the top of the script. Reporters are
  honest; k keys of one person can fool any of these gateways.
- Nodes in the model report every try. If only a part of them reports, gaps close later and the board's lead shrinks
  towards the `tags` gateway.
- The board in the gateway lists the newest untested pack first, the simulation the oldest. One pack gets tested first
  either way.
- One app version per app. In the gateway a report counts for exactly one version.

## Reproduce

```
python3 -I scripts/research/enw29_gap_board_sim.py
python3 -I scripts/research/enw29_gap_board_sim.py --nodes 60 --explorers 3
python3 -I scripts/research/enw29_gap_board_sim.py --good 0.4
```

Recorded run with all three tables:
[HistoryTest/runs/2026-12-22_143422Z_enw29-gap-board-sim_90c3874](../../HistoryTest/runs/2026-12-22_143422Z_enw29-gap-board-sim_90c3874/RUN.md).
