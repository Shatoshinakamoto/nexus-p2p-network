#!/usr/bin/env python3
"""ENW-29 simulation: what does it save when the gateway says which skill gaps are already answered?

Purpose:
    Row ENW-29 of docs/roadmap/EMBODIED-NETWORK-PLAN.md proposes a board that closes a published skill gap once a
    pack answers it. The owner's rule for idea-list rows is to build only what a measurement supports, on speed,
    accuracy or usage. There is no live network to measure, so this script compares four gateways that differ ONLY
    in what they tell nodes and explorers, under the same simulated demand. It answers three questions: does the
    board save exploration work, does a plain list of intents in the pack summary already give the same gain, and
    is the pack's own replay score good enough to close a gap or does the vote have to name the intent?

Gateways compared, by what an explorer and a node can see:
    today         gaps list; packs per app with their replay score. No intents: a node tries packs of the app blindly.
    tags          the same, and each pack's summary names the intents its skills claim.
    board-pack    a board joins gaps and packs; a gap closes on k good PACK votes for a pack that claims the intent.
    board-intent  the same board, but a gap closes on k good votes that name that INTENT.

Model (assumptions, not measurements; every one is a constant below or a flag):
    - APPS x INTENTS skills; demand follows a Zipf law, as app use does.
    - Each day every node needs one skill. If it has a way that works it is served. If not it reports the gap, then
      tries up to TRIES packs the gateway points it to; each try is a replay and sends a vote.
    - Each day every explorer works on one gap the gateway shows as worth it. It succeeds with P_FIND and publishes
      a pack: the skill it looked for plus, with P_SIDE each, other skills of the same app it met on the way.
    - A skill in a pack is good with --good (0.7). A good skill works on a node with 0.9, a bad one with 0.05.
    - k = 5 reporters and votes, as GATEWAY_EMBODIED_WARN_K.

Output: one table (mean over --seeds seeds, the same seeds for each gateway) and, with --out, the numbers as JSON.
    served    share of daily needs that were met
    wasted    share of exploration days spent on a skill for which a good one was already in the commons
    tries     packs tried per need that was met by trying
    false     share of closed gaps whose closing pack has a bad skill for it (boards only)

Trust boundary and security: no network, no files read, no model; the only output file is the one named by --out.
Everything is a seeded pseudo-random simulation (random.Random, not used for any secret; CWE-338 does not apply).
Dependencies: Python 3 standard library.
Usage: python3 -I scripts/research/enw29_gap_board_sim.py [--seeds 10] [--days 90] [--nodes 300] [--explorers 10]
                                                          [--good 0.7] [--out FILE]
Exit codes: 0 done; 2 bad arguments.
"""

import argparse
import json
import math
import random
import sys

APPS, INTENTS = 12, 10          # 120 skills in all
TRIES = 3                       # packs a node tries per day for one unmet need
P_FIND, P_SIDE = 0.5, 0.3       # an exploration day succeeds; a side skill is found on the way
WORKS = {True: 0.9, False: 0.05}  # chance that a good / bad skill works on one node
K = 5                           # reporters before a gap is public, and good votes before it is closed
GAP_DAYS = 90                   # a gap report counts this long after its last repeat (embodied_gaps.go)
GATEWAYS = ("today", "tags", "board-pack", "board-intent")


def wilson(ok, n):
    """Lower bound of the Wilson interval (z = 1.96), the commons score; 0 without votes."""
    if n == 0:
        return 0.0
    z, p = 1.96, ok / n
    return max(0.0, (p + z * z / (2 * n) - z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / (1 + z * z / n))


class Pack:
    """One published pack: `skills` maps an intent to whether that skill is good (only the simulation knows)."""

    def __init__(self, pid, app, skills):
        self.id, self.app, self.skills = pid, app, skills
        self.votes = {}     # node -> last replay worked (the pack vote of the commons)
        self.ivotes = {}    # intent -> node -> last replay of that skill worked

    def score(self):
        return wilson(sum(self.votes.values()), len(self.votes))


def count(votes):
    """(good, bad) votes in a node -> bool map."""
    good = sum(votes.values())
    return good, len(votes) - good


class World:
    """One run of one gateway under one seed."""

    def __init__(self, gateway, seed, nodes, explorers, good):
        self.gw, self.nodes, self.explorers, self.good = gateway, nodes, explorers, good
        # Demand, exploration luck and pack quality use separate generators, so the four gateways see the same
        # stream of needs whatever the explorers do.
        self.demand, self.luck = random.Random(seed), random.Random(seed + 10_000)
        self.seed = seed
        self.pairs = [(a, i) for a in range(APPS) for i in range(INTENTS)]
        order = self.pairs[:]
        random.Random(seed + 20_000).shuffle(order)
        self.weight = {p: 1 / (r + 1) for r, p in enumerate(order)}
        self.gaps = {p: {} for p in self.pairs}     # pair -> node -> day of the last report
        self.packs = []
        self.way = set()                            # (node, pair) a node can do now
        self.tried = set()                          # (node, pair, pack)
        self.solved_by = set()                      # (explorer, pair) an explorer found itself
        self.good_day = {}                          # pair -> day a good skill was first published
        self.stat = dict.fromkeys(("needs", "served", "explored", "wasted", "tries", "met_by_try"), 0)

    # ---- what the gateway says

    def votes_for(self, pack, intent):
        return pack.ivotes.get(intent, {}) if self.gw == "board-intent" else pack.votes

    def closer(self, pair):
        """The pack that closes this gap on the board, or None: at least K good votes and more good than bad."""
        for p in self.packs:
            if p.app == pair[0] and pair[1] in p.skills:
                good, bad = count(self.votes_for(p, pair[1]))
                if good >= K and good > bad:
                    return p
        return None

    def candidates(self, pair):
        """Packs that claim the intent and are not voted down (K bad votes that are at least half)."""
        out = []
        for p in self.packs:
            if p.app == pair[0] and pair[1] in p.skills:
                good, bad = count(self.votes_for(p, pair[1]))
                if not (bad >= K and bad >= good):
                    out.append((-good, bad, p.id, p))
        return [x[3] for x in sorted(out, key=lambda x: x[:3])]

    def public(self, day):
        return [p for p in self.pairs if sum(1 for d in self.gaps[p].values() if day - d <= GAP_DAYS) >= K]

    # ---- what a node does

    def replay(self, node, pair, pack):
        """One try of `pack` for `pair` on `node`: the vote is sent, the result returned."""
        good = pack.skills.get(pair[1])
        if good is None:
            return False    # the pack has no such skill: the try is wasted, there is nothing to vote on
        # The same node gets the same result for the same skill every time and in every gateway.
        works = random.Random(f"{self.seed}/{node}/{pack.id}/{pair}").random() < WORKS[good]
        pack.votes[node] = works
        pack.ivotes.setdefault(pair[1], {})[node] = works
        return works

    def offers(self, pair):
        """The packs a node would try for `pair`, best first, with what this gateway tells it."""
        app = [p for p in self.packs if p.app == pair[0]]
        if self.gw == "today":
            return sorted(app, key=lambda p: (-p.score(), p.id))
        if self.gw == "tags":
            return sorted((p for p in app if pair[1] in p.skills), key=lambda p: (-p.score(), p.id))
        first = self.closer(pair)
        rest = [p for p in self.candidates(pair) if p is not first]
        return ([first] if first else []) + rest

    def need(self, node, pair, day):
        self.stat["needs"] += 1
        if (node, pair) in self.way:
            self.stat["served"] += 1
            return
        self.gaps[pair][node] = day
        tries = 0
        for pack in self.offers(pair):
            if (node, pair, pack.id) in self.tried:
                continue
            if tries == TRIES:
                break
            tries += 1
            self.tried.add((node, pair, pack.id))
            if self.replay(node, pair, pack):
                self.way.add((node, pair))
                self.stat["served"] += 1
                self.stat["met_by_try"] += 1
                self.stat["tries"] += tries
                return

    # ---- what an explorer does

    def explore(self, who, day):
        mine = [p for p in self.public(day) if (who, p) not in self.solved_by]
        if self.gw == "tags":
            # A gap counts as answered when a pack claims it and that pack is not voted down.
            mine = [p for p in mine if not any(
                x.app == p[0] and p[1] in x.skills and not (count(x.votes)[1] >= K and count(x.votes)[1] >= count(x.votes)[0])
                for x in self.packs)]
        elif self.gw.startswith("board"):
            still = [p for p in mine if self.closer(p) is None]
            mine = [p for p in still if not self.candidates(p)]
            if not mine:
                # Nothing left to explore: the day goes into replaying a candidate the board wants tested.
                for p in still:
                    for c in self.candidates(p):
                        key = (self.nodes + who, p, c.id)
                        if key not in self.tried:
                            self.tried.add(key)
                            self.replay(self.nodes + who, p, c)
                            return
                return
        if not mine:
            return
        # Explorers go where the demand is, each by its own draw, so they do not all pick the same gap.
        pair = self.luck.choices(mine, [len(self.gaps[p]) for p in mine])[0]
        self.stat["explored"] += 1
        if pair in self.good_day:
            self.stat["wasted"] += 1
        if self.luck.random() >= P_FIND:
            return
        self.solved_by.add((who, pair))
        skills = {pair[1]: self.luck.random() < self.good}
        for i in range(INTENTS):
            if i != pair[1] and self.luck.random() < P_SIDE:
                skills[i] = self.luck.random() < self.good
        self.packs.append(Pack(len(self.packs), pair[0], skills))
        for i, good in skills.items():
            if good:
                self.good_day.setdefault((pair[0], i), day)

    def run(self, days):
        weights = [self.weight[p] for p in self.pairs]
        for day in range(days):
            for who in range(self.explorers):
                self.explore(who, day)
            for node, pair in enumerate(self.demand.choices(self.pairs, weights, k=self.nodes)):
                self.need(node, pair, day)
        s = self.stat
        out = {"served": s["served"] / s["needs"], "explored": s["explored"],
               "wasted": s["wasted"] / max(1, s["explored"]), "tries": s["tries"] / max(1, s["met_by_try"]),
               "packs": len(self.packs), "solved_pairs": len(self.good_day)}
        if self.gw.startswith("board"):
            closed = [(p, self.closer(p)) for p in self.public(days)]
            closed = [(p, c) for p, c in closed if c is not None]
            out["closed"] = len(closed)
            out["false"] = sum(1 for p, c in closed if not c.skills[p[1]]) / max(1, len(closed))
        return out


def main():
    ap = argparse.ArgumentParser(description="ENW-29: compare four gateways under the same simulated demand")
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--days", type=int, default=90)
    ap.add_argument("--nodes", type=int, default=300)
    ap.add_argument("--explorers", type=int, default=10)
    ap.add_argument("--good", type=float, default=0.7)
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    # SECURITY: bounded work (CWE-400); the five numbers are the only input.
    if not (1 <= a.seeds <= 100 and 1 <= a.days <= 365 and 10 <= a.nodes <= 5000 and 1 <= a.explorers <= 200 and
            0 <= a.good <= 1):
        print("out of range: seeds 1-100, days 1-365, nodes 10-5000, explorers 1-200, good 0-1", file=sys.stderr)
        return 2
    res = {}
    print(f"{a.nodes} nodes, {a.explorers} explorers, {a.days} days, {a.seeds} seeds, k={K}, {a.good:.0%} of skills good")
    print(f"{'gateway':<14}{'served':>8}{'explored':>10}{'wasted':>8}{'tries':>7}{'packs':>7}{'solved':>8}{'closed':>8}{'false':>7}")
    for gw in GATEWAYS:
        runs = [World(gw, s, a.nodes, a.explorers, a.good).run(a.days) for s in range(a.seeds)]
        mean = {k: sum(r[k] for r in runs) / len(runs) for k in runs[0]}
        res[gw] = {"mean": mean, "runs": runs}
        tail = f"{mean['closed']:>8.1f}{mean['false']:>7.1%}" if "closed" in mean else f"{'-':>8}{'-':>7}"
        print(f"{gw:<14}{mean['served']:>8.1%}{mean['explored']:>10.0f}{mean['wasted']:>8.1%}{mean['tries']:>7.2f}"
              f"{mean['packs']:>7.0f}{mean['solved_pairs']:>8.1f}" + tail)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump({"settings": vars(a), "results": res}, f, indent=1, sort_keys=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
