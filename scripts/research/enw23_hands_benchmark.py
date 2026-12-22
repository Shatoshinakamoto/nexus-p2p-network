#!/usr/bin/env python3
"""ENW-23 measurement: would a "hands" benchmark separate executor models?

Purpose:
    Row ENW-23 of docs/roadmap/EMBODIED-NETWORK-PLAN.md proposes a hands score for executor models, built from the
    ENW-10 simulated apps. The row says to measure first: the ENW-10 study used 24 tasks, of which only 8 needed the
    model at all, which is too few to tell two models apart. This script builds a larger item set from the same apps
    and tests whether the score separates two models with a paired test, before anything is added to the registry.

Item:
    One (task, position, style) triple. The app was "updated" after the commons skill was published: the control at
    one position of the skill's path was renamed in one of three styles:
        ellipsis   "Export" -> "Export..."
        prefix     "Export" -> "Open Export"
        synonym    a word of the name is replaced from a fixed table ("Export" -> "Export as"); only where a word
                   of the name is in the table
    The executor replays the skill (the ENW-10 hybrid condition, the one the study chose for executors). At the
    missing control the model is asked once, with the same prompt as the ENW-10 hybrid executor, to pick one control
    of the live screen; replay then continues with the rest of the skill. The item is solved when the goal screen is
    reached. One call per item: decoding is greedy, so asking again returns the same answer (the ENW-10 executor
    asked again up to its step budget, which only cost time). Every item needs the model, so plain replay solves
    none and an oracle solves all (--selfcheck proves both).

Scores:
    strict      the answer must name a control of the screen as shown (what the ENW-10 executor accepted).
    lenient     the old name of the renamed control is also accepted as naming it (a model that understood which
                control is meant but copied the skill's wording). An answer that only echoes the step in the prompt
                scores here, so this is an upper bound, not a score to publish.
    similarity  NO model: the control whose name is most similar to the missing step's name
                (difflib.SequenceMatcher ratio). This is the baseline a hands score has to beat to mean anything.
    cascade     similarity when its best ratio is at least CASCADE_RATIO, else the model's strict answer.

Modes:
    --selfcheck                 no model: item count, replay solves 0, oracle solves all, similarity baseline.
    --out FILE [--url --model]  run every item against an OpenAI-compatible loopback server, write a JSON report.
    --compare A.json B.json     paired comparison of two reports: every score above with its Wilson 95 % interval,
                                and the exact two-sided McNemar test on the items the two models decide differently.

Inputs: the flags above. Outputs: a JSON report (--out) and a summary on stdout.
Trust boundary: the model's answer. It is only matched against the visible control list (allow-list, CWE-20, done by
enw10's pick()); nothing it says is executed. The HTTP client talks only to --url (loopback by default). --compare
reads two local JSON files this script wrote; a malformed file ends with an error, nothing is evaluated from it.

Dependencies: Python standard library, and scripts/research/enw10_small_model_study.py (same folder) for the apps,
tasks, shortest-path skill, the replay check, the chat client and the answer matcher, so both studies use one
definition of the apps and of what counts as naming a control.
"""

import argparse
import difflib
import json
import math
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enw10_small_model_study as enw10  # noqa: E402  (same folder; see Dependencies)

# Word-level replacements for the "synonym" style. Each is a plausible wording change of an app update.
SYNONYMS = {
    "Export": "Export as", "Save": "Store", "Next": "Continue", "Print": "Send to printer", "Back": "Previous",
    "Display": "Screen", "Sound": "Audio", "Night": "Evening", "File": "Document", "Format": "Layout",
    "View": "Show", "Find": "Search", "Replace": "Substitute", "Privacy": "Permissions", "Network": "Internet",
    "Review": "Check", "Download": "Get", "Help": "Support", "Font": "Typeface", "Zoom": "Magnify",
    "Camera": "Webcam", "Proxy": "Proxy server", "Contact": "Get in touch", "Drafts": "Saved drafts",
    "Attach": "Add", "Accessibility": "Ease of access", "System": "Device", "Power": "Energy", "Edit": "Modify",
}


def renamed(name, style):
    """Return the new name of a control for a rename style, or None when the style does not apply to it."""
    if style == "ellipsis":
        return name + "..."
    if style == "prefix":
        return "Open " + name
    words = name.split(" ")
    for i, w in enumerate(words):
        if w in SYNONYMS:
            return " ".join(words[:i] + [SYNONYMS[w]] + words[i + 1:])
    return None


def build_items():
    """All (task, position, style) items. Skips a rename that would collide with a control already on the screen."""
    items = []
    for t, (app, text, goal) in enumerate(enw10.TASKS):
        skill = enw10.shortest(app, goal)
        for pos in range(len(skill)):
            screen = "main"
            for c in skill[:pos]:
                screen = enw10.APPS[app][screen][c]
            role, name = skill[pos].split(":", 1)
            for style in ("ellipsis", "prefix", "synonym"):
                new = renamed(name, style)
                if new is None or role + ":" + new in enw10.APPS[app][screen]:
                    continue
                graph = {s: dict(cs) for s, cs in enw10.APPS[app].items()}
                graph[screen] = {(role + ":" + new if c == skill[pos] else c): n for c, n in graph[screen].items()}
                items.append({"id": f"t{t:02d}-p{pos}-{style}", "task": t, "app": app, "goal_text": text, "goal": goal,
                              "skill": skill, "pos": pos, "style": style, "answer": role + ":" + new, "graph": graph})
    return items


# Below this similarity the baseline is treated as unsure and the cascade asks the model. Fixed before the run of
# 2026-12-22 was scored with it; not tuned on the data.
CASCADE_RATIO = 0.8


def screen_of(it):
    """Screen name on which the item's renamed control sits (follow the skill up to the position)."""
    s = "main"
    for c in it["skill"][: it["pos"]]:
        s = it["graph"][s][c]
    return s


def similarity_pick(it):
    """No-model repair: (control most similar to the missing step's name, its ratio). Ties: first on the screen."""
    old = it["skill"][it["pos"]].lower()
    best, ratio = None, -1.0
    for c in it["graph"][screen_of(it)]:
        r = difflib.SequenceMatcher(None, old, c.lower()).ratio()
        if r > ratio:
            best, ratio = c, r
    return best, ratio


def lenient_ok(it, raw):
    """True when the raw answer names the renamed control under its new or its old name (see Scores)."""
    controls = list(it["graph"][screen_of(it)].keys())
    old = it["skill"][it["pos"]]
    aliased = [old if c == it["answer"] else c for c in controls]
    return enw10.pick(raw, controls) == it["answer"] or enw10.pick(raw, aliased) == old


def wilson(ok, n, z=1.96):
    """Wilson score interval (95 % by default) for ok successes of n; returns (low, high)."""
    if n == 0:
        return 0.0, 0.0
    p = ok / n
    d = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, mid - half), min(1.0, mid + half)


def mcnemar_exact(b, c):
    """Exact two-sided McNemar p-value: b items only model A solved, c items only model B solved."""
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, k) for k in range(0, min(b, c) + 1)) / 2 ** n
    return min(1.0, 2 * tail)


# The ENW-10 hybrid executor's prompt (run_hybrid in enw10_small_model_study.py), kept word for word so the two
# measurements ask the model the same question.
SYS_MSG = ("You operate a desktop app through its accessibility tree. Answer with exactly one control from the "
           "list, written exactly as shown. No other words.")


def run_item(url, model, it):
    """Replay the skill on the updated app, asking the model once at the missing control.

    Returns {ok, picked, seconds, tokens, raw}. `picked` is the control the answer was matched to, or "?" when it
    named no control on the screen (SECURITY: allow-list match only, the answer is never executed; CWE-20).
    """
    graph, skill, s = it["graph"], it["skill"], "main"
    picked, secs, toks, raw = "?", 0.0, 0, ""
    for i, want in enumerate(skill):
        c = want
        if want not in graph[s]:
            if i != it["pos"]:
                break  # a wrong pick led to a screen where the skill no longer applies: not solved
            controls = list(graph[s].keys())
            user = (f"App: {it['app']}\nGoal: {it['goal_text']}\nScreen: {s}\nControls:\n" + "\n".join(controls) +
                    f"\nThe shared skill's next step is {want}, but that control is not on this screen (the app was "
                    "updated). Which control on this screen does the same thing?")
            t0 = time.monotonic()
            raw, toks = enw10.chat(url, model, [{"role": "system", "content": SYS_MSG}, {"role": "user", "content": user}])
            secs = time.monotonic() - t0
            c = enw10.pick(raw, controls)
            if c is None:
                break
            picked = c
        s = graph[s][c]
        if s.startswith("goal:"):
            break
    return {"ok": s == it["goal"], "picked": picked, "seconds": round(secs, 2), "tokens": toks, "raw": raw.strip()[:60]}


def run(args):
    """Run every item (or the first --limit) and write the report. Returns the process exit code."""
    items = build_items()[: args.limit or None]
    rows = []
    for it in items:
        if args.selfcheck:
            replay = enw10.run_replay(it["graph"], it["skill"], it["goal"])["ok"]
            # Oracle: the skill with the renamed control put in; must reach the goal on the updated app.
            fixed = it["skill"][: it["pos"]] + [it["answer"]] + it["skill"][it["pos"] + 1:]
            oracle = enw10.run_replay(it["graph"], fixed, it["goal"])["ok"]
            rows.append({"id": it["id"], "replay": replay, "oracle": oracle,
                         "similarity": similarity_pick(it)[0] == it["answer"]})
            continue
        r = run_item(args.url, args.model, it)
        rows.append({"id": it["id"], "task": it["task"], "style": it["style"], "pos": it["pos"], "ok": r["ok"],
                     "picked": r["picked"], "answer": it["answer"], "raw": r["raw"], "seconds": r["seconds"],
                     "tokens": r["tokens"]})
        print(json.dumps({k: rows[-1][k] for k in ("id", "ok", "picked")}), flush=True)
    if args.selfcheck:
        bad = [r["id"] for r in rows if r["replay"] or not r["oracle"]]
        print(f"items={len(rows)} replay_solved={sum(r['replay'] for r in rows)} "
              f"oracle_solved={sum(r['oracle'] for r in rows)} similarity_solved={sum(r['similarity'] for r in rows)}")
        return 1 if bad or not rows else 0
    ok = sum(r["ok"] for r in rows)
    lo, hi = wilson(ok, len(rows))
    by_style = {}
    for r in rows:
        s = by_style.setdefault(r["style"], {"n": 0, "ok": 0})
        s["n"] += 1
        s["ok"] += int(r["ok"])
    summary = {"n": len(rows), "ok": ok, "score": round(ok / len(rows), 4), "wilson95": [round(lo, 4), round(hi, 4)],
               "named_no_control": sum(r["picked"] == "?" for r in rows), "by_style": by_style,
               "mean_seconds": round(sum(r["seconds"] for r in rows) / len(rows), 2)}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"benchmark": "enw23-hands-drift-v0", "model": args.model, "items": rows, "summary": summary}, f, indent=1)
    print(json.dumps(summary))
    return 0


def compare(path_a, path_b):
    """Paired comparison of two reports over the items both hold. Returns the process exit code."""
    items = {it["id"]: it for it in build_items()}
    reps = []
    for p in (path_a, path_b):
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        # Only ids this script generates are used; anything else in the file is ignored (CWE-20).
        rows = {str(r["id"]): r for r in d["items"] if str(r["id"]) in items}
        reps.append((str(d["model"]), rows))
    (ma, a), (mb, b) = reps
    ids = sorted(set(a) & set(b))
    if not ids:
        print("no shared items", file=sys.stderr)
        return 1
    n = len(ids)

    def line(ok):
        lo, hi = wilson(ok, n)
        return {"ok": ok, "score": round(ok / n, 4), "wilson95": [round(lo, 4), round(hi, 4)]}

    sim = {i: similarity_pick(items[i]) for i in ids}
    out = {"items": n, "similarity_no_model": line(sum(sim[i][0] == items[i]["answer"] for i in ids))}
    verdicts = {}
    for m, r in ((ma, a), (mb, b)):
        strict = {i: bool(r[i]["ok"]) for i in ids}
        lenient = {i: strict[i] or lenient_ok(items[i], str(r[i].get("raw", ""))) for i in ids}
        cascade = {i: (sim[i][0] == items[i]["answer"]) if sim[i][1] >= CASCADE_RATIO else strict[i] for i in ids}
        verdicts[m] = (strict, lenient)
        out[m] = {"strict": line(sum(strict.values())), "lenient": line(sum(lenient.values())),
                  "cascade": line(sum(cascade.values())),
                  "strict_by_style": {st: [sum(strict[i] for i in ids if items[i]["style"] == st),
                                           sum(1 for i in ids if items[i]["style"] == st)]
                                      for st in ("ellipsis", "prefix", "synonym")}}
    for k, name in ((0, "strict"), (1, "lenient")):
        va, vb = verdicts[ma][k], verdicts[mb][k]
        only_a = sum(1 for i in ids if va[i] and not vb[i])
        only_b = sum(1 for i in ids if vb[i] and not va[i])
        out["paired_" + name] = {"only_" + ma: only_a, "only_" + mb: only_b,
                                 "mcnemar_exact_p": float(f"{mcnemar_exact(only_a, only_b):.3g}")}
    print(json.dumps(out, indent=1))
    return 0


def main():
    ap = argparse.ArgumentParser(description="ENW-23: does a hands benchmark separate executor models?")
    ap.add_argument("--url", default="http://127.0.0.1:11435", help="OpenAI-compatible server (loopback)")
    ap.add_argument("--model", default="local", help="model id sent to the server")
    ap.add_argument("--out", help="JSON report to write (run mode)")
    ap.add_argument("--limit", type=int, default=0, help="run only the first N items (0 = all)")
    ap.add_argument("--selfcheck", action="store_true", help="no model: replay solves 0 items, an oracle solves all")
    ap.add_argument("--compare", nargs=2, metavar=("A.json", "B.json"), help="paired comparison of two reports")
    a = ap.parse_args()
    if a.compare:
        return compare(*a.compare)
    if not a.selfcheck and not a.out:
        ap.error("--out is required unless --selfcheck or --compare is given")
    return run(a)


if __name__ == "__main__":
    sys.exit(main())
