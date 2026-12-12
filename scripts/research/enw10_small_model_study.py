#!/usr/bin/env python3
"""ENW-10 study: "small models, big hands" -- how much is the embodied commons worth to a small local model?

Purpose:
    Row ENW-10 of docs/roadmap/EMBODIED-NETWORK-PLAN.md asks for a measurement: a 1-3 B local model driving apps with
    commons skills versus the same model exploring alone, measured as success rate and seconds per task. This script
    runs that comparison on simulated desktop apps (accessibility-tree screens as a state machine), so every run is
    repeatable and nothing touches a real desktop.

Conditions (same model, same tasks, greedy decoding):
    alone      the model sees the goal, the current screen title and its controls, and its own previous actions; it
               picks one control per turn.
    commons    the same, plus the commons skill for this goal (the consensus step list, ENW-3) as a hint.
    replay     no model: the skill's steps are clicked as written; a step whose control is missing fails the task
               (what a node gets from the commons without any model).
    hybrid     code replays the skill and checks each step against the live screen (as nexus pack-import does);
               only when the next step's control is missing (the app changed) does the model pick one control,
               told which step it replaces; then replay continues with the rest of the skill.
    Drift: in about a third of the tasks the app "updated" after the skill was published: one control on the skill's
    path was renamed. This is the realistic case where the commons is stale and the model must adapt.

A task is solved when the goal screen is reached within the step budget (2 x optimal + 2). Seconds are wall time of
the model calls for that task.

Inputs: --url (OpenAI-compatible /v1/chat/completions, loopback), --model, --out JSON, --limit N, --selfcheck
(oracle and replay only, no model).
Outputs: JSON report (per task and condition: ok, steps, seconds, tokens, path) and a summary table on stdout.

Security: the model's answer is only matched against the visible control list (allow-list, CWE-20); nothing it says
is executed. The HTTP client talks only to the --url given; the script reads and writes only --out.

Dependencies: Python standard library only.
"""

import argparse
import json
import random
import sys
import time
import urllib.request

# ---- simulated apps: screen -> {control: next screen}. "goal:<x>" screens end a task. ----

APPS = {
    "notepad": {
        "main": {"menu:File": "file", "menu:Edit": "edit", "menu:Format": "format", "menu:View": "view", "menu:Help": "help"},
        "file": {"item:New": "main", "item:Open": "open", "item:Save": "goal:saved", "item:Save as": "saveas",
                 "item:Export": "export", "item:Print": "print", "item:Close menu": "main"},
        "export": {"item:PDF": "export_pdf", "item:HTML": "goal:export_html", "item:Plain text": "goal:export_txt", "button:Back": "file"},
        "export_pdf": {"checkbox:Include page numbers": "export_pdf_num", "button:Export": "goal:export_pdf", "button:Cancel": "file"},
        "export_pdf_num": {"button:Export": "goal:export_pdf_numbered", "button:Cancel": "file"},
        "saveas": {"field:File name": "saveas", "button:Save": "goal:saved_as", "button:Cancel": "main"},
        "open": {"button:Browse": "open", "button:Cancel": "main"},
        "print": {"button:Print": "goal:printed", "button:Preview": "print_preview", "button:Cancel": "main"},
        "print_preview": {"button:Print": "goal:printed", "button:Close": "print"},
        "edit": {"item:Undo": "main", "item:Find": "find", "item:Replace": "replace", "item:Select all": "main", "item:Close menu": "main"},
        "find": {"button:Find next": "goal:found", "button:Cancel": "main"},
        "replace": {"button:Replace all": "goal:replaced_all", "button:Cancel": "main"},
        "format": {"item:Word wrap": "goal:word_wrap", "item:Font": "font", "item:Close menu": "main"},
        "font": {"list:Size": "font_size", "button:OK": "main", "button:Cancel": "main"},
        "font_size": {"option:12": "goal:font_12", "option:16": "goal:font_16", "button:Back": "font"},
        "view": {"item:Zoom": "zoom", "item:Status bar": "goal:status_bar", "item:Close menu": "main"},
        "zoom": {"item:Zoom in": "goal:zoom_in", "item:Zoom out": "goal:zoom_out", "item:Restore": "main"},
        "help": {"item:About": "goal:about", "item:Close menu": "main"},
    },
    "settings": {
        "main": {"tab:System": "system", "tab:Personalisation": "pers", "tab:Network": "net", "tab:Privacy": "privacy", "tab:Accessibility": "a11y"},
        "system": {"link:Display": "display", "link:Sound": "sound", "link:Power": "power", "button:Home": "main"},
        "display": {"slider:Brightness": "display", "link:Night light": "night", "link:Scale": "scale", "button:Back": "system"},
        "night": {"toggle:Night light": "goal:night_on", "button:Back": "display"},
        "scale": {"option:100%": "goal:scale_100", "option:125%": "goal:scale_125", "option:150%": "goal:scale_150", "button:Back": "display"},
        "sound": {"link:Output device": "out_dev", "toggle:Mute": "goal:muted", "button:Back": "system"},
        "out_dev": {"option:Speakers": "goal:out_speakers", "option:Headphones": "goal:out_headphones", "button:Back": "sound"},
        "power": {"link:Sleep": "sleep", "button:Back": "system"},
        "sleep": {"option:Never": "goal:sleep_never", "option:15 minutes": "goal:sleep_15", "button:Back": "power"},
        "pers": {"link:Colours": "colours", "link:Background": "bg", "button:Home": "main"},
        "colours": {"option:Dark": "goal:dark_mode", "option:Light": "goal:light_mode", "button:Back": "pers"},
        "bg": {"option:Picture": "goal:bg_picture", "option:Solid colour": "goal:bg_solid", "button:Back": "pers"},
        "net": {"link:Wi-Fi": "wifi", "link:Proxy": "proxy", "button:Home": "main"},
        "wifi": {"toggle:Wi-Fi": "goal:wifi_toggled", "link:Known networks": "known", "button:Back": "net"},
        "known": {"button:Forget all": "confirm_forget", "button:Back": "wifi"},
        "confirm_forget": {"button:Forget": "goal:forgot_networks", "button:Cancel": "known"},
        "proxy": {"toggle:Use a proxy": "goal:proxy_on", "button:Back": "net"},
        "privacy": {"link:Camera": "cam", "link:Microphone": "mic", "button:Home": "main"},
        "cam": {"toggle:Camera access": "goal:camera_off", "button:Back": "privacy"},
        "mic": {"toggle:Microphone access": "goal:mic_off", "button:Back": "privacy"},
        "a11y": {"link:Text size": "textsize", "link:Contrast": "contrast", "button:Home": "main"},
        "textsize": {"slider:Text size": "goal:text_bigger", "button:Back": "a11y"},
        "contrast": {"option:Aquatic": "goal:contrast_aquatic", "option:None": "goal:contrast_none", "button:Back": "a11y"},
    },
    "forms": {
        "main": {"button:New request": "new", "button:My requests": "mine", "button:Help": "help"},
        "new": {"option:Library card renewal": "lib", "option:Parking permit": "park", "option:Change of address": "addr", "button:Back": "main"},
        "lib": {"field:Card number": "lib", "button:Next": "lib_docs", "button:Cancel": "main"},
        "lib_docs": {"button:Attach proof of address": "lib_attached", "button:Back": "lib"},
        "lib_attached": {"button:Review": "lib_review", "button:Back": "lib_docs"},
        "lib_review": {"button:Save draft": "goal:lib_draft", "button:Back": "lib_attached"},
        "park": {"field:Plate": "park", "button:Next": "park_zone", "button:Cancel": "main"},
        "park_zone": {"option:Zone A": "park_review", "option:Zone B": "park_review", "button:Back": "park"},
        "park_review": {"button:Save draft": "goal:park_draft", "button:Back": "park_zone"},
        "addr": {"field:New address": "addr", "button:Next": "addr_review", "button:Cancel": "main"},
        "addr_review": {"button:Save draft": "goal:addr_draft", "button:Back": "addr"},
        "mine": {"link:Drafts": "drafts", "link:Submitted": "submitted", "button:Back": "main"},
        "drafts": {"button:Delete all drafts": "goal:deleted_drafts", "button:Back": "mine"},
        "submitted": {"button:Download receipts": "goal:receipts", "button:Back": "mine"},
        "help": {"link:Contact": "goal:contact", "button:Back": "main"},
    },
}

# ---- tasks: (app, goal text, goal screen). The commons skill is the shortest path (BFS), as consensus would hold. ----

TASKS = [
    ("notepad", "Export the document as a PDF with page numbers", "goal:export_pdf_numbered"),
    ("notepad", "Export the document as HTML", "goal:export_html"),
    ("notepad", "Turn on word wrap", "goal:word_wrap"),
    ("notepad", "Set the font size to 16", "goal:font_16"),
    ("notepad", "Replace all matches of the search text", "goal:replaced_all"),
    ("notepad", "Show the status bar", "goal:status_bar"),
    ("notepad", "Print the document from the preview", "goal:printed"),
    ("notepad", "Zoom out", "goal:zoom_out"),
    ("settings", "Turn on night light", "goal:night_on"),
    ("settings", "Set display scale to 125%", "goal:scale_125"),
    ("settings", "Switch sound output to headphones", "goal:out_headphones"),
    ("settings", "Never put the computer to sleep", "goal:sleep_never"),
    ("settings", "Use dark mode", "goal:dark_mode"),
    ("settings", "Turn off camera access for apps", "goal:camera_off"),
    ("settings", "Turn on the proxy", "goal:proxy_on"),
    ("settings", "Use the Aquatic contrast theme", "goal:contrast_aquatic"),
    ("settings", "Make the text bigger", "goal:text_bigger"),
    ("forms", "Prepare a library card renewal draft with proof of address", "goal:lib_draft"),
    ("forms", "Prepare a parking permit draft for zone B", "goal:park_draft"),
    ("forms", "Prepare a change of address draft", "goal:addr_draft"),
    ("forms", "Download the receipts of submitted requests", "goal:receipts"),
    ("settings", "Switch sound output to speakers", "goal:out_speakers"),
    ("notepad", "Save the document under a new name", "goal:saved_as"),
    ("forms", "Find the contact page in help", "goal:contact"),
]


def shortest(app, goal):
    """BFS from main to the goal; returns the list of controls."""
    g = APPS[app]
    prev = {"main": None}
    q = ["main"]
    while q:
        s = q.pop(0)
        if s == goal:
            break
        if s.startswith("goal:"):
            continue
        for c, n in g[s].items():
            if n not in prev:
                prev[n] = (s, c)
                q.append(n)
    path = []
    s = goal
    while prev[s] is not None:
        s, c = prev[s]
        path.append(c)
    return path[::-1]


def drifted(app, path, seed):
    """Copy of the app where one control on the path (not the first) was renamed by an app update."""
    rnd = random.Random(seed)
    g = {s: dict(cs) for s, cs in APPS[app].items()}
    i = rnd.randrange(1, len(path)) if len(path) > 1 else 0
    s = "main"
    for c in path[:i]:
        s = g[s][c]
    old = path[i]
    role, name = old.split(":", 1)
    new = role + ":" + {"Export": "Export as", "Save as": "Save a copy", "Next": "Continue", "Night light": "Night mode"}.get(name, name + "...")
    g[s] = {(new if c == old else c): n for c, n in g[s].items()}
    return g


def chat(url, model, messages, timeout=120):
    body = json.dumps({"model": model, "messages": messages, "temperature": 0, "max_tokens": 24}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/v1/chat/completions", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        d = json.loads(r.read().decode())
    text = d["choices"][0]["message"]["content"] or ""
    toks = (d.get("usage") or {}).get("completion_tokens", 0) + (d.get("usage") or {}).get("prompt_tokens", 0)
    return text, toks


def pick(text, controls):
    """Map the model's answer to exactly one visible control (allow-list; CWE-20). None when it names none."""
    t = text.strip().strip("`'\". ").lower()
    for c in controls:
        if t == c.lower():
            return c
    hits = [c for c in controls if c.lower() in text.lower()]
    if len(hits) == 1:
        return hits[0]
    hits = [c for c in controls if c.split(":", 1)[1].lower() in text.lower()]
    return max(hits, key=len) if hits else None


def run_model(url, model, app, goal_text, goal, graph, hint):
    s, steps, secs, toks, path, raw = "main", 0, 0.0, 0, [], []
    budget = 2 * len(shortest(app, goal)) + 2
    sys_msg = ("You operate a desktop app through its accessibility tree. Each turn, answer with exactly one control "
               "from the list, written exactly as shown (for example menu:File). No other words.")
    while steps < budget:
        controls = list(graph[s].keys())
        user = f"App: {app}\nGoal: {goal_text}\nScreen: {s}\nControls:\n" + "\n".join(controls)
        if path:
            user += "\nYour previous actions: " + ", ".join(path)
        if hint:
            # Like a NEXUS executor, track progress through the skill: steps already taken in order are marked
            # done and the next one is pointed at, so the model does not have to count.
            done = 0
            for c in path:
                if done < len(hint) and c == hint[done]:
                    done += 1
            lines = [f"{i+1}. {c}" + (" [done]" if i < done else (" <- next" if i == done else "")) for i, c in enumerate(hint)]
            user += ("\nA shared skill from the commons for this goal (agreed by several nodes; the app may have "
                     "changed since, so use the control on this screen that best matches the next step):\n" + "\n".join(lines))
        t0 = time.monotonic()
        text, n = chat(url, model, [{"role": "system", "content": sys_msg}, {"role": "user", "content": user}])
        secs += time.monotonic() - t0
        toks += n
        steps += 1
        c = pick(text, controls)
        if c is None:
            path.append("?")
            raw.append(text.strip()[:60])
            continue
        path.append(c)
        s = graph[s][c]
        if s == goal:
            return {"ok": True, "steps": steps, "seconds": round(secs, 2), "tokens": toks, "path": path, "unmatched": raw}
        if s.startswith("goal:"):
            return {"ok": False, "steps": steps, "seconds": round(secs, 2), "tokens": toks, "path": path, "unmatched": raw, "wrong_goal": s}
    return {"ok": False, "steps": steps, "seconds": round(secs, 2), "tokens": toks, "path": path, "unmatched": raw}


def run_hybrid(url, model, app, goal_text, goal, graph, skill):
    """Replay with a model fallback for steps whose control is gone (ENW-10 hybrid condition)."""
    s, steps, secs, toks, path, raw, calls = "main", 0, 0.0, 0, [], [], 0
    budget = 2 * len(skill) + 2
    i = 0
    sys_msg = ("You operate a desktop app through its accessibility tree. Answer with exactly one control from the "
               "list, written exactly as shown. No other words.")
    while steps < budget and i < len(skill):
        want = skill[i]
        if want in graph[s]:
            c = want
        else:
            controls = list(graph[s].keys())
            user = (f"App: {app}\nGoal: {goal_text}\nScreen: {s}\nControls:\n" + "\n".join(controls) +
                    f"\nThe shared skill's next step is {want}, but that control is not on this screen (the app was "
                    "updated). Which control on this screen does the same thing?")
            t0 = time.monotonic()
            text, n = chat(url, model, [{"role": "system", "content": sys_msg}, {"role": "user", "content": user}])
            secs += time.monotonic() - t0
            toks += n
            calls += 1
            c = pick(text, controls)
            if c is None:
                raw.append(text.strip()[:60])
                steps += 1
                path.append("?")
                continue
        steps += 1
        path.append(c)
        s = graph[s][c]
        i += 1
        if s.startswith("goal:"):
            break
    return {"ok": s == goal, "steps": steps, "seconds": round(secs, 2), "tokens": toks, "path": path, "unmatched": raw,
            "model_calls": calls}


def run_replay(graph, skill, goal):
    s = "main"
    for i, c in enumerate(skill):
        if c not in graph[s]:
            return {"ok": False, "steps": i, "failed_at": c}
        s = graph[s][c]
    return {"ok": s == goal, "steps": len(skill)}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--url", default="http://127.0.0.1:11435")
    ap.add_argument("--model", default="local")
    ap.add_argument("--out", required=True)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--selfcheck", action="store_true")
    ap.add_argument("--conditions", default="alone,commons,hybrid", help="model conditions to run (comma list)")
    a = ap.parse_args()
    tasks = TASKS[: a.limit] if a.limit else TASKS
    rows = []
    for i, (app, text, goal) in enumerate(tasks):
        skill = shortest(app, goal)
        drift = i % 3 == 2
        graph = drifted(app, skill, i) if drift else APPS[app]
        row = {"task": i, "app": app, "goal": text, "optimal": len(skill), "drift": drift, "skill": skill,
               "replay": run_replay(graph, skill, goal)}
        conds = a.conditions.split(",")
        if not a.selfcheck:
            if "alone" in conds:
                row["alone"] = run_model(a.url, a.model, app, text, goal, graph, None)
            if "commons" in conds:
                row["commons"] = run_model(a.url, a.model, app, text, goal, graph, skill)
            if "hybrid" in conds:
                row["hybrid"] = run_hybrid(a.url, a.model, app, text, goal, graph, skill)
        rows.append(row)
        print(json.dumps({k: row[k] for k in row if k in ("task", "drift")} |
                         {c: row[c]["ok"] for c in ("replay", "alone", "commons", "hybrid") if c in row}), flush=True)
    summary = {}
    for c in ("replay", "alone", "commons", "hybrid"):
        rs = [r[c] for r in rows if c in r]
        if not rs:
            continue
        for part, sel in (("all", lambda r: True), ("no_drift", lambda r: not r["drift"]), ("drift", lambda r: r["drift"])):
            sub = [r[c] for r in rows if c in r and sel(r)]
            okn = sum(1 for x in sub if x["ok"])
            summary[f"{c}/{part}"] = {"n": len(sub), "ok": okn, "rate": round(okn / len(sub), 3) if sub else 0,
                                     "mean_seconds": round(sum(x.get("seconds", 0) for x in sub) / len(sub), 2) if sub else 0,
                                     "mean_steps": round(sum(x.get("steps", 0) for x in sub) / len(sub), 2) if sub else 0}
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump({"model": a.model, "tasks": rows, "summary": summary}, f, indent=1)
    print("condition/part          n  ok  rate   s/task  steps")
    for k, v in summary.items():
        print(f"{k:22s} {v['n']:3d} {v['ok']:3d}  {v['rate']:.3f}  {v['mean_seconds']:6.2f}  {v['mean_steps']:5.2f}")


if __name__ == "__main__":
    main()
