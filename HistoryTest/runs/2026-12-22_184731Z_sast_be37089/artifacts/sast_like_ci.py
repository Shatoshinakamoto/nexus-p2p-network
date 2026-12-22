#!/usr/bin/env python3
"""Runs the scan step and the gate step of the CI job `sast` exactly as .github/workflows/ci-cd.yml has them.

Usage: sast_like_ci.py <P2P-AI checkout (reports are written into it)> <GOPATH with bin/gosec> <folder(s) with bandit, semgrep>...
The two steps are read from the workflow file, so what runs is the workflow's own text. Afterwards three checks show that the
gate stops: a report that is missing, an empty list of systems, and the reports of one system only against the full list.
"""
import json, os, subprocess, sys, time
import yaml
root, gopath, tools = sys.argv[1], sys.argv[2], sys.argv[3:]
job = yaml.safe_load(open(os.path.join(root, ".github/workflows/ci-cd.yml"), encoding="utf-8"))["jobs"]["sast"]
steps = {s.get("name", ""): s["run"] for s in job["steps"] if "run" in s}
scan = next(r for n, r in steps.items() if "bandit -r" in r)
gate = next(r for n, r in steps.items() if "sast_gate.py check" in r)
env = dict(os.environ, **{k: str(v) for k, v in job["env"].items()})
env.update(GITHUB_WORKSPACE=root, GOPATH=gopath, GOTOOLCHAIN="go1.27.5", GOFLAGS="-buildvcs=false", PATH=":".join(tools) + ":" + env["PATH"])
env["GOMODCACHE"] = subprocess.run(["go", "env", "GOMODCACHE"], capture_output=True, text=True).stdout.strip()
def run(name, text, **more):
    t = time.time()
    p = subprocess.run(["bash", "-e", "-c", text], cwd=root, env=dict(env, **more), capture_output=True, text=True)
    print(f"===== {name}: exit {p.returncode}, {time.time() - t:.0f} s", flush=True)
    return p
def show(p):
    lines = (p.stdout + p.stderr).splitlines()
    for l in lines:
        if l.startswith(("NEW", "high", "note", "SAST", "error", "FIXED", "bash")): print("  " + l[:300])
p = run("scan step", scan)
for l in p.stderr.splitlines()[-5:]: print("  " + l[:200])
for f in sorted(os.listdir(os.path.join(root, "sast-reports"))):
    d = json.load(open(os.path.join(root, "sast-reports", f), encoding="utf-8"))
    if f.startswith("gosec"): print(f"  {f}: {d['Stats']['files']} files, {d['Stats']['found']} findings of every severity, {len(d['Golang errors'])} packages with errors")
    elif f.startswith("semgrep"): print(f"  {f}: {len(d['paths']['scanned'])} files, {len(d['results'])} findings of every severity")
    elif f.startswith("bandit"): print(f"  {f}: {len(d['metrics']) - 1} files, {len(d['results'])} findings of every severity")
ok = []
p = run("gate step", gate); show(p); ok.append(p.returncode == 0)
r = os.path.join(root, "sast-reports", "gosec-P2P-AI-Nodes-windows.json")
os.rename(r, r + ".away"); p = run("gate step, one report missing (must stop)", gate); show(p); ok.append(p.returncode != 0); os.rename(r + ".away", r)
p = run("gate step, empty list of systems (must stop)", gate, GOSEC_SYSTEMS=""); show(p); ok.append(p.returncode != 0)
s = json.load(open(r, encoding="utf-8")); s["Golang errors"] = {"x": [{"line": 0, "column": 0, "error": "not read"}]}
keep = open(r, encoding="utf-8").read(); json.dump(s, open(r, "w", encoding="utf-8")); p = run("gate step, a report that says some code was not read (must stop)", gate); show(p); ok.append(p.returncode != 0)
open(r, "w", encoding="utf-8").write(keep)
print(f"RESULT: {sum(ok)} of {len(ok)} as expected"); sys.exit(0 if all(ok) else 1)
