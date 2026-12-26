#!/usr/bin/env python3
"""Run steps of .github/workflows/ci-cd.yml on this machine, as they are written there.

Usage: replay_ci.py --root DIR --logs DIR [--skip "job/step name=reason"]... JOB[:MATRIX_VALUE] [JOB...]

Each `run` step of the named jobs is executed with `bash -eo pipefail`, in the job's working directory, with the environment
of the workflow, the job and the step. A matrix job runs once per value, or for the value given after ":". Steps that use an
action are not run. Prints one line per step and "tests passed / failed" lines at the end; exit code 1 when a step failed.

Security: only for a checkout of this repository whose code may run here. The commands come from that checkout; no secret is
passed, and GitHub's own variables are set to harmless local paths.
"""
import argparse, os, pathlib, re, subprocess, sys, time
import yaml

ap = argparse.ArgumentParser()
ap.add_argument("--root", required=True); ap.add_argument("--logs", required=True)
ap.add_argument("--skip", action="append", default=[]); ap.add_argument("jobs", nargs="+")
a = ap.parse_args()
root = pathlib.Path(a.root).resolve(); logs = pathlib.Path(a.logs); logs.mkdir(parents=True, exist_ok=True)
wf = yaml.safe_load((root / ".github/workflows/ci-cd.yml").read_text())
skips = dict(s.split("=", 1) for s in a.skip)
passed = failed = left_out = 0

def fill(text, matrix):
    out = re.sub(r"\$\{\{\s*matrix\.([\w-]+)\s*\}\}", lambda m: str(matrix[m.group(1)]), str(text))
    return out.replace("${{ runner.temp }}", os.environ.get("RUNNER_TEMP", "/tmp"))

for spec in a.jobs:
    job_id, _, only = spec.partition(":")
    job = wf["jobs"][job_id]
    axis = (job.get("strategy") or {}).get("matrix") or {}
    key = next(iter(axis), None)
    for value in ([only] if only else axis.get(key, [None])) if key else [None]:
        matrix = {key: value} if key else {}
        label = job_id + (f"[{value}]" if value else "")
        cwd = fill(((job.get("defaults") or {}).get("run") or {}).get("working-directory", "."), matrix)
        for n, step in enumerate(job["steps"]):
            if "run" not in step:
                continue
            name = step.get("name") or step["run"].strip().splitlines()[0]
            why = skips.get(f"{job_id}/{name}") or ("needs PowerShell" if step.get("shell") == "pwsh" else None)
            if why:
                print(f"NOT RUN  {label} / {name}: {why}", flush=True); left_out += 1; continue
            env = {**os.environ, "GITHUB_WORKSPACE": str(root), "CI": "true"}
            for e in (wf.get("env"), job.get("env"), step.get("env")):
                env.update({k: fill(v, matrix) for k, v in (e or {}).items()})
            log = logs / re.sub(r"[^A-Za-z0-9]+", "_", f"{label}_{n}_{name}")[:90]
            t = time.time()
            with open(f"{log}.log", "wb") as f:
                r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", fill(step["run"], matrix)],
                                   cwd=root / fill(step.get("working-directory", cwd), matrix), env=env, stdout=f, stderr=subprocess.STDOUT)
            ok = r.returncode == 0
            passed += ok; failed += not ok
            print(f"{'PASS' if ok else 'FAIL'}     {label} / {name} ({time.time() - t:.0f} s)", flush=True)
            if not ok:
                print(open(f"{log}.log", errors="replace").read()[-3000:], flush=True)
print(f"steps: {passed} passed, {failed} failed, {left_out} not run")
sys.exit(1 if failed else 0)
