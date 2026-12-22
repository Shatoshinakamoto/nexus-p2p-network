#!/usr/bin/env python3
# Runs the scripts of the two release jobs for the program files (release.yml: binaries-multi-os, binaries-upload) as they stand
# in the workflow, outside GitHub: the build in a fresh shallow clone, the upload with a stand-in for `gh` that only notes what
# it was asked. Then the cases in which a job must stop. Usage: release_step_check.py <P2P-AI checkout> <work folder>
import os, shutil, stat, subprocess, sys, time
import yaml
SRC, W = map(os.path.abspath, sys.argv[1:3])
wf = yaml.safe_load(open(SRC + "/.github/workflows/release.yml", encoding="utf-8"))
def step(job, name):
    s = next(s for s in wf["jobs"][job]["steps"] if s.get("name") == name); return s["run"], s.get("working-directory", ".")
BUILD, BUILD_DIR = step("binaries-multi-os", "Cross-compile the gateway")
UPLOAD, _ = step("binaries-upload", "Check the files and attach them")
bad = 0
def run(title, script, cwd, env, want, must_say=""):
    global bad
    t = time.time()
    p = os.path.join(W, "step.sh"); open(p, "w").write(script)
    r = subprocess.run(["bash", "-e", p], cwd=cwd, env=dict(os.environ, **env), capture_output=True, text=True)  # as GitHub starts it
    out = r.stdout + r.stderr
    ok = (r.returncode == 0) == want and must_say in out
    bad += not ok
    print("%s  %s: exit %d, %d s%s" % ("ok  " if ok else "BAD ", title, r.returncode, time.time() - t, "" if want else "; " + (out.strip().splitlines() or [""])[-1][:150]), flush=True)
    if not ok: print(out[-1500:])
    return out
def clone(name):
    d = os.path.join(W, name)
    subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + SRC, d], check=True)  # one commit, as actions/checkout does
    return d
def temp(name):
    d = os.path.join(W, name); os.makedirs(d); return d
a = clone("clean"); head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=a, capture_output=True, text=True).stdout.strip()
print("commit", head, "| go", subprocess.run(["go", "version"], cwd=a + "/" + BUILD_DIR, capture_output=True, text=True).stdout.strip())
t1 = temp("t1")
print(run("build all five programs", BUILD, os.path.join(a, BUILD_DIR), {"RUNNER_TEMP": t1}, True).strip())
bins = t1 + "/release-bins"
for f in sorted(os.listdir(bins)):
    if f.endswith(".txt"): continue
    print("  ", subprocess.run(["file", "-b", os.path.join(bins, f)], capture_output=True, text=True).stdout.split(",")[0].strip(), "|", f)
p = subprocess.run([bins + "/p2p-ai-gateway-linux-amd64"], env={"PATH": "/usr/bin", "GATEWAY_LISTEN": "not an address"}, cwd=W, capture_output=True, text=True, timeout=30)
print("   the Linux program starts and refuses a wrong setting: exit %d, %r" % (p.returncode, (p.stderr or p.stdout).strip().splitlines()[-1][:120])); bad += p.returncode == 0
# the build must stop
b = clone("broken"); open(b + "/P2P-AI-Gateways/Go/cmd/gateway/broken.go", "w").write("package main\n\nvar x int = \"no\"\n")
t2 = temp("t2"); run("a program that does not build stops the job", BUILD, os.path.join(b, BUILD_DIR), {"RUNNER_TEMP": t2}, False, "broken.go")
print("   no checksum file: %s" % (not os.path.exists(t2 + "/release-bins/SHA256SUMS-binaries.txt"))); bad += os.path.exists(t2 + "/release-bins/SHA256SUMS-binaries.txt")
c = clone("changed"); open(c + "/note.txt", "w").write("not in the commit\n")
run("a checkout with a change stops the job", BUILD, os.path.join(c, BUILD_DIR), {"RUNNER_TEMP": temp("t3")}, False, "vcs.modified=false")
# the upload
fake = temp("bin"); open(fake + "/gh", "w").write('#!/bin/bash\nprintf "gh %s\\n" "$*"\nexit "${GH_EXIT:-0}"\n'); os.chmod(fake + "/gh", stat.S_IRWXU)
env = {"PATH": fake + ":" + os.environ["PATH"], "GITHUB_REF_NAME": "v0.0.0-test", "GITHUB_REPOSITORY": "owner/repo", "GH_TOKEN": ""}
def changed(d):  # a new file in place of the link, so the other cases keep theirs
    f = d + "/p2p-ai-gateway-linux-amd64"; os.remove(f); open(f, "wb").write(b"x")
def files(name, change=None):
    d = temp(name); shutil.copytree(bins, d + "/release-bins", copy_function=os.link)  # links: the programs are 170 MB
    if change: change(d + "/release-bins")
    return d
out = run("the six files are attached", UPLOAD, files("u1"), env, True, "gh release upload v0.0.0-test ./SHA256SUMS-binaries.txt ./p2p-ai-gateway-darwin-amd64")
print("  ", [l for l in out.splitlines() if l.startswith("gh ")][0])
run("a changed file stops the upload", UPLOAD, files("u2", changed), env, False)
run("a missing file stops the upload", UPLOAD, files("u3", lambda d: os.remove(d + "/p2p-ai-gateway-linux-arm64")), env, False)
def four(d):  # a build that left one program out and still wrote its checksums
    os.remove(d + "/p2p-ai-gateway-windows-amd64.exe"); f = d + "/SHA256SUMS-binaries.txt"; s = open(f).read().splitlines(); os.remove(f); open(f, "w").write("\n".join(l for l in s if "windows" not in l) + "\n")
run("four programs with matching checksums stop the upload", UPLOAD, files("u4", four), env, False, "expected five programs")
run("a file nobody expects stops the upload", UPLOAD, files("u5", lambda d: open(d + "/extra", "w").write("x")), env, False, "expected five programs")
run("an upload that fails says what to look at", UPLOAD, files("u6"), dict(env, GH_EXIT="1"), False, "Is there a GitHub Release for this tag?")
print("RESULT:", "as expected" if not bad else "%d unexpected" % bad); sys.exit(bool(bad))
