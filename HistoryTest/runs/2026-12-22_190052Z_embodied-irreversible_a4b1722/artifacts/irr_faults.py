#!/usr/bin/env python3
# Deliberate changes for ENW-12: each takes one part of the rule or of the commons' check away in a COPY of the two Go
# modules; a test must then fail. Usage: irr_faults.py <P2P-AI checkout>
import os, shutil, subprocess, sys, tempfile  # -trimpath below: the copies then share the build cache
from concurrent.futures import ThreadPoolExecutor
ROOT = sys.argv[1]
R, C = "P2P-AI-Nodes/Go/embodiedpack/irreversible.go", "P2P-AI-Gateways/Go/internal/gateway/embodied_commons.go"
MUT = [
 ("every separator ends an element", R, "if target[i] == '/' && beginsWithRole(target[i+1:]) {", "if target[i] == '/' {"),
 ("no separator ends an element", R, "if target[i] == '/' && beginsWithRole(target[i+1:]) {", "if false && beginsWithRole(target[i+1:]) {"),
 ("a role may be empty", R, "return i > 0 && !unicode.IsSpace(next)", "return !unicode.IsSpace(next)"),
 ("a space may follow a role", R, "return i > 0 && !unicode.IsSpace(next)", "_ = unicode.IsSpace(next)\n\t\t\treturn i > 0"),
 ("only a plain space counts as space", R, "!unicode.IsSpace(next)", "!(next == ' ' && unicode.IsSpace(next))"),
 ("no capital letters in a role", R, " || 'A' <= c && c <= 'Z'", ""),
 ("no underscore in a role", R, " || c == '_'", ""),
 ("no hyphen in a role", R, " || c == '-'", ""),
 ("each separator reads to the end", R, "\t\t\treturn false\n\t\t}\n\t}\n\treturn false\n}\n\n// targetIrreversible", "\t\t\treturn strings.Count(s, \":\") > len(s)\n\t\t}\n\t}\n\treturn false\n}\n\n// targetIrreversible"),
 ("letters are not split as in Rust", R, 'strings.ReplaceAll(last, "\\u0130", "i\\u0307")', "last"),
 ("one word less is read", R, "FindAllString(name, 32)", "FindAllString(name, 31)"),
 ("one word more is read", R, "FindAllString(name, 32)", "FindAllString(name, 33)"),
 ("capital letters in a name", R, "strings.ToLower(strings.ReplaceAll(last, \"\\u0130\", \"i\\u0307\"))", "strings.ReplaceAll(last, \"\\u0130\", \"i\\u0307\")"),
 ("publish does not ask", C, "if e := commonsSkillsRefusal(v); e != nil {\n\t\t// SECURITY: ids", "if e := commonsSkillsRefusal(v); false && e != nil {\n\t\t// SECURITY: ids"),
 ("a refusal is not logged", C, 'log.Printf("embodied commons: refused key=%s pack=%s (%s)", k.ID, id, e.code)', "_ = id"),
 ("the start does not ask", C, "if e := commonsSkillsRefusal(v); e != nil {\n\t\t\tlog.Printf(\"embodied commons: stored", "if e := commonsSkillsRefusal(v); false && e != nil {\n\t\t\tlog.Printf(\"embodied commons: stored"),
 ("the start stops at such a pack", C, "\t\t\tleftOut[p.ID] = true\n\t\t\tcontinue\n", "\t\t\tleftOut[p.ID] = true\n\t\t\treturn fmt.Errorf(\"refused\")\n"),
 ("its votes stop the start", C, "if leftOut[v.Pack] {", "if false && leftOut[v.Pack] {"),
 ("the start does not say so", C, 'log.Printf("embodied commons: stored pack=%s is no longer offered (%s)", p.ID, e.code)', "_ = e.code"),
 ("unreadable skills pass", C, 'return newErr(400, "the skills segment is not readable", "bad_pack")', "return nil"),
]
def one(m):
    name, f, a, b = m
    d = tempfile.mkdtemp(prefix="mutirr")
    try:
        for sub in ("P2P-AI-Nodes/Go", "P2P-AI-Gateways/Go"):  # the gateway module takes the node module from the folder beside it
            shutil.copytree(os.path.join(ROOT, sub), os.path.join(d, sub), symlinks=True)
        p = os.path.join(d, f); s = open(p, encoding="utf-8").read()
        if s.count(a) != 1: return name, "NOT APPLIED %d" % s.count(a)
        open(p, "w", encoding="utf-8").write(s.replace(a, b))
        if f == R: cmd, cwd = ["go", "test", "-trimpath", "-count=1", "-timeout", "45s", "./embodiedpack"], "P2P-AI-Nodes/Go"
        else: cmd, cwd = ["go", "test", "-trimpath", "-count=1", "-timeout", "60s", "-run", "TestCommons", "./internal/gateway"], "P2P-AI-Gateways/Go"
        r = subprocess.run(cmd, cwd=os.path.join(d, cwd), capture_output=True, text=True, timeout=400)
        out = r.stdout + r.stderr
        if "build failed" in out or "setup failed" in out: return name, "BUILD " + out[-400:]
        fails = sorted({l.split()[2] for l in out.splitlines() if l.startswith("--- FAIL")})
        if not fails and "test timed out" in out: fails = ["time limit of the test run"]
        return name, ("caught: " + "; ".join(fails)) if r.returncode and fails else "NOT CAUGHT (exit %d)" % r.returncode
    finally:
        shutil.rmtree(d, ignore_errors=True)
bad = 0
with ThreadPoolExecutor(2) as ex:
    for name, res in ex.map(one, MUT):
        print("%-38s %s" % (name, res), flush=True); bad += not res.startswith("caught")
print("%d deliberate changes, not caught: %d" % (len(MUT), bad)); sys.exit(bool(bad))
