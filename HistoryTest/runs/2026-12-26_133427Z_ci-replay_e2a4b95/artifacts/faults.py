#!/usr/bin/env python3
"""Put one deliberate fault at a time into a checkout and see whether its tests notice.

Usage: faults.py --root DIR go|ts      (a throwaway checkout: `ts` changes files in place and restores them)

Go faults are given to `go test` with -overlay, so no file changes. TypeScript faults are written into the checkout, built
and tested, and taken back. One line per fault; exit code 1 when a fault was not noticed.
Security: test code only; needs no secret and no network.
"""
import argparse, json, pathlib, re, subprocess, sys, tempfile, time

ap = argparse.ArgumentParser(); ap.add_argument("--root", required=True); ap.add_argument("lang", choices=["go", "ts"])
a = ap.parse_args(); root = pathlib.Path(a.root).resolve()
GW, PACK = "P2P-AI-Gateways/Go/internal/gateway/", "P2P-AI-Nodes/Go/embodiedpack/"
COUNTS = "NodeCounts|AnswerTokens|StoredCounters"
LIMIT = "boundNodeCounts({}, body, g.rawBytes(j)-before+j.fileBytes, g.Cfg.MaxOutputTokens)\n"
go = [  # name, file, text, replacement, tests to run
    ("a count below 1 is taken", GW + "node_counts.go", "!ok || !(f >= 1) || ", "!ok || ", COUNTS),
    ("a count above the limit is taken", GW + "node_counts.go", "math.Trunc(math.Min(f, limit))", "math.Trunc(f)", COUNTS),
    ("the estimate of a long reply has no limit", GW + "node_counts.go",
     "int(math.Min(float64(EstimateTokens(reply)), outputLimit(body, g.Cfg.MaxOutputTokens)))", "EstimateTokens(reply)", COUNTS),
    ("the gateway's own output limits are not seen", GW + "node_counts.go", 'if np := countOf(o["num_predict"]); np >= 1 {',
     'if np, _ := o["num_predict"].(float64); np >= 1 {', COUNTS),
    ("plain answers are not checked", GW + "server.go", "\t\t" + LIMIT.format("out"), "\t\t_ = before\n", COUNTS),
    ("streamed answers are not checked", GW + "server.go", "\t\t\t\t" + LIMIT.format("chunk"), "\t\t\t\t_ = before\n", COUNTS),
    ("attachments are not part of the size", GW + "server.go", "j.fileBytes += len(data)", "_ = j.fileBytes", COUNTS),
    ("embeddings are not checked", GW + "api_embeddings.go", "min(pt, embedTokenLimit(inputs))", "pt + 0*len(inputs)", COUNTS),
    ("swarm runs are not checked", GW + "nexus_swarm.go", 'final["tokens"], float64(q.MaxTokens))) // SECURITY: no more than was asked for (CWE-1284)\n\tpt := max(1, (len(q.Prompt)+swarmMsgBytes(q.Messages))/4)\n\tg.Keys.RecordModel(key.ID, q.Model, pt, ct)\n\tplan :=',
     'final["tokens"], 1e9))\n\tpt := max(1, (len(q.Prompt)+swarmMsgBytes(q.Messages))/4)\n\tg.Keys.RecordModel(key.ID, q.Model, pt, ct)\n\tplan :=', COUNTS),
    ("stored counters are not repaired (state file)", GW + "core.go", "max(u.Prompt, 0), max(u.Compl, 0), max(u.Requests, 0)",
     "u.Prompt, u.Compl, u.Requests", COUNTS),
    ("stored counters are not repaired (Redis)", GW + "shared.go", "\t\tif n < 0 {", "\t\tif false {", COUNTS),
    ("commons: repeated or unknown fields in skills", PACK + "irreversible.go",
     "\tif strictKeys(segment) != nil {\n\t\treturn nil, ErrSkills\n\t}\n", "", "."),
    ("commons: field names that are not ASCII", PACK + "v2.go", "c >= utf8.RuneSelf || ", "", "."),
    ("commons: field names with capital letters", PACK + "v2.go", "|| 'A' <= c && c <= 'Z' ", "", "."),
    ("commons: a repeated field", PACK + "v2.go", "top.keys[k] || !plainKey(k)", "!plainKey(k)", "."),
    ("commons: a field that is not plain", PACK + "v2.go", "top.keys[k] || !plainKey(k)", "top.keys[k]", "."),
]
CORE, TOP = "decentralized/gateway-core/", "decentralized/gateway/"
ts = [
    ("a count below 1 is taken", CORE + "src/node_counts.ts", 'typeof v === "number" && v >= 1 && limit >= 1', 'typeof v === "number" && limit >= 1', "node_counts"),
    ("a count above the limit is taken", CORE + "src/node_counts.ts", "Math.trunc(Math.min(v, limit))", "Math.trunc(v)", "node_counts"),
    ("the estimate of a long reply has no limit", CORE + "src/node_counts.ts", "Math.min(estimateTokens(reply), outputLimit(body, maxOut))", "estimateTokens(reply)", "node_counts"),
    ("plain answers are not checked", CORE + "src/server.ts", "boundNodeCounts(out, body, job.bytesRaw - before, this.cfg.maxOutputTokens);", "void before;", "node_counts"),
    ("streamed answers are not checked", CORE + "src/server.ts", "boundNodeCounts(obj, body, promptBytes, this.cfg.maxOutputTokens);", "void body; void promptBytes;", "node_counts"),
    ("embeddings are not checked", CORE + "src/api_routes.ts", "boundCount(out.prompt_eval_count, embedTokenLimit(body.input))", "boundCount(out.prompt_eval_count, embedTokenLimit(body.input) + 1e9)", "node_counts"),
    ("no check before dispatch", CORE + "src/server.ts", "    this.capPrecheck(key, canon);", "    void this.capPrecheck;", "node_counts gateway"),
    ("the check comes after the output limit is filled in", CORE + "src/server.ts",
     "    this.capPrecheck(key, canon);", "    capOutput(canon.options, this.cfg.maxOutputTokens); this.capPrecheck(key, canon);", "node_counts gateway"),
    ("a damaged cap is no cap", CORE + "src/core.ts", "return Number.isSafeInteger(k.monthlyCap) && k.monthlyCap >= 0 ? k.monthlyCap : 0;", "return k.monthlyCap;", "node_counts"),
    ("stored counters are not repaired", CORE + "src/core.ts", "if (!Number.isSafeInteger(u[f]) || u[f] < 0) u[f] = 0;", "void u[f];", "node_counts"),
    ("the hub's counts are not checked", TOP + "src/dgateway.ts", "boundNodeCounts(counts, sent, Buffer.byteLength(JSON.stringify(out)), this.cfg.maxOutputTokens);", "void boundNodeCounts;", "hub_pool"),
    ("no check before the hub is asked", TOP + "src/dgateway.ts", "    this.capPrecheck(key, canon);", "    void this.capPrecheck;", "hub_pool"),
    ("a federation member fills in its limit before the check", TOP + "src/federation.ts", "stream: false, options: req.opts }",
     "stream: false, options: { num_predict: this.gw.cfg.maxOutputTokens, ...req.opts } }", "federation"),
]

def run(cmd, cwd):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True); return r.returncode, r.stdout + r.stderr

missed = 0
for i, (name, file, old, new, tests) in enumerate(go if a.lang == "go" else ts, 1):
    p = root / file; src = p.read_text(encoding="utf-8")
    if src.count(old) != 1:
        print(f"{a.lang} {i:2}: SCRIPT ERROR, text found {src.count(old)} times: {name}", flush=True); missed += 1; continue
    t = time.time()
    if a.lang == "go":
        mod = root / file.split("/Go/")[0] / "Go"
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d) / "fault.go"; f.write_text(src.replace(old, new), encoding="utf-8")
            o = pathlib.Path(d) / "overlay.json"; o.write_text(json.dumps({"Replace": {str(p): str(f)}}))
            code, out = run(["go", "test", "-count=1", "-overlay", str(o), "-run", tests, "./" + str(p.parent.relative_to(mod))], mod)
        failed = re.findall(r"--- FAIL: (\w+)", out); built = "[build failed]" not in out and "[setup failed]" not in out
    else:
        pkg = root / "/".join(file.split("/")[:2])
        try:
            p.write_text(src.replace(old, new), encoding="utf-8")
            code, out = run(["npx", "tsc", "-p", "."], pkg); built = code == 0
            if built:
                code, out = run(["node", "--test", "--test-reporter=tap", *[f"dist/tests/{x}.test.js" for x in tests.split()]], pkg)
        finally:
            p.write_text(src, encoding="utf-8")
        failed = [m[:70] for m in re.findall(r"^not ok \d+ - (.+)$", out, re.M)]
    ok = built and code != 0 and bool(failed); missed += not ok
    print(f"{a.lang} {i:2}: {'NOTICED' if ok else 'MISSED' if built else 'DID NOT BUILD'} ({time.time() - t:.0f} s) {name}: "
          f"{', '.join(dict.fromkeys(failed)) if ok else out[-600:]}", flush=True)
if a.lang == "ts":  # leave the build as it was
    for pkg in (CORE, TOP):
        run(["npx", "tsc", "-p", "."], root / pkg)
print(f"{a.lang}: {len(go if a.lang == 'go' else ts)} deliberate faults, {missed} not noticed", flush=True)
sys.exit(1 if missed else 0)
