#!/usr/bin/env python3
"""Tests for scripts/bench/p2pbench_nexus_hf_runner.py, the runner that benchmarks a downloaded Hugging Face model (NBS-41).

Run: python3 -I scripts/test_p2pbench_hf_runner.py  (about 10 seconds; no network, no model, no built program)
What is real: the runner, its processes, signals and HTTP requests. Stand-ins: the model server, nexus-bench and the
adapters are small Python programs written into a temporary kit. The run with the real programs and a real model is
scripts/real/nbs_hf_runner_e2e.sh.
Security focus: which file is run is the same on every computer (the cases that the gateway and p2pbench use too), hostile
settings are refused, the model server doesn't learn where the signing key is and never outlives the runner.
Dependencies: Python 3.11+ standard library.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent
RUNNER = SCRIPTS / "bench" / "p2pbench_nexus_hf_runner.py"
CASES = SCRIPTS.parent / "P2P-AI-Nodes" / "Go" / "internal" / "benchprov" / "testdata" / "hf-pick.json"
sys.path.insert(0, str(RUNNER.parent))
import p2pbench_nexus_hf_runner as R  # noqa: E402

CID = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy"

# The stand-in for `nexus-runtime serve`. $FAKE_SERVER chooses its fault. It notes what it was given.
FAKE_RUNTIME = '''#!%s -I
import http.server, json, os, sys
folder, port, fault = sys.argv[3], int(sys.argv[7]), os.environ.get("FAKE_SERVER", "")
with open(os.path.join(os.environ["HOME"], "server.json"), "w") as f:
    json.dump({"pid": os.getpid(), "args": sys.argv[1:], "files": sorted(os.listdir(folder)), "env": sorted(os.environ)}, f)
if fault == "ends":
    sys.exit(1)
class H(http.server.BaseHTTPRequestHandler):
    def answer(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        self.answer(200, {"data": [{"id": "other"}, {"id": "model"}]})
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.answer(500 if fault == "refuses" else 200, {"error": "this model is not supported"})
    def log_message(self, *a): pass
http.server.HTTPServer((sys.argv[5], port), H).serve_forever()
''' % sys.executable

# The stand-in for `nexus-bench sign-result FILE --key-dir DIR --out FILE --pq`.
FAKE_BENCH = '''#!%s -I
import json, sys
a = sys.argv
json.dump({"signed": json.load(open(a[2])), "with": a[4], "pq": a[7:] == ["--pq"]}, open(a[6], "w"))
''' % sys.executable

# The stand-in for the adapters: writes down its arguments as the "result"; with NBS_LIMIT=9 it never ends.
FAKE_ADAPTERS = '''import json, os, sys, time
a = sys.argv[1:]
o = dict(zip(a[1::2], a[2::2]))
while o["--limit"] == "9":
    open(os.path.join(os.environ["HOME"], "adapter-runs"), "w").close()
    time.sleep(0.05)
os.mkdir(o["--out-dir"])
json.dump({"options": o, "no_proxy": os.environ["NO_PROXY"]}, open(os.path.join(o["--out-dir"], "result.unsigned.json"), "w"))
'''


class Pick(unittest.TestCase):
    def test_shared_cases(self):
        """GGUF repos: the runner takes what the gateway pins and p2pbench downloads."""
        checked = 0
        for case in json.loads(CASES.read_text(encoding="utf-8")):
            if case["file"]:
                continue
            with self.subTest(case["name"]):
                if any(f.endswith(".safetensors") for f in case["files"]):
                    label, files = R.pick([*case["files"], "config.json"])
                    self.assertEqual(label, "safetensors")
                    self.assertFalse([f for f in files if f.endswith(".gguf")])
                elif case["code"]:
                    with self.assertRaises(R.Stop) as stop:
                        R.pick(case["files"])
                    self.assertEqual(stop.exception.code, 3)
                else:
                    label, files = R.pick(case["files"])
                    self.assertEqual((label, files), (case["want"][0].rpartition("/")[2], case["want"]))
                checked += 1
        self.assertGreater(checked, 15)

    def test_safetensors_needs_its_config_and_the_top_folder(self):
        self.assertEqual(R.pick(["a.safetensors", "config.json", "sub/b.safetensors", "m-Q8_0.gguf"]),
                         ("safetensors", ["a.safetensors", "config.json"]))
        self.assertEqual(R.pick(["a.safetensors", "m-Q8_0.gguf"])[0], "m-Q8_0.gguf")
        with self.assertRaises(R.Stop):
            R.pick(["sub/config.json", "sub/b.safetensors"])

    def test_a_disk_without_links(self):
        with tempfile.TemporaryDirectory() as t, mock.patch.object(R.os, "link", side_effect=OSError("no links here")):
            src = Path(t) / "model"
            (src / "big").mkdir(parents=True)
            for i in (1, 2):
                (src / "big" / f"m-{i:05d}-of-00002.gguf").write_text(str(i))
            self.assertEqual(R.serve_folder(src, Path(t) / "serve"), "m-00001-of-00002.gguf")
            self.assertEqual({p.name: p.read_text() for p in (Path(t) / "serve").iterdir()},
                             {"model-00001-of-00002.gguf": "1", "model-00002-of-00002.gguf": "2"})


@unittest.skipIf(os.name == "nt", "the stand-ins are scripts with a #! line")
class Run(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        kit, self.work = self.root / "kit", self.root / "work"
        for d in ("kit/bin", "kit/adapters", "kit/packs/gsm8k", "work/model", "keys"):
            (self.root / d).mkdir(parents=True)
        for name, text in (("nexus-runtime", FAKE_RUNTIME), ("nexus-bench", FAKE_BENCH)):
            (kit / "bin" / name).write_text(text)
            (kit / "bin" / name).chmod(0o755)
        (kit / "adapters" / "nbs_adapters.py").write_text(FAKE_ADAPTERS)
        (kit / "packs" / "gsm8k" / "pack.json").write_text("{}")
        (self.work / "model" / "m-Q8_0.gguf").write_text("weights")
        self.env = {"PATH": os.environ["PATH"], "HOME": str(self.work), "NEXUS_BENCH_WORKSPACE": str(self.work),
                    "NEXUS_BENCH_MODEL_DIR": str(self.work / "model"), "NEXUS_BENCH_MODEL_CID": CID,
                    "NEXUS_BENCH_HF_REPO": "owner/name", "NEXUS_BENCH_SUITE": "gsm8k", "NEXUS_BENCH_TIER": "standard",
                    "NEXUS_BENCH_SHARD": "2", "NEXUS_BENCH_SHARDS": "4", "NBS_KIT": str(kit),
                    "NBS_KEY_DIR": str(self.root / "keys")}

    def start(self, **change: str) -> subprocess.Popen:
        return subprocess.Popen([sys.executable, "-I", str(RUNNER)], env={**self.env, **change}, cwd=self.work,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def end(self, p: subprocess.Popen) -> tuple[int, str]:
        """(exit code, standard error) of a run, after checking that its server is gone."""
        out, err = p.communicate(timeout=60)
        self.assertEqual(out, "")
        note = self.work / "server.json"
        if note.exists() and note.stat().st_size:
            with self.assertRaises(ProcessLookupError):
                os.kill(json.loads(note.read_text())["pid"], 0)
        return p.returncode, err

    def test_one_shard(self):
        self.assertEqual(self.end(self.start()), (0, ""))
        got = json.loads((self.work / "result.json").read_text())
        self.assertEqual((got["with"], got["pq"]), (str(self.root / "keys"), True))
        self.assertEqual(got["signed"]["no_proxy"], "*")
        want = {"--adapter": "gsm8k", "--model": "model", "--model-name": "owner/name (m-Q8_0.gguf)", "--model-cid": CID,
                "--limit": "400", "--seed": "1", "--shard": "2", "--shards": "4", "--hardware": "cpu-provider"}
        self.assertEqual({k: got["signed"]["options"][k] for k in want}, want)
        server = json.loads((self.work / "server.json").read_text())
        self.assertEqual((server["args"][4], server["files"]), ("127.0.0.1", ["model.gguf"]))
        self.assertFalse([k for k in server["env"] if k.startswith("NBS_")])
        self.assertFalse(list((self.root / "kit").rglob("__pycache__")))

    def test_never_and_retry(self):
        for change, code, says in (
            ({"NEXUS_BENCH_SUITE": "bbh"}, 3, "no pack"),
            ({"NEXUS_BENCH_HF_REPO": ""}, 3, "Hugging Face"),
            ({"FAKE_SERVER": "refuses"}, 3, "not supported"),
            ({"FAKE_SERVER": "ends"}, 1, "stopped"),
            ({"NEXUS_BENCH_SUITE": "../gsm8k"}, 2, "NEXUS_BENCH_SUITE"),
            ({"NEXUS_BENCH_SHARD": "-1"}, 2, "NEXUS_BENCH_SHARD"),
            ({"NEXUS_BENCH_TIER": "huge"}, 2, "NEXUS_BENCH_TIER"),
            ({"NBS_LIMIT": "1; id"}, 2, "NBS_LIMIT"),
            ({"NBS_HARDWARE": "My PC"}, 2, "NBS_HARDWARE"),
            ({"NBS_KEY_DIR": "keys"}, 2, "NBS_KEY_DIR"),
            ({"NBS_KIT": "", "NBS_ENGINE": str(self.root), "NBS_PACK_ROOT": str(self.root)}, 2, "nexus-runtime"),
        ):
            with self.subTest(**change):
                got, err = self.end(self.start(**change))
                self.assertEqual(got, code, err)
                self.assertIn(says, err)
                self.assertFalse((self.work / "result.json").exists())
                shutil.rmtree(self.work / "serve", ignore_errors=True)  # the next run needs an empty workspace

    def test_a_stop_ends_the_server(self):
        p = self.start(NBS_LIMIT="9")
        for _ in range(400):
            if (self.work / "adapter-runs").exists():
                break
            time.sleep(0.05)
        p.send_signal(signal.SIGTERM)
        begin = time.monotonic()
        self.assertEqual(self.end(p), (1, "stopped\n"))
        self.assertLess(time.monotonic() - begin, 5)


if __name__ == "__main__":
    unittest.main()
