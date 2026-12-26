"""Tests of the program p2p_stage_plan as an operator uses it (ctest `stage_plan`).

Runs the built program and reads its output. Input: the program's path. It starts no other program and uses no network.
Security: hostile flag values must be refused with exit code 2 and must not appear in the output (CWE-20, CWE-117).
Dependencies: Python standard library.
"""
import json
import subprocess
import sys
import unittest

PROGRAM = sys.argv.pop(1)
MODEL = ["--layers", "24", "--layer-mib", "100", "--n-embd", "4096"]
SMALL = ["--device", "pc-head=1500:200", "--device", "pc-b=1500:200", "--device", "pc-c=1500:200"]
FAST, SLOW = "940000:300:50:0", "20000:40000:3000:100"


def run(*args):
    """Runs the program with a list of arguments (no shell) and returns the finished process."""
    return subprocess.run([PROGRAM, *args], capture_output=True, text=True, timeout=30, check=False)


class StagePlan(unittest.TestCase):
    """Placement, refusal and input checks through the command line."""

    def plan(self, *args):
        p = run(*MODEL, *args)
        self.assertEqual(p.returncode, 0, p.stderr)
        out = json.loads(p.stdout)
        at = 0  # the layers must be contiguous and complete, as the gateway's pipelines file needs them
        for s in out["stages"]:
            self.assertEqual((s["layer_begin"], s["device_index"]), (at, 0))
            at = s["layer_end"]
        self.assertEqual(at, 24)
        return out

    def test_takes_the_fast_link(self):
        for fast, slow in (("pc-b", "pc-c"), ("pc-c", "pc-b")):
            out = self.plan(*SMALL, "--link", f"pc-head,{fast}={FAST}", "--link", f"{slow},pc-head={SLOW}")
            self.assertEqual([s["peer_id"] for s in out["stages"]], ["pc-head", fast])
            self.assertLess(out["network_ms"], 1.0)

    def test_head_alone_when_it_fits(self):
        out = self.plan("--device", "pc-head=9000:200", "--device", "pc-b=9000:200", "--link", f"pc-head,pc-b={FAST}")
        self.assertEqual(len(out["stages"]), 1)

    def test_refuses_what_is_too_slow_or_lossy(self):
        two = SMALL[:4]
        p = run(*MODEL, *two, "--link", f"pc-head,pc-b={SLOW}", "--max-token-ms", "20")
        self.assertEqual((p.returncode, p.stdout), (1, ""))
        self.assertIn("ms per token", p.stderr)
        self.assertEqual(run(*MODEL, *two, "--link", "pc-head,pc-b=940000:300:50:60000").returncode, 1)  # 6 % loss
        self.assertEqual(run(*MODEL, *two).returncode, 1)  # no measured link
        self.assertEqual(run(*MODEL, *two, "--link", "pc-head,pc-b=940000:300:50:unknown").returncode, 0)

    def test_bad_input(self):
        for bad in (["--device", 'a"b=1:1'], ["--device", "a:b=1:1"], ["--device", "a=0:1"], ["--device", "a=1"],
                    ["--device", "a=-1:5"], ["--link", "pc-head,nobody=1:1:1"], ["--link", "pc-b,pc-b=1:1:1"],
                    ["--link", "pc-head,pc-b=0:1:1"], ["--link", "x"], ["--evil\nline", "1"], ["--layers"]):
            p = run(*MODEL, *SMALL, *bad)
            self.assertEqual((p.returncode, p.stdout), (2, ""), bad)
            self.assertNotIn("evil", p.stderr)
        twice = ["--link", f"pc-head,pc-b={FAST}", "--link", f"pc-b,pc-head={SLOW}"]
        self.assertEqual(run(*MODEL, *SMALL, *twice).returncode, 2)
        self.assertEqual(run().returncode, 2)


if __name__ == "__main__":
    unittest.main()
