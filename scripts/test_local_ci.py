#!/usr/bin/env python3
"""Tests for scripts/local_ci.py, the Actions-free checker that posts commit statuses.

Purpose: prove the config allow-lists refuse unsafe input, that PRs from forks or unknown authors are
never run, that secrets in the runner's environment do not reach checks, that timeouts kill the
process tree, and, end to end with a local git "origin" and a fake `gh`, that a pass checks main and a
PR, posts pending then success/failure statuses for exactly the tested SHA, and skips them next pass.
Inputs: none (temporary directories only). No network, no real GitHub call.
Trust boundaries exercised: config (CWE-20, CWE-22, CWE-78), GitHub answers (CWE-20), child
environment (CWE-526), runaway tests (CWE-400), log injection (CWE-117).
Run: python -I -m unittest discover -s scripts -p test_local_ci.py   (standard library only)
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import local_ci as lc  # noqa: E402

GIT = shutil.which("git")


def base_config(workdir: str, **extra) -> dict:
    """A minimal valid config; tests change one key at a time."""
    cfg = {
        "workdir": workdir,
        "allowed_authors": ["owner"],
        "repos": [{"name": "o/r", "checks": [{"name": "unit", "steps": [{"run": ["{python}", "-c", "pass"]}]}]}],
    }
    cfg.update(extra)
    return cfg


class ConfigTests(unittest.TestCase):
    """Allow-list validation of the configuration file."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def load(self, cfg: dict) -> lc.Config:
        p = Path(self.tmp) / "c.json"
        p.write_text(json.dumps(cfg))
        return lc.load_config(p)

    def mutate_check(self, **kw) -> dict:
        cfg = base_config(self.tmp)
        cfg["repos"][0]["checks"][0].update(kw)
        return cfg

    def test_valid_config_loads(self):
        cfg = self.load(base_config(self.tmp))
        self.assertEqual(cfg.repos[0].checks[0].name, "unit")

    def test_shipped_config_is_valid(self):
        cfg = lc.load_config(Path(__file__).resolve().parent / "local-ci.json")
        self.assertEqual({r.full_name for r in cfg.repos},
                         {"Shatoshinakamoto/nexus-p2p-network", "Shatoshinakamoto/TandemForge", "Shatoshinakamoto/nexus-p2p-ide"})

    def test_shipped_config_runs_traceability_check(self):
        # PRC-H-08: the P2P-AI "scripts" check must run `audit_traceability.py --check` so a broken reference fails CI.
        cfg = lc.load_config(Path(__file__).resolve().parent / "local-ci.json")
        repo = next(r for r in cfg.repos if r.full_name == "Shatoshinakamoto/nexus-p2p-network")
        chk = next(c for c in repo.checks if c.name == "scripts")
        argvs = [list(st.argv) for st in chk.steps if st.kind == "run"]
        self.assertIn(["{python}", "-I", "scripts/audit_traceability.py", "--check"], argvs)

    def test_shipped_config_runs_dco_check(self):
        # PRC-G-10: owner chose DCO (2026-12-12); the "scripts" check must fail on an unsigned new commit.
        cfg = lc.load_config(Path(__file__).resolve().parent / "local-ci.json")
        repo = next(r for r in cfg.repos if r.full_name == "Shatoshinakamoto/nexus-p2p-network")
        chk = next(c for c in repo.checks if c.name == "scripts")
        argvs = [list(st.argv) for st in chk.steps if st.kind == "run"]
        self.assertIn(["{python}", "-I", "scripts/check_dco.py"], argvs)

    def test_rejects_unknown_keys(self):
        with self.assertRaises(lc.ConfigError):
            self.load(base_config(self.tmp, surprise=True))
        with self.assertRaises(lc.ConfigError):
            self.load(self.mutate_check(shell=True))

    def test_rejects_path_traversal_and_absolute_paths(self):
        for bad in ["../x", "a/../../x", "/etc", "C:\\Windows", "a\\..\\..\\b"]:
            with self.subTest(bad=bad), self.assertRaises(lc.ConfigError):
                self.load(self.mutate_check(cwd=bad))

    def test_program_must_be_tool_name(self):
        for bad in ["./evil", "dir/evil", "C:\\x.exe", "a b"]:
            with self.subTest(bad=bad), self.assertRaises(lc.ConfigError):
                self.load(self.mutate_check(steps=[{"run": [bad]}]))

    def test_rejects_newlines_in_argv(self):
        with self.assertRaises(lc.ConfigError):
            self.load(self.mutate_check(steps=[{"run": ["echo", "a\nb"]}]))

    def test_rejects_secret_env_names(self):
        for name in ["GH_TOKEN", "MY_SECRET", "DB_PASSWORD", "OPENAI_API_KEY"]:
            with self.subTest(name=name), self.assertRaises(lc.ConfigError):
                self.load(self.mutate_check(env={name: "x"}))

    def test_packages_must_be_exact_pins(self):
        for bad in ["pytest", "pytest>=8", "pytest==8; os_name=='nt'", "git+https://x/y"]:
            with self.subTest(bad=bad), self.assertRaises(lc.ConfigError):
                self.load(self.mutate_check(steps=[{"venv": True, "packages": [bad]}]))

    def test_git_url_must_be_https_or_file(self):
        for bad in ["http://github.com/{repo}.git", "ssh://git@github.com/{repo}", "https://github.com/x.git", "ext::sh -c x{repo}"]:
            with self.subTest(bad=bad), self.assertRaises(lc.ConfigError):
                self.load(base_config(self.tmp, git_url_template=bad))

    def test_relative_workdir_and_bad_authors_refused(self):
        with self.assertRaises(lc.ConfigError):
            self.load(base_config("relative/dir"))
        with self.assertRaises(lc.ConfigError):
            self.load(base_config(self.tmp, allowed_authors=["bad login!"]))

    def test_if_file_and_shared_target_are_validated(self):
        with self.assertRaises(lc.ConfigError):
            self.load(self.mutate_check(steps=[{"run": ["{python}"], "if_file": "../x"}]))
        with self.assertRaises(lc.ConfigError):
            self.load(self.mutate_check(shared_cargo_target="yes"))
        cfg = self.load(self.mutate_check(shared_cargo_target=True))
        self.assertTrue(cfg.repos[0].checks[0].shared_cargo_target)

    def test_bad_repo_and_check_names(self):
        cfg = base_config(self.tmp)
        cfg["repos"][0]["name"] = "no-slash"
        with self.assertRaises(lc.ConfigError):
            self.load(cfg)
        with self.assertRaises(lc.ConfigError):
            self.load(self.mutate_check(name="Bad Name"))


class FilterAndEnvTests(unittest.TestCase):
    """PR selection, environment scrubbing, log sanitizing and timeouts."""

    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        p = Path(tmp) / "c.json"
        p.write_text(json.dumps(base_config(tmp)))
        self.cfg = lc.load_config(p)
        self.repo = self.cfg.repos[0]

    def pr(self, number=1, sha="a" * 40, author="owner", head_repo="o/r", draft=False):
        return {"number": number, "draft": draft, "user": {"login": author},
                "head": {"sha": sha, "repo": {"full_name": head_repo} if head_repo else None}}

    def test_only_same_repo_allowed_authors(self):
        logs = []
        pulls = [self.pr(1), self.pr(2, author="stranger"), self.pr(3, head_repo="evil/r"),
                 self.pr(4, head_repo=None), self.pr(5, sha="not-a-sha"), {"number": "x"}]
        targets = lc.pick_pr_targets(self.repo, pulls, self.cfg, logs.append)
        self.assertEqual([t.ref for t in targets], ["refs/pull/1/head"])
        self.assertTrue(any("not allowed" in m for m in logs))
        self.assertTrue(any("fork" in m for m in logs))

    def test_drafts_follow_config(self):
        self.cfg.include_drafts = False
        self.assertEqual(lc.pick_pr_targets(self.repo, [self.pr(draft=True)], self.cfg, lambda m: None), [])

    def test_child_env_drops_tokens(self):
        old = dict(os.environ)
        try:
            os.environ.update({"GH_TOKEN": "t", "GITHUB_TOKEN": "t", "AWS_SECRET_ACCESS_KEY": "t", "PATH": os.environ.get("PATH", ""),
                               "NODE_EXTRA_CA_CERTS": "/ca.pem", "npm_config_https_proxy": "http://proxy.invalid:1"})
            env = lc.child_env({"FOO": "1"}, [Path("/venv/bin")])
        finally:
            os.environ.clear()
            os.environ.update(old)
        for k in ("GH_TOKEN", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY"):
            self.assertNotIn(k, env)
        # Trust-store and proxy paths are kept (npm/pip would hang behind a TLS-inspecting proxy otherwise).
        self.assertEqual(env["NODE_EXTRA_CA_CERTS"], "/ca.pem")
        self.assertIn("npm_config_https_proxy", {k.lower() for k in env})  # Windows upper-cases env names
        self.assertEqual(env["CI"], "true")
        self.assertEqual(env["FOO"], "1")
        self.assertTrue(env["PATH"].startswith(str(Path("/venv/bin"))))

    def test_safe_log_text_blocks_line_forgery(self):
        self.assertNotIn("\n", lc.safe_log_text("a\nFAKE 2026 line\r\n"))
        self.assertEqual(len(lc.safe_log_text("x" * 1000, 50)), 50)

    def test_timeout_kills_process_tree(self):
        with tempfile.TemporaryDirectory() as d:
            marker = Path(d) / "late.txt"
            # The child starts a grandchild that would write a file after 3 s; both must be killed.
            grandchild = Path(d) / "grandchild.py"
            grandchild.write_text(f"import time\ntime.sleep(3)\nopen({str(marker)!r}, 'w').write('x')\n")
            code = textwrap.dedent(f"""
                import subprocess, sys, time
                subprocess.Popen([sys.executable, {str(grandchild)!r}])
                time.sleep(30)
            """)
            with open(Path(d) / "log", "wb") as log:
                t0 = time.monotonic()
                rc = lc.run_logged([sys.executable, "-c", code], Path(d), lc.child_env({}, []), log, 1.0)
            self.assertEqual(rc, -9)
            self.assertLess(time.monotonic() - t0, 10)
            time.sleep(3.5)
            self.assertFalse(marker.exists(), "grandchild survived the timeout")

    def test_lock_is_exclusive_and_stale_lock_clears(self):
        out = open(os.devnull, "w")
        self.addCleanup(out.close)
        runner = lc.Runner(self.cfg, None, GIT or "git", out=out)
        self.cfg.workdir.mkdir(parents=True, exist_ok=True)
        self.assertTrue(runner.acquire_lock())
        self.assertFalse(runner.acquire_lock())
        old = time.time() - 7 * 3600
        os.utime(self.cfg.workdir / "lock", (old, old))
        self.assertTrue(runner.acquire_lock())
        runner.release_lock()

    def test_inside_refuses_escape(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(lc.ConfigError):
                lc.inside(Path(d), "../x")
            self.assertEqual(lc.inside(Path(d), "a/b"), (Path(d) / "a/b").resolve())


FAKE_GH = r'''#!/usr/bin/env python3
# Fake gh for tests: answers the three REST calls local_ci.py makes from files in $FAKE_GH_DIR.
import json, os, sys
d = os.environ["FAKE_GH_DIR"]
args = sys.argv[1:]
assert args[0] == "api", args
if "-X" in args:
    path = args[args.index("-X") + 2]
    fields = dict(a.split("=", 1) for a in args[args.index("-X") + 3:] if "=" in a)
    with open(os.path.join(d, "statuses.jsonl"), "a") as f:
        f.write(json.dumps({"path": path, **fields}) + "\n")
    print("{}")
elif "/branches/" in args[1]:
    print(open(os.path.join(d, "branch.json")).read())
elif "/pulls" in args[1]:
    print(open(os.path.join(d, "pulls.json")).read())
else:
    sys.exit(4)
'''


@unittest.skipIf(GIT is None or os.name == "nt", "end-to-end test needs git and a POSIX shebang for the fake gh")
class EndToEndTests(unittest.TestCase):
    """A full pass against a local origin repository and a fake gh."""

    def git(self, *args, cwd=None):
        return subprocess.run([GIT, *args], cwd=cwd, check=True, capture_output=True, text=True,
                              env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                                   "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}).stdout.strip()

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        src = self.tmp / "src"
        src.mkdir()
        self.git("init", "-q", "-b", "main", cwd=src)
        (src / "ok.txt").write_text("yes\n")
        (src / "scripts").mkdir()
        (src / "scripts" / "local-ci.json").write_text("{}\n")  # another list than the runner's own
        self.git("add", ".", cwd=src)
        self.git("commit", "-q", "-m", "main", cwd=src)
        self.main_sha = self.git("rev-parse", "HEAD", cwd=src)
        (src / "ok.txt").write_text("no\n")
        self.git("commit", "-q", "-am", "pr", cwd=src)
        self.pr_sha = self.git("rev-parse", "HEAD", cwd=src)
        origin = self.tmp / "remotes" / "o" / "r.git"
        origin.parent.mkdir(parents=True)
        self.git("clone", "-q", "--bare", str(src), str(origin))
        self.git("update-ref", "refs/heads/main", self.main_sha, cwd=origin)
        self.git("update-ref", "refs/pull/7/head", self.pr_sha, cwd=origin)
        # Fake gh on its own PATH entry.
        self.ghdir = self.tmp / "gh"
        self.ghdir.mkdir()
        gh = self.tmp / "bin" / "gh"
        gh.parent.mkdir()
        gh.write_text(FAKE_GH)
        gh.chmod(gh.stat().st_mode | stat.S_IXUSR)
        self.gh = str(gh)
        (self.ghdir / "branch.json").write_text(json.dumps({"commit": {"sha": self.main_sha}}))
        (self.ghdir / "pulls.json").write_text(json.dumps([
            {"number": 7, "draft": False, "user": {"login": "owner"}, "head": {"sha": self.pr_sha, "repo": {"full_name": "o/r"}}},
            {"number": 8, "draft": False, "user": {"login": "owner"}, "head": {"sha": "b" * 40, "repo": {"full_name": "fork/r"}}},
        ]))
        os.environ["FAKE_GH_DIR"] = str(self.ghdir)
        os.environ["GH_TOKEN"] = "must-not-leak"
        self.addCleanup(os.environ.pop, "FAKE_GH_DIR", None)
        self.addCleanup(os.environ.pop, "GH_TOKEN", None)
        check_ok = "import os,sys; sys.exit(0 if open('ok.txt').read().strip()=='yes' else 1)"
        check_env = "import os,sys; sys.exit(1 if 'GH_TOKEN' in os.environ or 'CARGO_TARGET_DIR' in os.environ else 0)"
        cfg = base_config(str(self.tmp / "work"), use_gh_credentials=False,
                          git_url_template="file://" + str(self.tmp / "remotes") + "/{repo}.git")
        cfg["repos"][0]["checks"] = [
            {"name": "content", "steps": [{"run": ["{python}", "-c", check_ok]}]},
            {"name": "no-token", "steps": [
                {"ensure_file": "made/by/ci.txt", "content": "x"},
                {"run": ["{python}", "-c", check_env]},
                {"run": ["definitely-not-installed-tool"], "if_tool": "definitely-not-installed-tool"},
                # Older branches: a step whose file is not in the commit is skipped, not failed.
                {"run": ["{python}", "-c", "import sys; sys.exit(1)"], "if_file": "not/in/this/commit.py"},
                {"venv": True, "requirements": ["missing/requirements.txt"]}]},
        ]
        p = self.tmp / "c.json"
        p.write_text(json.dumps(cfg))
        self.cfg = lc.load_config(p)

    def statuses(self):
        f = self.ghdir / "statuses.jsonl"
        return [json.loads(line) for line in f.read_text().splitlines()] if f.exists() else []

    def run_pass(self, **kw):
        out = open(os.devnull, "w")
        self.addCleanup(out.close)
        runner = lc.Runner(self.cfg, None, GIT, out=out, **kw)
        runner.gh = lc.GitHub(self.gh, kw.get("dry_run", False), runner.audit)
        return runner.run_once()

    def test_pass_posts_statuses_for_main_and_pr(self):
        self.assertEqual(self.run_pass(), 0)
        st = self.statuses()
        final = {(s["path"].rsplit("/", 1)[1], s["context"]): s["state"] for s in st}
        self.assertEqual(final[(self.main_sha, "local-ci")], "success")
        self.assertEqual(final[(self.main_sha, "local-ci/no-token")], "success")
        self.assertEqual(final[(self.pr_sha, "local-ci/content")], "failure")
        self.assertEqual(final[(self.pr_sha, "local-ci/no-token")], "success")
        self.assertEqual(final[(self.pr_sha, "local-ci")], "failure")
        self.assertFalse(any("b" * 40 in s["path"] for s in st), "fork PR was checked")
        # Pending is posted before the result for every context.
        first = [s for s in st if s["path"].endswith(self.pr_sha) and s["context"] == "local-ci"][0]
        self.assertEqual(first["state"], "pending")
        # Descriptions never carry command output and fit GitHub's limit.
        self.assertTrue(all(len(s["description"]) <= 140 for s in st))
        # Logs stay local, one per check.
        runs = list((self.cfg.workdir / "runs").iterdir())
        self.assertEqual(len(runs), 2)
        self.assertTrue(all((r / "summary.json").exists() for r in runs))

    def test_the_notice_is_first_and_in_a_red_log_also_last(self):
        self.run_pass()
        seen = set()
        for log in (self.cfg.workdir / "runs").glob("*/content.log"):
            lines = log.read_text().strip().splitlines()
            self.assertTrue(lines[0].startswith("note: scripts/local-ci.json"), lines[0])
            red = "exit 1" in lines
            self.assertEqual(lines[-1].startswith("note: scripts/local-ci.json"), red)
            seen.add(red)
        self.assertEqual(seen, {True, False})

    def test_second_pass_skips_checked_commits_and_force_rechecks(self):
        self.run_pass()
        n = len(self.statuses())
        self.run_pass()
        self.assertEqual(len(self.statuses()), n)
        self.run_pass(force=True)
        self.assertGreater(len(self.statuses()), n)

    def test_dry_run_posts_nothing_and_records_nothing(self):
        self.run_pass(dry_run=True)
        self.assertEqual(self.statuses(), [])
        # A later real pass still checks both commits.
        self.run_pass()
        self.assertTrue(any(s["context"] == "local-ci" and s["state"] == "success" for s in self.statuses()))

    def test_a_runner_with_an_old_check_list_says_so(self):
        """The commit's own list is compared and never used: the log names the difference, at the end too when red."""
        runner = lc.Runner(self.cfg, None, GIT, out=open(os.devnull, "w"))
        self.addCleanup(runner.out.close)
        wt, run_dir = self.tmp / "commit", self.tmp / "logs"
        (wt / "scripts").mkdir(parents=True)
        run_dir.mkdir()
        (wt / "ok.txt").write_text("no\n")
        self.assertEqual(runner.config_notice(wt), "")  # a commit without the file
        theirs = wt / "scripts" / "local-ci.json"
        theirs.write_text(self.cfg.source_text)
        self.assertEqual(runner.config_notice(wt), "")  # the same list
        theirs.write_text('{"repos": "::error::hostile"}')
        self.assertIn("git pull", runner.config_notice(wt))
        self.assertNotIn("hostile", runner.config_notice(wt))
        # SECURITY: a link out of the worktree is not followed (CWE-59).
        outside = self.tmp / "outside.json"
        outside.write_text("secret")
        theirs.unlink()
        theirs.symlink_to(outside)
        self.assertEqual(runner.config_notice(wt), "")

    def test_untracked_files_are_cleaned_between_commits(self):
        self.run_pass()
        wt = self.cfg.workdir / "wt" / "o__r"
        (wt / "leftover.txt").write_text("x")
        self.run_pass(force=True)
        self.assertFalse((wt / "leftover.txt").exists())

    def test_cli_exit_codes(self):
        self.assertEqual(lc.main(["--config", str(self.tmp / "missing.json"), "status"]), 2)
        p = self.tmp / "c.json"
        self.assertEqual(lc.main(["--config", str(p), "once", "--sha", "XYZ"]), 2)
        self.assertEqual(lc.main(["--config", str(p), "once", "--max", "99"]), 2)


class Utf8OutputTests(unittest.TestCase):
    """gh and git print UTF-8. On Windows, text=True alone decodes with the code page (cp1252) and crashed every pass on
    an en dash in a PR title (2026-12-04). The fake gh prints such bytes (and one byte that is not UTF-8)."""

    def test_gh_api_decodes_utf8(self):
        d = Path(tempfile.mkdtemp(prefix="lc-utf8-"))
        self.addCleanup(shutil.rmtree, d)
        out = d / "out.bin"
        out.write_bytes('[{"number": 658, "title": "Passes 6\u201310 \u2013 caf\u00e9"}]'.encode("utf-8"))
        fake = d / "gh.py"
        fake.write_text("import sys\nsys.stdout.buffer.write(open(sys.argv[1], 'rb').read())\n", encoding="utf-8")
        gh = lc.GitHub(sys.executable, dry_run=True, audit=lambda _m: None)
        # The "gh" program is Python running the fake; GitHub._api adds "api" and the args after it.
        gh.gh = sys.executable
        orig = lc.subprocess.run

        def run(argv, **kw):
            self.assertEqual(kw.get("encoding"), "utf-8")
            return orig([sys.executable, str(fake), str(out)], **kw)

        lc.subprocess.run = run
        self.addCleanup(setattr, lc.subprocess, "run", orig)
        data = gh.open_pulls("o/r")
        self.assertEqual(data[0]["title"], "Passes 6\u201310 \u2013 caf\u00e9")
        out.write_bytes(b'[{"number": 1, "title": "bad \x81 byte"}]')
        self.assertIn("\ufffd", gh.open_pulls("o/r")[0]["title"])


if __name__ == "__main__":
    unittest.main()
