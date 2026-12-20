"""Tests for scripts/check_dco.py (PRC-G-10): signed, unsigned, wrong signer, merge skip, hostile arguments."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_dco as cd  # noqa: E402


def git(repo, *args, env=None):
    e = dict(os.environ, GIT_AUTHOR_NAME="Ann", GIT_AUTHOR_EMAIL="ann@example.org",
             GIT_COMMITTER_NAME="Ann", GIT_COMMITTER_EMAIL="ann@example.org", **(env or {}))
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, text=True, env=e).stdout


class DCOTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        git(self.repo, "init", "-q", "-b", "main")
        git(self.repo, "commit", "-q", "--allow-empty", "-m", "base")
        self.base = git(self.repo, "rev-parse", "HEAD").strip()
        self.cwd = os.getcwd()
        os.chdir(self.repo)

    def tearDown(self):
        os.chdir(self.cwd)
        self.tmp.cleanup()

    def run_check(self, *argv):
        return cd.main([*argv])

    def test_signed_commit_passes(self):
        git(self.repo, "commit", "-q", "--allow-empty", "-s", "-m", "signed")
        self.assertEqual(self.run_check("--range", f"{self.base}..HEAD"), 0)

    def test_unsigned_commit_fails(self):
        git(self.repo, "commit", "-q", "--allow-empty", "-m", "not signed")
        self.assertEqual(self.run_check("--range", f"{self.base}..HEAD"), 1)

    def test_sign_off_by_someone_else_fails(self):
        git(self.repo, "commit", "-q", "--allow-empty", "-m", "x\n\nSigned-off-by: Bob <bob@example.org>")
        self.assertEqual(self.run_check("--range", f"{self.base}..HEAD"), 1)

    def test_merge_commit_is_skipped(self):
        git(self.repo, "checkout", "-q", "-b", "side")
        git(self.repo, "commit", "-q", "--allow-empty", "-s", "-m", "side")
        git(self.repo, "checkout", "-q", "main")
        git(self.repo, "commit", "-q", "--allow-empty", "-s", "-m", "main")
        git(self.repo, "merge", "-q", "--no-ff", "--no-edit", "side")
        self.assertEqual(self.run_check("--range", f"{self.base}..HEAD"), 0)

    def test_since_default_ignores_old_history(self):
        git(self.repo, "commit", "-q", "--allow-empty", "-m", "old unsigned",
            env={"GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z"})
        self.assertEqual(self.run_check("--since", "2026-06-01"), 0)

    def test_hostile_arguments_refused(self):
        for bad in ["--output=/tmp/x", "a;rm -rf /", "$(id)", "a b"]:
            self.assertEqual(self.run_check(f"--range={bad}"), 2, bad)
        self.assertEqual(self.run_check("--since", "yesterday; id"), 2)
        self.assertEqual(self.run_check("--max", "0"), 2)

    def test_exempted_unsigned_commit_is_skipped(self):
        git(self.repo, "commit", "-q", "--allow-empty", "-m", "not signed")
        sha = git(self.repo, "rev-parse", "HEAD").strip()
        rows = cd.commits([f"{self.base}..HEAD"], 10)
        self.assertEqual(len(cd.unsigned(rows)), 1)
        self.assertEqual(cd.unsigned(rows, {sha}), [])

    def test_exemption_file_accepts_only_full_shas_with_reasons(self):
        good = "a" * 40
        f = Path(self.repo) / "ex.txt"
        f.write_text(f"# comment\n{good}  pre-rule commit by the owner\n{'b' * 12}  short sha\n"
                     f"{'c' * 40}\nzz{'d' * 38}  not hex\n", encoding="utf-8")
        self.assertEqual(cd.load_exemptions(f), {good})
        self.assertEqual(cd.load_exemptions(Path(self.repo) / "missing.txt"), set())

    def test_clean_strips_controls(self):
        self.assertNotIn("\n", cd.clean("a\nb\x1b[31m‮"))


if __name__ == "__main__":
    unittest.main()
