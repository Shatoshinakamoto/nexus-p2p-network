#!/usr/bin/env python3
"""Checks which CI runs a newer push may cancel (`.github/workflows/ci-cd.yml`, `concurrency`), and the job time limits.

Purpose: keep results coming for `main`. Until 2026-12-22 every push to `main` cancelled the CI run before it, so 76
of the 98 newest runs were cancelled and nobody could see whether a red secret scan, SAST gate or Windows test was
fixed. The workflow now cancels older runs on every ref except `main`. These tests fail if that is changed back, or
if a job loses the time limit that stops a stuck run now that a newer push no longer does.

Input: the workflow file of this checkout, read as text. No network, no GitHub account, nothing is executed.
Output: unittest results, exit code 0 or 1. Run: python3 -I scripts/test_ci_concurrency.py

Security: a test signal that silently stops is a missed failure (NIST SP 800-218 PW.8, NIST SP 800-53 SA-11). The
expression is compared with one fixed form and never evaluated as code (CWE-95).

Dependencies: standard library only. The file is not loaded with a YAML package: the CI job that runs this installs
none, and a new package for a few lines is not worth its supply-chain risk.
"""
import re
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci-cd.yml"

# The one accepted form: cancel everywhere except on one named ref. Group 1 is that ref.
EXCEPT_ONE_REF = re.compile(r"\$\{\{ github\.ref != '(refs/heads/[A-Za-z0-9._/-]+)' \}\}")


def block(text, key):
    """Return the settings directly under a top-level `key:` of a workflow as a dict of strings.

    text: the whole workflow file. key: the top-level key, for example `concurrency`.
    Comments and blank lines are skipped. The block ends at the next line that is not indented.
    Raises AssertionError when the key is missing or is there twice, so a renamed or doubled block fails the test
    instead of passing it (fail closed).
    """
    lines = text.splitlines()
    starts = [i for i, line in enumerate(lines) if line.rstrip() == key + ":"]
    if len(starts) != 1:
        raise AssertionError("expected one top-level %r block, found %d" % (key, len(starts)))
    found = {}
    for line in lines[starts[0] + 1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            break
        name, _, value = line.strip().partition(":")
        found[name] = value.strip()
    return found


def cancels(setting, ref):
    """Say whether a newer push cancels the running run on `ref`, for a `cancel-in-progress` value.

    setting: the text of the value in the workflow. ref: a full ref such as `refs/heads/main`.
    Returns True or False. Raises AssertionError for any form this test does not know: an unknown expression must
    be read by a person and added here, not guessed.
    """
    if setting in ("true", "false"):
        return setting == "true"
    match = EXCEPT_ONE_REF.fullmatch(setting)
    if not match:
        raise AssertionError("unknown cancel-in-progress form: %r" % setting)
    return ref != match.group(1)


def jobs_of(text):
    """Return {job id: text of the job} for every job of a workflow. Job ids are the keys indented by two spaces."""
    parts = re.split(r"^  ([a-z0-9-]+):$", text.split("\njobs:\n", 1)[1], flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


class WorkflowRules(unittest.TestCase):
    """The rules themselves, checked against the workflow file of this checkout."""

    @classmethod
    def setUpClass(cls):
        """Read the workflow once; every test only looks at its text."""
        cls.text = WORKFLOW.read_text(encoding="utf-8")
        cls.concurrency = block(cls.text, "concurrency")

    def test_a_running_run_on_main_is_left_to_finish(self):
        self.assertFalse(cancels(self.concurrency["cancel-in-progress"], "refs/heads/main"))

    def test_branches_and_pull_requests_still_cancel_the_older_run(self):
        # Names that look like main must not be taken for it.
        for ref in ("refs/heads/develop", "refs/heads/main-old", "refs/heads/x/main", "refs/pull/12/merge",
                    "refs/tags/main"):
            with self.subTest(ref=ref):
                self.assertTrue(cancels(self.concurrency["cancel-in-progress"], ref))

    def test_runs_are_grouped_per_ref(self):
        # Without the ref in the group key, a push to a branch would take the waiting place of a run on main.
        self.assertIn("${{ github.ref }}", self.concurrency["group"])

    def test_no_job_brings_its_own_cancel_rule(self):
        settings = [line for line in self.text.splitlines()
                    if line.split("#", 1)[0].strip().startswith(("cancel-in-progress:", "concurrency:"))]
        self.assertEqual(len(settings), 2, settings)

    def test_every_job_has_a_time_limit(self):
        # A stuck run on main is no longer ended by the next push, so each job must end by itself.
        jobs = jobs_of(self.text)
        self.assertGreaterEqual(len(jobs), 14)
        without = sorted(name for name, body in jobs.items()
                         if not re.search(r"^    timeout-minutes: [1-9][0-9]*$", body, flags=re.M))
        self.assertEqual(without, [])


class CheckerItself(unittest.TestCase):
    """The checker must refuse what it is there to refuse."""

    def test_the_old_setting_is_recognised_as_cancelling_main(self):
        self.assertTrue(cancels("true", "refs/heads/main"))

    def test_an_unknown_expression_is_refused(self):
        for setting in ("", "True", "${{ github.ref == 'refs/heads/main' }}", "${{ always() }}",
                        "${{ github.ref != 'main' }}"):
            with self.subTest(setting=setting):
                with self.assertRaises(AssertionError):
                    cancels(setting, "refs/heads/main")

    def test_a_missing_or_doubled_block_is_refused(self):
        for text in ("name: CI\n", "concurrency:\n  group: a\nconcurrency:\n  group: b\n"):
            with self.subTest(text=text):
                with self.assertRaises(AssertionError):
                    block(text, "concurrency")

    def test_comments_do_not_count_as_settings(self):
        text = "concurrency:\n  # cancel-in-progress: true\n\n  group: a\n  cancel-in-progress: false\nenv:\n  X: y\n"
        self.assertEqual(block(text, "concurrency"), {"group": "a", "cancel-in-progress": "false"})


if __name__ == "__main__":
    unittest.main()
