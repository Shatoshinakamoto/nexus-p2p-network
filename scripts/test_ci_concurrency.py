#!/usr/bin/env python3
"""Checks four rules of the CI workflow (`.github/workflows/ci-cd.yml`): which runs a newer push may cancel, that every
job has a time limit, that container images are published only after the security gates, and which commits the secret
scan judges.

Purpose: keep results coming for `main`, and keep unchecked commits out of the registry.
- Until 2026-12-22 every push to `main` cancelled the CI run before it, so 76 of the 98 newest runs were cancelled and
  nobody could see whether a red secret scan, SAST gate or Windows test was fixed. The workflow now cancels older runs
  on every ref except `main`. These tests fail if that is changed back, or if a job loses the time limit that stops a
  stuck run now that a newer push no longer does.
- Until 2026-12-22 the job that publishes the images waited only for the two stack tests, so ten commits with a red
  secret scan were published on 2026-12-21 and 2026-12-22 (reviewed afterwards: no real credential in any of them).
  These tests fail if a job that may write packages does not wait for the secret scan and the SAST gate, or if one of
  those gates can be skipped or can fail without stopping the publish job.
- Until 2026-12-26 the secret scan also judged every other branch, so test values on three unfinished branches turned an
  unrelated pull request red. These tests fail if the scan that decides does not read the whole history of the commit
  under test, if it reads other branches again, or if the scan of the other branches is dropped or can fail the job.

Input: the workflow file of this checkout, read as text. No network, no GitHub account, nothing is executed.
Output: unittest results, exit code 0 or 1. Run: python3 -I scripts/test_ci_concurrency.py

Security: a test signal that silently stops is a missed failure (NIST SP 800-218 PW.8, NIST SP 800-53 SA-11), and a
pushed image cannot be called back (NIST SP 800-218 PS.3, CWE-798). Expressions are compared as text and never
evaluated as code (CWE-95).

Dependencies: standard library only. The file is not loaded with a YAML package: the CI job that runs this installs
none, and a new package for a few lines is not worth its supply-chain risk.
"""
import re
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci-cd.yml"

# The one accepted form: cancel everywhere except on one named ref. Group 1 is that ref.
EXCEPT_ONE_REF = re.compile(r"\$\{\{ github\.ref != '(refs/heads/[A-Za-z0-9._/-]+)' \}\}")

# Every job that may write to the package registry must wait for these jobs: the two that start and test the images,
# and the two that look for committed secrets and for high-severity code findings.
PUBLISH_GATES = {"component-stack", "compose-smoke", "secret-scan", "sast"}

# The two scans of the secret-scan job. The first decides: HEAD is the commit under test with its whole history. The
# second reads what is left, every other branch and tag, and only warns.
SCAN = '"$RUNNER_TEMP/scanners/gitleaks" git --config .gitleaks.toml --redact --verbose --no-banner --exit-code 1 '
SCAN_THIS = SCAN + '--log-opts="--full-history --diff-filter=tuxdb HEAD" .'
SCAN_REST = SCAN + '--log-opts="--full-history --diff-filter=tuxdb --all --not HEAD" .'

# GitHub skips a job when a job in its `needs` did not succeed, unless the job's own `if` calls one of these.
STATUS_FUNCTION = re.compile(r"\b(?:always|failure|cancelled|success)\s*\(")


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


def job_setting(body, key):
    """Return the one-line value of a job's own `key:` (four spaces in), or None when the job does not set it.

    body: one value of `jobs_of`. key: for example `if` or `needs`. Step settings are indented deeper and are not
    looked at. Raises AssertionError when the key is there twice.
    """
    found = re.findall(r"^    %s:(.*)$" % re.escape(key), body, flags=re.M)
    if len(found) > 1:
        raise AssertionError("%r is set %d times in one job" % (key, len(found)))
    return found[0].split(" #", 1)[0].strip() if found else None


def needs_of(body):
    """Return the job ids a job waits for, as a set. An absent `needs` gives an empty set.

    Raises AssertionError for a form other than `[a, b]` or `a` on one line: a list over several lines would read as
    empty here, and an unknown form must be read by a person, not guessed (fail closed).
    """
    value = job_setting(body, "needs")
    if value is None:
        return set()
    match = re.fullmatch(r"\[([a-z0-9-]+(?:, ?[a-z0-9-]+)*)\]|([a-z0-9-]+)", value)
    if not match:
        raise AssertionError("unknown needs form: %r" % value)
    return set(re.split(r", ?", match.group(1) or match.group(2)))


def publish_problems(jobs):
    """Return what is wrong with the publishing rules, as a sorted list of sentences; an empty list means all is well.

    jobs: the result of `jobs_of`. A publishing job is any job with `packages: write`, whatever its name is, so a
    second one added later is held to the same rule. No publishing job at all is a problem too: it would mean that
    this check looks at nothing.
    """
    problems = []
    publishers = [name for name, body in jobs.items() if re.search(r"^      packages: write\b", body, flags=re.M)]
    if not publishers:
        problems.append("no job has packages: write, so this check looks at nothing")
    for name in publishers:
        missing = PUBLISH_GATES - needs_of(jobs[name])
        if missing:
            problems.append("%s does not wait for %s" % (name, ", ".join(sorted(missing))))
        if STATUS_FUNCTION.search(job_setting(jobs[name], "if") or ""):
            problems.append("%s has a status function in its if, so it can run after a red gate" % name)
    for name in sorted(PUBLISH_GATES):
        if name not in jobs:
            problems.append("the gate %s does not exist" % name)
            continue
        # A failure that is ignored counts as a success for the jobs that wait for it.
        if re.search(r"^ +(?:- )?continue-on-error:(?! *false\b)", jobs[name], flags=re.M):
            problems.append("%s may fail without stopping the publish job (continue-on-error)" % name)
    return sorted(problems)


def secret_scan_problems(body):
    """Return what is wrong with the two scans of the secret-scan job, as a list of sentences; empty means all is well.

    body: the job's text from `jobs_of`. The commands are compared as they stand, with line continuations joined, so any
    change of an option has to be made here too, by a person who looks at what it means (fail closed).
    """
    text = re.sub(r" +\\\n +", " ", body)
    problems = []
    if text.count("        run: '%s'\n" % SCAN_THIS) != 1:
        problems.append("no step fails on a finding in the history of the commit under test")
    if text.count("          if ! %s; then\n            echo \"::warning " % SCAN_REST) != 1:
        problems.append("the other branches are not read, or a finding there does more than warn")
    if len(re.findall(r'scanners/gitleaks" git ', text)) != 2:
        problems.append("there is a scan this check does not know")
    return problems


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

    def test_no_timer_starts_this_workflow(self):
        """A timer on main waits in the same line as the pushes and can replace the newest one, and its run publishes
        nothing (the publish job needs a push). A timer every five minutes did that from 2026-12-23 to 2026-12-26."""
        self.assertNotIn("schedule", block(self.text, "on"))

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

    def test_images_are_published_only_after_the_security_gates(self):
        self.assertEqual(publish_problems(jobs_of(self.text)), [])

    def test_the_secret_scan_and_the_sast_gate_run_on_every_push(self):
        # A skipped gate skips the publish job as well, which is safe but would stop publishing without a red job.
        jobs = jobs_of(self.text)
        for name in ("secret-scan", "sast"):
            with self.subTest(job=name):
                self.assertIsNone(job_setting(jobs[name], "if"))


    def test_the_secret_scan_judges_the_whole_history_of_this_commit_and_warns_about_the_rest(self):
        body = jobs_of(self.text)["secret-scan"]
        self.assertEqual(secret_scan_problems(body), [])
        # Without the whole history in the checkout the scan would read one commit and look clean.
        self.assertRegex(body, r"(?m)^          fetch-depth: 0$")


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

    # A small workflow that follows the rules; each test below breaks one thing in it.
    GOOD = ("name: CI\njobs:\n"
            "  component-stack:\n    timeout-minutes: 5\n"
            "  compose-smoke:\n    needs: component-stack\n"
            "  secret-scan:\n    steps:\n      - run: scan\n        continue-on-error: false\n"
            "  sast:\n    steps:\n      - run: gate\n"
            "  publish:\n    needs: [component-stack, compose-smoke, secret-scan, sast] # all four\n"
            "    if: github.ref == 'refs/heads/main'\n    permissions:\n      packages: write\n")

    def problems(self, old, new):
        """Return the problems of GOOD after replacing `old` (which must be there exactly once) with `new`."""
        self.assertEqual(self.GOOD.count(old), 1, old)
        return publish_problems(jobs_of(self.GOOD.replace(old, new)))

    def test_a_workflow_that_follows_the_publish_rules_passes(self):
        self.assertEqual(publish_problems(jobs_of(self.GOOD)), [])

    def test_a_publish_job_that_misses_a_gate_is_found(self):
        self.assertEqual(self.problems(", secret-scan, sast]", "]"), ["publish does not wait for sast, secret-scan"])
        needs = "    needs: [component-stack, compose-smoke, secret-scan, sast] # all four\n"
        self.assertEqual(self.problems(needs, ""),
                         ["publish does not wait for component-stack, compose-smoke, sast, secret-scan"])

    def test_a_status_function_or_an_ignored_failure_is_found(self):
        for condition in ("always()", "${{ !cancelled() }}", "github.ref == 'refs/heads/main' || failure ()"):
            with self.subTest(condition=condition):
                self.assertEqual(self.problems("if: github.ref == 'refs/heads/main'", "if: " + condition),
                                 ["publish has a status function in its if, so it can run after a red gate"])
        for step in ("      - run: gate\n        continue-on-error: true\n",
                     "      - continue-on-error: ${{ true }}\n        run: gate\n"):
            with self.subTest(step=step):
                self.assertEqual(self.problems("      - run: gate\n", step),
                                 ["sast may fail without stopping the publish job (continue-on-error)"])

    def test_a_renamed_gate_or_no_publisher_is_found(self):
        self.assertEqual(self.problems("  sast:\n", "  code-scan:\n"), ["the gate sast does not exist"])
        self.assertEqual(self.problems("      packages: write\n", "      packages: read\n"),
                         ["no job has packages: write, so this check looks at nothing"])

    def test_a_secret_scan_that_reads_less_or_judges_more_is_found(self):
        good = ("    steps:\n      - run: x\n        run: '%s'\n      - name: rest\n        run: |\n"
                "          if ! %s; then\n            echo \"::warning title=x::y\"\n          fi\n"
                % (SCAN_THIS, SCAN_REST))
        self.assertEqual(secret_scan_problems(good), [])
        self.assertEqual(secret_scan_problems(good.replace("--not HEAD", "\\\n              --not HEAD")), [])
        decides = "no step fails on a finding in the history of the commit under test"
        rest = "the other branches are not read, or a finding there does more than warn"
        for old, new, want in (
                ("tuxdb HEAD", "tuxdb HEAD~1..HEAD", [decides]),   # only the last commit
                ("tuxdb HEAD", "tuxdb --all", [decides]),          # every branch decides again
                ("--exit-code 1 --log-opts=\"--full-history --diff-filter=tuxdb HEAD",
                 "--exit-code 0 --log-opts=\"--full-history --diff-filter=tuxdb HEAD", [decides]),
                ("if ! ", "if ", [rest]),
                (" --not HEAD", "", [rest]),
                ("echo \"::warning ", "exit 1; echo \"::warning ", [rest])):
            with self.subTest(new=new):
                self.assertEqual(good.count(old), 1, old)
                self.assertEqual(secret_scan_problems(good.replace(old, new)), want)
        third = good + '      - run: "$RUNNER_TEMP/scanners/gitleaks" git .\n'
        self.assertEqual(secret_scan_problems(third), ["there is a scan this check does not know"])

    def test_an_unknown_needs_form_is_refused(self):
        for value in ("needs:\n      - sast", "needs: [sast,\n      secret-scan]", "needs: ${{ x }}"):
            with self.subTest(value=value):
                with self.assertRaises(AssertionError):
                    needs_of("    " + value + "\n")


if __name__ == "__main__":
    unittest.main()
