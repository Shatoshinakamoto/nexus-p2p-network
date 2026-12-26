#!/usr/bin/env python3
"""Checks the rules of the release workflow (`.github/workflows/release.yml`) before a tag starts it.

Purpose: that workflow runs only when a version tag is pushed, so a mistake in it shows up in the middle of a release.
Until 2026-12-22 its job for the program files named an older Go line than CI, took an action by its tag, and went on when a
build failed. These tests fail in CI when one of these rules is broken:
- every action is pinned by commit SHA; the SLSA generator alone is named by its tag, because its verifier asks for that;
- no job and no step may hide a failure, and every script of several lines stops at the first error;
- every job has a time limit (a job that calls another workflow cannot have one, GitHub does not accept it there);
- nothing is allowed by default, a job that checks out the repository keeps no git credentials, and a job that may change
  the GitHub Release does not check it out;
- Go is the line that CI tests with;
- a job that builds from the sources first checks that the list of files in the desktop installer matches them.

Inputs: the two workflow files of this checkout, read as text. No network, no GitHub account, nothing is executed.
Output: unittest results, exit code 0 or 1. Run: python3 -I scripts/test_release_workflow.py

Security: NIST SP 800-218 PS.2, PS.3 and PO.5, NIST SP 800-53 AC-6, SA-10 and SI-7, CWE-754, CWE-1357. Text is compared and
never evaluated (CWE-95).

Dependencies: standard library only, as scripts/test_ci_concurrency.py: the CI job that runs both installs no package.
"""
import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"

# The one reference that has to be a tag (see the header of release.yml).
BY_TAG = "slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml"

# Two pieces of release.yml that the tests take out again.
KEEPS_NONE = "        with:\n          persist-credentials: false # SECURITY: the build needs no git credentials\n"
BUNDLE = """      # The desktop installer carries a copy of the sources, and this list names every file of that copy. A list that
      # lags behind the code makes an installer whose gateway does not build, so nothing is published then.
      # SECURITY: what is shipped is exactly the reviewed list (CWE-829, NIST SSDF PS.3.1, SI-7); -I keeps files in the
      # checkout from replacing Python's own modules (CWE-427). Only reads, needs no token.
      - name: The list of files in the desktop installer matches the sources
        run: python3 -I scripts/setup_bundle.py check
"""


def without_comments(text):
    """Return the text without comments: whole lines, and what follows ` # ` on a line."""
    return "\n".join(line.split(" # ", 1)[0].rstrip() for line in text.splitlines() if not line.lstrip().startswith("#"))


def jobs_of(text):
    """Return {job id: text of the job} for every job of a workflow. Job ids are the keys indented by two spaces."""
    parts = re.split(r"^  ([a-z0-9-]+):$", text.split("\njobs:\n", 1)[1], flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def scripts_of(job):
    """Return the text of every `run: |` block of a job. A block ends at the first line that is not indented deeper."""
    found, lines = [], job.splitlines()
    for i, line in enumerate(lines):
        if not re.fullmatch(r" +(?:- )?run: \|", line):
            continue
        indent, block = len(line) - len(line.lstrip(" -")), []
        for later in lines[i + 1:]:
            if later.strip() and len(later) - len(later.lstrip()) <= indent:
                break
            block.append(later.strip())
        found.append("\n".join(block).strip())
    return found


def problems(release, ci):
    """Return what is wrong with the release workflow, as a sorted list of sentences; an empty list means all is well.

    release, ci: the text of release.yml and of ci-cd.yml.
    """
    text, found = without_comments(release), []
    if not re.search(r"^permissions: \{\}$", text, flags=re.M):
        found.append("the workflow allows something by default")
    for name, version in re.findall(r"uses: ([^@\s]+)@(\S+)", text):
        if not re.fullmatch(r"v\d+\.\d+\.\d+" if name == BY_TAG else r"[0-9a-f]{40}", version):
            found.append("%s is not pinned" % name)
    jobs = jobs_of(text)
    if len(jobs) < 6:
        found.append("only %d jobs were read" % len(jobs))
    for name, job in jobs.items():
        if not re.search(r"^    (?:timeout-minutes: [1-9]\d*|uses: \S+)$", job, flags=re.M):
            found.append("%s has no time limit" % name)
        if re.search(r"\|\|\s*(?:true|:)(?:\s|$)|continue-on-error|\bset \+e\b", job):
            found.append("%s hides a failure" % name)
        if any(not script.startswith("set -euo pipefail\n") for script in scripts_of(job)):
            found.append("%s has a script that does not stop at the first error" % name)
        checkouts = job.count("uses: actions/checkout@")
        if checkouts != job.count("persist-credentials: false"):
            found.append("%s keeps git credentials" % name)
        if checkouts != len(re.findall(r"^        run: python3 -I scripts/setup_bundle\.py check$", job, flags=re.M)):
            found.append("%s does not check the list of the desktop installer" % name)
        if checkouts and re.search(r"^      contents: write$", job, flags=re.M):
            found.append("%s checks out the repository and may change the release" % name)
    go, tested = (set(re.findall(r'go-version: "([^"]+)"', without_comments(t))) for t in (release, ci))
    if len(go) != 1 or go != tested:
        found.append("Go is %s here and %s in CI" % (sorted(go), sorted(tested)))
    return sorted(found)


class ReleaseWorkflow(unittest.TestCase):
    """The rules, checked against the files of this checkout, and against copies of the text with one mistake each."""

    @classmethod
    def setUpClass(cls):
        cls.release = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
        cls.ci = (WORKFLOWS / "ci-cd.yml").read_text(encoding="utf-8")

    def test_the_rules_hold(self):
        self.assertEqual(problems(self.release, self.ci), [])

    def test_each_mistake_is_noticed(self):
        for old, new, said in (
            ('go-version: "1.27.x"', 'go-version: "1.24"', "in CI"),
            ("actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5", "actions/setup-go@v5", "not pinned"),
            ("generator_container_slsa3.yml@v2.1.0", "generator_container_slsa3.yml@main", "not pinned"),
            ('-o "$file" ./cmd/gateway', '-o "$file" ./cmd/gateway || true', "hides a failure"),
            ("    timeout-minutes: 20\n", "    timeout-minutes: 20\n    continue-on-error: true\n", "hides a failure"),
            ("    timeout-minutes: 20\n", "", "no time limit"),
            ("          set -euo pipefail\n          cd release-bins\n", "          cd release-bins\n", "first error"),
            # Both jobs that check out have the same lines, so the text names the step before or after them as well.
            (KEEPS_NONE + BUNDLE + "      - uses: actions/setup-go", BUNDLE + "      - uses: actions/setup-go",
             "keeps git credentials"),
            (BUNDLE + "      - uses: actions/setup-go", "      - uses: actions/setup-go", "list of the desktop installer"),
            ("contents: read # SECURITY: this job works", "contents: write # this job works", "may change the release"),
            ("permissions: {}", "permissions: write-all", "by default"),
        ):
            with self.subTest(mistake=new):
                self.assertEqual(self.release.count(old), 1, "the text to change is there once")
                found = problems(self.release.replace(old, new), self.ci)
                self.assertTrue(found and all(said in one for one in found), found)


if __name__ == "__main__":
    unittest.main()
