#!/usr/bin/env python3
"""Tests for scripts/build_docs_bundle.py (DOCUMENTATION.md, the documentation pages in one file). Standard library only.

Covers: the glob rules ("*" stays in one folder, "**/" spans folders), the part order and "each page once", the
history switch, heading demotion outside code fences, link rebasing (relative, same-page anchors, schemes, links in
code spans, links whose text is code), refusal of pages that resolve outside the root (CWE-22, CWE-59), the output path
check, --check, and a deterministic result. Each test builds a small fake repository in a temporary folder.

Link-only pages (LINK_ONLY, the bulk goal lists): each is listed by a link with the size from stat and is never read,
whatever its size; the size cap still stops every other page (CWE-400); the listing is sorted and deterministic;
--list marks them; the path checks hold for them too (CWE-22, CWE-59) and the list cannot name a page the bundle
leaves out (CWE-200); a page that is missing does not stop the build; names are percent-encoded (CWE-116). The last
class checks the list as shipped, the unchanged cap and the line-ending rule in .gitattributes.
Run: python3 -I scripts/test_build_docs_bundle.py
"""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "build_docs_bundle.py"
_spec = importlib.util.spec_from_file_location("build_docs_bundle", SCRIPT)
bdb = importlib.util.module_from_spec(_spec)
sys.modules["build_docs_bundle"] = bdb  # dataclasses look the module up by name
_spec.loader.exec_module(bdb)


class PureTest(unittest.TestCase):
    def test_glob(self):
        self.assertTrue(bdb._match("docs/a.md", "docs/*.md"))
        self.assertFalse(bdb._match("docs/api/a.md", "docs/*.md"))
        self.assertTrue(bdb._match("P2P-AI-Nodes/Go/README.md", "P2P-AI-Nodes/**/*.md"))
        self.assertTrue(bdb._match("P2P-AI-Nodes/README.md", "P2P-AI-Nodes/**/*.md"))
        self.assertTrue(bdb._match("x/y/z.md", "**/*.md"))
        self.assertFalse(bdb._match("docs/a.mdx", "docs/*.md"))

    def test_rebase_link(self):
        self.assertEqual(bdb.rebase_link("../tutorial.md", "docs/a.md"), "tutorial.md")
        self.assertEqual(bdb.rebase_link("api/web.md#auth", "docs/README.md"), "docs/api/web.md#auth")
        self.assertEqual(bdb.rebase_link("#usage", "docs/commands/x.md"), "docs/commands/x.md#usage")
        self.assertEqual(bdb.rebase_link("https://example.org/a", "docs/a.md"), "https://example.org/a")
        self.assertEqual(bdb.rebase_link("mailto:x@example.org", "docs/a.md"), "mailto:x@example.org")
        self.assertEqual(bdb.rebase_link("../../../outside.md", "docs/a.md"), "../../../outside.md")
        self.assertEqual(bdb.rebase_link("peer-node/", "deploy/README.md"), "deploy/peer-node/")

    def test_transform_headings_and_fences(self):
        text = "# Title\n\n## Part\n\n```bash\n# a shell comment, not a heading\n[x](y.md)\n```\n###### deep\n"
        out = bdb.transform(text, "docs/a.md")
        self.assertIn("## Title\n", out)
        self.assertIn("### Part\n", out)
        self.assertIn("# a shell comment, not a heading\n[x](y.md)\n", out)  # untouched inside the fence
        self.assertIn("###### deep", out)  # capped at level 6

    def test_transform_links(self):
        out = bdb.transform("See [the guide](../tutorial.md) and `[not](a link.md)`.\n", "docs/a.md")
        self.assertIn("[the guide](tutorial.md)", out)
        self.assertIn("`[not](a link.md)`", out)
        out = bdb.transform("| [`peer-node/`](peer-node/README.md) |\n", "deploy/README.md")
        self.assertIn("(deploy/peer-node/README.md)", out)

    def test_unclosed_fence_is_closed(self):
        out = bdb.transform("```\ncode without an end\n", "docs/a.md")
        self.assertTrue(out.rstrip().endswith("```"))


class FakeRepoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        for rel, text in {
            "README.md": "# Main\n[docs](docs/README.md)\n",
            "tutorial.md": "# Tutorial\n",
            "docs/README.md": "# Index\n[api](api/README.md)\n",
            "docs/glossary.md": "# Glossary\n",
            "docs/api/README.md": "# API\n",
            "docs/features/a.md": "# Feature A\n",
            "docs/CHANGELOG.md": "# Changelog\n",
            "docs/newfolder/page.md": "# New\n",
            "P2P-AI-Nodes/Go/README.md": "# Go node\n",
            "HistoryTest/README.md": "# Runs\n",
            "x/node_modules/pkg/README.md": "# dependency\n",
        }.items():
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def files(self):
        return bdb._walk_files(self.root)

    def test_order_once_and_skips(self):
        parts = bdb.plan(self.root, "DOCUMENTATION.md", False, self.files())
        flat = [p for _, pages in parts for p in pages]
        self.assertEqual(flat[:2], ["README.md", "tutorial.md"])
        self.assertLess(flat.index("docs/README.md"), flat.index("docs/glossary.md"))
        self.assertEqual(len(flat), len(set(flat)))
        for absent in ("HistoryTest/README.md", "x/node_modules/pkg/README.md", "docs/CHANGELOG.md"):
            self.assertNotIn(absent, flat)
        # A page in a folder no part names lands in the catch-all part instead of being dropped.
        self.assertEqual(parts[-1][0].title, "Other pages")
        self.assertIn("docs/newfolder/page.md", parts[-1][1])

    def test_with_history(self):
        parts = bdb.plan(self.root, "DOCUMENTATION.md", True, self.files())
        flat = [p for _, pages in parts for p in pages]
        self.assertIn("docs/CHANGELOG.md", flat)

    def test_build_is_deterministic_and_rebased(self):
        a = bdb.build(self.root, files=self.files())
        b = bdb.build(self.root, files=self.files())
        self.assertEqual(a, b)
        self.assertIn("[api](docs/api/README.md)", a)
        self.assertIn("## Index", a)  # demoted heading
        self.assertIn("# Part 1. Start here", a)

    def test_symlink_outside_root_is_skipped(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        secret = Path(outside.name) / "secret.md"
        secret.write_text("# outside secret text\n", encoding="utf-8")
        try:
            os.symlink(secret, self.root / "docs" / "features" / "link.md")
        except OSError:
            self.skipTest("symlinks not available")
        text = bdb.build(self.root, files=self.files())
        self.assertNotIn("outside secret text", text)

    def test_oversized_page_is_an_error(self):
        old = bdb.MAX_FILE_BYTES
        bdb.MAX_FILE_BYTES = 4
        try:
            with self.assertRaises(bdb.BundleError):
                bdb.build(self.root, files=self.files())
        finally:
            bdb.MAX_FILE_BYTES = old

    def run_cli(self, *args):
        p = subprocess.run([sys.executable, "-I", str(SCRIPT), "--root", str(self.root), *args],
                           capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr

    def test_cli_write_check_and_out_path(self):
        rc, out = self.run_cli("--check")
        self.assertEqual(rc, 1, out)  # no file yet
        rc, out = self.run_cli()
        self.assertEqual(rc, 0, out)
        rc, out = self.run_cli("--check")
        self.assertEqual(rc, 0, out)
        (self.root / "docs" / "glossary.md").write_text("# Glossary\nchanged\n", encoding="utf-8")
        rc, out = self.run_cli("--check")
        self.assertEqual(rc, 1, out)
        rc, out = self.run_cli("--out", "../escape.md")
        self.assertEqual(rc, 2, out)
        self.assertFalse((self.root.parent / "escape.md").exists())

    # ---- link-only pages (LINK_ONLY): the bundle links to them and never reads them

    def link_only(self, *patterns):
        """Use `patterns` as LINK_ONLY for one test; the shipped list is put back afterwards."""
        self.addCleanup(setattr, bdb, "LINK_ONLY", bdb.LINK_ONLY)
        bdb.LINK_ONLY = list(patterns)

    def cap(self, size):
        """Use `size` as MAX_FILE_BYTES for one test; the real cap is put back afterwards."""
        self.addCleanup(setattr, bdb, "MAX_FILE_BYTES", bdb.MAX_FILE_BYTES)
        bdb.MAX_FILE_BYTES = size

    def add(self, rel, data):
        """Write the bytes `data` as the page `rel`. Bytes, so that the size on disk is the same on every system."""
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    def test_link_only_page_is_linked_not_included(self):
        small = b"# Goals one\n- [x] row-marker-g01\n"
        large = b"# Goals two\n" + b"- [x] row-marker-g02\n" * 500
        self.link_only("docs/goals/*.md")
        self.cap(64)  # every ordinary page of the fake repository is smaller; `large` is far over it
        self.add("docs/goals/G01.md", small)
        self.add("docs/goals/G02.md", large)
        read = []
        real_read_page = bdb.read_page
        self.addCleanup(setattr, bdb, "read_page", real_read_page)
        bdb.read_page = lambda root, rel: (read.append(rel), real_read_page(root, rel))[1]
        text = bdb.build(self.root, files=self.files())
        # One line for each page, whatever its size: a link that works from the root, and the size stat reports.
        self.assertIn(f"- [`docs/goals/G01.md`](docs/goals/G01.md): {len(small)} bytes\n", text)
        self.assertIn(f"- [`docs/goals/G02.md`](docs/goals/G02.md): {len(large)} bytes\n", text)
        # Nothing of the pages themselves: no row, no heading, no source marker, and read_page never saw them.
        for absent in ("row-marker-g0", "Goals one", "Goals two", "<!-- source: docs/goals/"):
            self.assertNotIn(absent, text)
        self.assertIn("docs/glossary.md", read)
        self.assertEqual([rel for rel in read if rel.startswith("docs/goals/")], [])
        # They have their own part, the last one, and no other part claims them.
        parts = bdb.plan(self.root, "DOCUMENTATION.md", False, self.files())
        self.assertTrue(parts[-1][0].link_only)
        self.assertEqual(parts[-1][1], ["docs/goals/G01.md", "docs/goals/G02.md"])
        self.assertEqual([p for _, pages in parts[:-1] for p in pages if p.startswith("docs/goals/")], [])
        n = len(parts)
        self.assertIn(f"\n# Part {n}. Goal lists (linked, not included)\n", text)
        # The table of contents line points at that heading, and the first paragraph says what the last part is.
        self.assertIn(f"\n{n}. [Goal lists (linked, not included)](#part-{n}-goal-lists-linked-not-included) - ", text)
        self.assertIn(f"in {n} parts. Bulk goal lists are too large to copy in: the last part links to 2 such pages "
                      "instead. It is generated by", text)

    def test_link_only_page_is_never_opened(self):
        self.link_only("docs/goals/*.md")
        # A folder has a size for stat but cannot be opened as a file. So a line with a size, and no warning, shows
        # that the line is made from stat alone, without opening what the name points at.
        (self.root / "docs" / "goals" / "G01.md").mkdir(parents=True)
        warnings = []
        text = bdb.build(self.root, files=self.files() + ["docs/goals/G01.md"], warn=warnings.append)
        self.assertRegex(text, r"\n- \[`docs/goals/G01\.md`\]\(docs/goals/G01\.md\): [0-9]+ bytes\n")
        self.assertEqual(warnings, [])

    def test_oversized_page_not_on_the_list_is_still_an_error(self):
        self.link_only("docs/goals/*.md")
        self.cap(64)
        self.add("docs/goals/G01.md", b"x" * 500)       # on the list: never read, so the cap does not apply
        self.add("docs/features/edge.md", b"x" * 64)    # not on the list, exactly at the cap: allowed
        self.assertIn("- [`docs/goals/G01.md`](docs/goals/G01.md): 500 bytes", bdb.build(self.root, files=self.files()))
        self.add("docs/features/big.md", b"x" * 65)     # not on the list, one byte over the cap
        with self.assertRaises(bdb.BundleError) as raised:
            bdb.build(self.root, files=self.files())
        self.assertEqual(str(raised.exception), "docs/features/big.md: larger than 64 bytes")

    def test_link_only_listing_is_sorted_and_deterministic(self):
        self.link_only("docs/goals/*.md", "docs/BIG-MATRIX.md")
        for name in ("docs/goals/G10.md", "docs/goals/g02.md", "docs/goals/G01.md", "docs/BIG-MATRIX.md"):
            self.add(name, name.encode("utf-8"))
        files = self.files()
        text = bdb.build(self.root, files=files)
        self.assertEqual(text, bdb.build(self.root, files=files))
        self.assertEqual(text, bdb.build(self.root, files=files[::-1]))  # the order of the file list does not matter
        listed = [line.split("`")[1] for line in text.splitlines() if line.startswith("- [`")]
        self.assertEqual(listed, ["docs/BIG-MATRIX.md", "docs/goals/G01.md", "docs/goals/g02.md", "docs/goals/G10.md"])
        # Path order without regard to case, as in the other parts; and the part stays last with --with-history.
        for with_history in (False, True):
            parts = bdb.plan(self.root, "DOCUMENTATION.md", with_history, files[::-1])
            self.assertEqual([part.link_only for part, _ in parts], [False] * (len(parts) - 1) + [True])
            self.assertEqual(parts[-1][1], listed)

    def test_cli_list_marks_link_only_pages(self):
        # The command line uses the list as shipped, so these are the real page names.
        self.add("docs/roadmap/universal-100k/D01.md", b"# D01\n")
        self.add("docs/roadmap/UNIVERSAL-10K-P2P-EXPANSION-MATRIX.md", b"# Matrix\n")
        self.add("docs/roadmap/UNIVERSAL-100K-EXPANSION-INDEX.md", b"# Index\n")
        rc, out = self.run_cli("--list")
        self.assertEqual(rc, 0, out)
        lines = out.splitlines()
        self.assertIn("# Goal lists (linked, not included) (2)", lines)
        self.assertIn("  docs/roadmap/universal-100k/D01.md  (link only)", lines)
        self.assertIn("  docs/roadmap/UNIVERSAL-10K-P2P-EXPANSION-MATRIX.md  (link only)", lines)
        # An included page keeps its plain line, the index of the goal lists too.
        self.assertIn("  docs/roadmap/UNIVERSAL-100K-EXPANSION-INDEX.md", lines)
        self.assertIn("  docs/glossary.md", lines)
        self.assertEqual(sum(line.endswith("(link only)") for line in lines), 2)

    def test_cli_real_cap_and_shipped_list(self):
        big = b"- [x] one goal row\n" * 120000  # 2,280,000 bytes: over the real cap of 2 MiB
        self.assertGreater(len(big), bdb.MAX_FILE_BYTES)
        page = "docs/roadmap/universal-100k/D01.md"
        self.add(page, big)
        rc, out = self.run_cli()
        self.assertEqual(rc, 0, out)
        bundle = (self.root / "DOCUMENTATION.md").read_text(encoding="utf-8")
        self.assertIn(f"- [`{page}`]({page}): {len(big)} bytes\n", bundle)
        self.assertNotIn("one goal row", bundle)
        self.assertLess(len(bundle), len(big) // 100)
        rc, out = self.run_cli("--check")
        self.assertEqual(rc, 0, out)
        # The line follows the size on disk, so --check sees a link-only page that changed size.
        self.add(page, big + b"- [x] one more row\n")
        rc, out = self.run_cli("--check")
        self.assertEqual(rc, 1, out)
        # The same bytes in a page that is not on the list are refused as before, in write mode and with --check.
        self.add("docs/features/big.md", big)
        for args in ((), ("--check",)):
            rc, out = self.run_cli(*args)
            self.assertEqual(rc, 2, out)
            self.assertIn("docs/features/big.md: larger than 2097152 bytes", out)

    def test_link_only_page_outside_the_root_is_not_listed(self):
        self.link_only("docs/goals/*.md")
        self.add("docs/goals/G01.md", b"inside\n")
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        secret = Path(outside.name).resolve() / "secret.md"
        secret.write_bytes(b"x" * 4321)
        # A path that climbs out of the root and an absolute path: no line, so no size is taken from that file.
        self.assertIsNone(bdb.link_line(self.root, os.path.relpath(secret, self.root)))
        self.assertIsNone(bdb.link_line(self.root, str(secret)))
        try:
            os.symlink(secret, self.root / "docs" / "goals" / "link.md")
        except OSError:
            self.skipTest("symlinks not available")
        text = bdb.build(self.root, files=self.files())
        # The symbolic link out of the repository is not followed: no line, no size. The page inside is listed.
        self.assertIn("- [`docs/goals/G01.md`](docs/goals/G01.md): 7 bytes\n", text)
        self.assertNotIn("link.md", text)
        self.assertNotIn("4321", text)
        self.assertIn("the last part links to 1 such page instead.", text)
        self.assertIn("(1 pages)\n\n---", text)

    def test_link_only_list_cannot_name_a_page_the_bundle_leaves_out(self):
        # A pattern moves a page from "included" to "linked". It never names a page the bundle would not hold.
        self.link_only("HistoryTest/*.md", "x/node_modules/pkg/*.md", "P2P-AI-Private/*.md", "docs/CHANGELOG.md")
        self.add("P2P-AI-Private/notes.md", b"# private\n")
        text = bdb.build(self.root, files=self.files())
        for absent in ("linked, not included", "Bulk goal lists", "HistoryTest/README.md", "node_modules",
                       "P2P-AI-Private", "CHANGELOG"):
            self.assertNotIn(absent, text)
        # With --with-history the change log is a page of the bundle, and the list then links it.
        size = (self.root / "docs" / "CHANGELOG.md").stat().st_size
        text = bdb.build(self.root, with_history=True, files=self.files())
        self.assertIn(f"- [`docs/CHANGELOG.md`](docs/CHANGELOG.md): {size} bytes\n", text)
        self.assertNotIn("## Changelog", text)
        for absent in ("HistoryTest/README.md", "node_modules", "P2P-AI-Private"):
            self.assertNotIn(absent, text)

    def test_missing_link_only_page_does_not_stop_the_build(self):
        self.link_only("docs/goals/*.md")
        self.add("docs/goals/G01.md", b"here\n")
        files = self.files() + ["docs/goals/G02.md"]  # named, as git names a deleted tracked file, but not on disk
        warnings = []
        text = bdb.build(self.root, files=files, warn=warnings.append)
        self.assertIn("- [`docs/goals/G01.md`](docs/goals/G01.md): 5 bytes\n", text)
        self.assertIn("- [`docs/goals/G02.md`](docs/goals/G02.md): size not available\n", text)
        self.assertEqual(warnings, ["docs/goals/G02.md: FileNotFoundError; listed without its size"])
        self.assertEqual(text, bdb.build(self.root, files=files))  # the same without a function to warn

    def test_cli_link_only_page_that_cannot_be_reached(self):
        folder = self.root / "docs" / "roadmap" / "universal-100k"
        self.add("docs/roadmap/universal-100k/D01.md", b"# D01\n")
        try:
            os.symlink(folder / "gone.txt", folder / "D02.md")  # a link inside the root to a file that is not there
            os.symlink(folder / "D04.md", folder / "D03.md")    # two links that point at each other
            os.symlink(folder / "D03.md", folder / "D04.md")
        except OSError:
            self.skipTest("symlinks not available")
        rc, out = self.run_cli()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("Traceback", out)
        self.assertIn("build-docs-bundle: warning: docs/roadmap/universal-100k/D02.md: FileNotFoundError; "
                      "listed without its size", out)
        self.assertEqual(out.count("build-docs-bundle: warning: "), 3)
        bundle = (self.root / "DOCUMENTATION.md").read_text(encoding="utf-8")
        self.assertIn("- [`docs/roadmap/universal-100k/D01.md`](docs/roadmap/universal-100k/D01.md): 6 bytes\n", bundle)
        for name in ("D02.md", "D03.md", "D04.md"):
            page = f"docs/roadmap/universal-100k/{name}"
            self.assertIn(f"- [`{page}`]({page}): size not available\n", bundle)

    def test_link_only_name_is_percent_encoded(self):
        self.link_only("docs/goals/*.md")
        self.add("docs/goals/a b (1).md", b"12345\n")
        # A name made to end the link and start a heading. It is only named here: Windows cannot hold such a file.
        hostile = "docs/goals/x`](mailto:a@example.org)\n# Injected heading.md"
        warnings = []
        text = bdb.build(self.root, files=self.files() + [hostile], warn=warnings.append)
        self.assertIn("- [`docs/goals/a%20b%20%281%29.md`](docs/goals/a%20b%20%281%29.md): 6 bytes\n", text)
        encoded = "docs/goals/x%60%5D%28mailto%3Aa%40example.org%29%0A%23%20Injected%20heading.md"
        self.assertIn(f"- [`{encoded}`]({encoded}): size not available\n", text)
        self.assertNotIn("](mailto:", text)
        self.assertNotIn("# Injected heading", text)
        # The warning carries the encoded name, so the name cannot add a line to the output either.
        self.assertEqual(warnings, [f"{encoded}: FileNotFoundError; listed without its size"])


class ShippedListTest(unittest.TestCase):
    """The LINK_ONLY list as it is shipped, the cap beside it, and the line-ending rule the listed sizes need."""

    def test_shipped_link_only_list(self):
        # A matched page leaves the bundle, so a change of this list is a reviewed change that also changes this test
        # (docs/commands/build-docs-bundle.md, "Pages that are linked, not included").
        self.assertEqual(bdb.LINK_ONLY, ["docs/roadmap/universal-100k/*.md",
                                         "docs/roadmap/UNIVERSAL-10K-P2P-EXPANSION-MATRIX.md"])
        for page in ("docs/roadmap/universal-100k/D01.md", "docs/roadmap/universal-100k/D12.md",
                     "docs/roadmap/UNIVERSAL-10K-P2P-EXPANSION-MATRIX.md"):
            self.assertTrue(bdb.is_link_only(page), page)
        for page in ("docs/roadmap/UNIVERSAL-100K-EXPANSION-INDEX.md", "docs/roadmap/UNIVERSAL-ROADMAP.md",
                     "docs/roadmap/universal-100k/sub/D01.md", "docs/roadmap/universal-100k/D01.tsv",
                     "docs/roadmap/universal-500k/D01.md", "x/docs/roadmap/universal-100k/D01.md",
                     "docs/README.md", "README.md"):
            self.assertFalse(bdb.is_link_only(page), page)

    def test_cap_is_unchanged(self):
        self.assertEqual(bdb.MAX_FILE_BYTES, 2 * 1024 * 1024)

    def test_link_only_pages_keep_lf_line_endings(self):
        # The listed size is the size on disk. A CRLF checkout (Git for Windows) would list other sizes than Linux
        # and make --check differ between machines, so .gitattributes keeps every LINK_ONLY pattern on LF.
        attributes = SCRIPT.parent.parent / ".gitattributes"
        if not attributes.is_file():
            self.skipTest("no .gitattributes beside the scripts folder")
        rules = [line.split() for line in attributes.read_text(encoding="utf-8").splitlines()
                 if line.strip() and not line.startswith("#")]
        for pattern in bdb.LINK_ONLY:
            self.assertIn([pattern, "text", "eol=lf"], rules, f"add '{pattern} text eol=lf' to .gitattributes")


if __name__ == "__main__":
    unittest.main(verbosity=2)
