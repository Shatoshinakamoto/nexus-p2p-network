#!/usr/bin/env python3
"""Tests for scripts/build_docs_bundle.py (DOCUMENTATION.md, every documentation page in one file). Standard library only.

Covers: the glob rules ("*" stays in one folder, "**/" spans folders), the part order and "each page once", the
history switch, heading demotion outside code fences, link rebasing (relative, same-page anchors, schemes, links in
code spans, links whose text is code), refusal of pages that resolve outside the root (CWE-22, CWE-59), the output path
check, --check, and a deterministic result. Each test builds a small fake repository in a temporary folder.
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

    def test_machine_made_goal_lists_are_left_out(self):
        files = self.files() + ["docs/roadmap/universal-100k/D01.md", "docs/roadmap/UNIVERSAL-10K-X-MATRIX.md",
                                "docs/roadmap/UNIVERSAL-ROADMAP.md"]
        flat = [p for _, pages in bdb.plan(self.root, "DOCUMENTATION.md", False, files) for p in pages]
        self.assertEqual([p for p in flat if "roadmap" in p], ["docs/roadmap/UNIVERSAL-ROADMAP.md"])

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
