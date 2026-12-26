#!/usr/bin/env python3
"""Build DOCUMENTATION.md: the documentation pages of the repository in one file, in sections.

Purpose: the project's documentation is spread over a few hundred Markdown pages (docs/, the root guides, and each
project's README and docs). Some readers want it in one file, to read offline, print, search or hand to a model. This
script concatenates the pages in a fixed order, under one heading per part and one per page, with a table of contents.
Every page is copied in except the bulk goal lists named in LINK_ONLY, which the file links to instead.
It is a documentation tool; product code never calls it. Full reference: docs/commands/build-docs-bundle.md.

Usage:
    python3 scripts/build_docs_bundle.py [--root DIR] [--out FILE] [--with-history] [--check] [--list]

    --root DIR       repository root (default: the parent of this script's folder)
    --out FILE       output file inside the root (default: DOCUMENTATION.md)
    --with-history   also include docs/CHANGELOG.md, docs/SECURITY-LOG.md and docs/history/ (about 1.2 MB more)
    --check          do not write; exit 1 when the output file differs from what would be written
    --list           print the pages in bundle order and exit; a page the bundle only links to ends in "(link only)"

How pages are changed on the way in (the source pages are never modified):
    * Headings move down one level (a page's "# Title" becomes "## Title"), so the part headings stay on top.
      Headings inside fenced code blocks are left alone.
    * Relative links are rewritten to be relative to the repository root, so they still work from DOCUMENTATION.md.
      A link to a heading of the same page ("#usage") becomes a link to that heading of the original page
      ("docs/x.md#usage"), because headings repeat across pages and would clash inside one file.
    * Links that start with a scheme ("https:", "mailto:") and links inside code are not touched.

Pages that are linked, not included: a page that matches LINK_ONLY (bulk generated goal lists, thousands of one-line
rows each) is never opened. The last part of the bundle gives each one a line: a link that works from the repository
root and the size of the file in bytes, taken from stat. The size cap is unchanged and still stops every other page.

The output is deterministic: the same pages give the same bytes, with no date or commit inside. That keeps --check
useful and avoids needless changes. The listed sizes are sizes on disk, so .gitattributes keeps the LINK_ONLY pages on
LF line endings: a checkout that wrote them with CRLF would list other sizes.

Inputs and trust boundaries: repository Markdown files only, read as text with a size cap (CWE-400); a LINK_ONLY page
is not read at all. File names come from `git ls-files` (tracked and untracked-but-not-ignored files) or, without git,
from a walk that skips build and dependency folders. Every path is resolved and must stay inside the root before the
file is read or its size is taken, so a symbolic link out of the repository is skipped (CWE-22, CWE-59). The name of a
LINK_ONLY page is percent-encoded before it is written (CWE-116). The output path must be inside the root. git is run
with a fixed argument list, no shell (CWE-78). HistoryTest/ is never included: it is a test record, not documentation.

Exit codes: 0 written (or up to date with --check); 1 out of date with --check; 2 bad usage, a page over the size cap
that is not on LINK_ONLY, or an unreadable file.
Dependencies: Python standard library only (CLAUDE.md section 2).
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess  # nosec B404 - fixed argument list, no shell (see _git_files)
import sys
import urllib.parse
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Callable

MAX_FILE_BYTES = 2 << 20  # SECURITY: per-page cap (CWE-400); the largest page read today is under 1 MiB
OUT_DEFAULT = "DOCUMENTATION.md"

# Pages the bundle links to instead of including: bulk generated goal lists, thousands of one-line rows each. Copied
# in, they would make DOCUMENTATION.md about 40 MB, and every rebuild commits that whole file again.
# A page that matches is never opened. The last part of the bundle gives it one line: a link and the size from stat
# (see link_line). Same glob rules as PARTS: "*" stays inside one folder.
# SECURITY: this list is the only way past MAX_FILE_BYTES, and the cap itself is unchanged: a page over the cap that
# is not matched here is still an error (CWE-400). Keep every pattern narrow, because a matched page is left out of
# the bundle whatever its size. Each entry's reason and date, and how to add one safely (the pattern also goes into
# .gitattributes): docs/commands/build-docs-bundle.md.
LINK_ONLY: list[str] = [
    # 2026-12-22: the twelve generated goal lists D01.md to D12.md, 8,500 rows and about 2.3 MB each, 28 MB together.
    "docs/roadmap/universal-100k/*.md",
    # 2026-12-22: the generated matrix of 10,200 goal rows, 2.3 MB.
    "docs/roadmap/UNIVERSAL-10K-P2P-EXPANSION-MATRIX.md",
]

# Never part of the bundle: test records, dependencies, build output, the bundle itself.
SKIP_DIRS = {".git", "node_modules", "HistoryTest", "target", "build", "build-ci", "dist", ".next", ".venv", "venv",
             "__pycache__", ".dev",
             # The private repository's local mirror (P2P-AI-Private/LOCAL-MIRROR.md): private pages never go into the
             # public bundle (CWE-200). Removed from the tree before the public switch (gate RS-5).
             "P2P-AI-Private"}
HISTORY = ["docs/CHANGELOG.md", "docs/SECURITY-LOG.md", "docs/history/*.md", "docs/history/**/*.md"]


@dataclass
class Part:
    """One part of the bundle: a title, a one-line description and the glob patterns of its pages, in order.

    Within a part, a page named first in `first` comes before the others, which follow in path order.
    `link_only` is True only for LINK_PART: its pages are listed by link and never read.
    """

    title: str
    about: str
    patterns: list[str]
    first: tuple[str, ...] = ()
    link_only: bool = False


PARTS: list[Part] = [
    Part("Start here", "The main README, the setup tutorial and the Docker guide.",
         ["README.md", "tutorial.md", "dockers.md"], ("README.md", "tutorial.md", "dockers.md")),
    Part("Overview, design and security", "The documentation index, glossary, architecture, security model, decisions and plans.",
         ["docs/*.md"], ("docs/README.md", "docs/glossary.md", "docs/architecture.md", "docs/universal-architecture.md",
                         "docs/security-model.md", "docs/SECURITY.md", "docs/DECISIONS.md")),
    Part("Developer API reference", "Every HTTP route of every service.", ["docs/api/*.md"], ("docs/api/README.md",)),
    Part("Tutorials", "The longer step-by-step guides.", ["docs/tutorials/*.md"], ("docs/tutorials/README.md",)),
    Part("Features", "One page per feature: what it is, how it works, how it is secure, how to use it.",
         ["docs/features/*.md"]),
    Part("Commands", "One page per command or script, with every option.", ["docs/commands/*.md"]),
    Part("Configuration", "One page per configuration file, with every key.", ["docs/configuration/*.md"]),
    Part("Supporting files", "Allow-lists, schemas, pinning and other files the project keeps.", ["docs/files/*.md"]),
    Part("Projects", "Each project's README, specification and own docs.",
         ["P2P-AI-Gateways/**/*.md", "P2P-AI-Nodes/**/*.md", "P2P-AI-Clients/**/*.md", "P2P-AI-Web/**/*.md",
          "decentralized/**/*.md", "P2P-AI-Distributed/**/*.md", "protocol/**/*.md"],
         ("P2P-AI-Gateways/README.md", "P2P-AI-Gateways/SPEC.md", "P2P-AI-Nodes/README.md",
          "P2P-AI-Nodes/spec/NODE-SPEC.md", "P2P-AI-Clients/README.md", "P2P-AI-Web/README.md", "decentralized/README.md",
          "P2P-AI-Distributed/README.md", "protocol/README.md")),
    Part("Deployment, scripts and repository guides", "The deploy folder, the scripts, building, deploying and contributing.",
         ["deploy/**/*.md", "scripts/**/*.md", "DEPLOYMENT.md", "BUILD.md", "CONTRIBUTING.md", "STATUS.md",
          "NEXT_TODO.md", "AI_INSTRUCTIONS.md", "CLAUDE.md"],
         ("deploy/README.md", "scripts/README.md", "DEPLOYMENT.md", "BUILD.md", "CONTRIBUTING.md")),
    Part("Policies and test plans", "Project policies, and the plans for tests that run on real machines.",
         ["docs/policies/*.md", "docs/testing/*.md"], ("docs/policies/README.md",)),
    # Catch-all, so a page in a new folder is never dropped silently. It must stay the last part.
    Part("Other pages", "Pages in folders the parts above do not name yet.", ["**/*.md"]),
]
HISTORY_PART = Part("History", "The change log, the security log and the records of removed folders.", HISTORY,
                    ("docs/CHANGELOG.md", "docs/SECURITY-LOG.md", "docs/history/README.md"))
# The part for the LINK_ONLY pages. It is not in PARTS: plan() takes its pages out before any other part can claim
# them (so none is ever read) and puts this part last, after the history part.
LINK_PART = Part("Goal lists (linked, not included)",
                 "Bulk generated goal lists, linked with their sizes because they are too large to copy into this file.",
                 LINK_ONLY, link_only=True)


class BundleError(Exception):
    """A file could not be read or the arguments are wrong; exit 2."""


# ---------------------------------------------------------------- finding pages


def _git_files(root: Path) -> list[str] | None:
    """Markdown files git knows about (tracked, or untracked and not ignored), or None without git."""
    try:
        # SECURITY: fixed argv, no shell, bounded time (CWE-78, CWE-400).
        p = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard",
                            "--", "*.md"], capture_output=True, timeout=60, check=False)  # nosec B603 B607
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0:
        return None
    return sorted({f for f in p.stdout.decode("utf-8", "replace").split("\0") if f})


def _walk_files(root: Path) -> list[str]:
    """Markdown files found by walking the root, skipping SKIP_DIRS. Used when git is not available."""
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if name.endswith(".md"):
                out.append(Path(dirpath, name).relative_to(root).as_posix())
    return sorted(out)


def _skipped(rel: str) -> bool:
    """True for paths under a skipped folder (git may list files there that are not ignored)."""
    return any(part in SKIP_DIRS for part in PurePosixPath(rel).parts[:-1])


_GLOB_CACHE: dict[str, re.Pattern] = {}


def _glob_re(pattern: str) -> re.Pattern:
    """Compile a trusted glob from PARTS: "**/" spans folders (or none), "*" and "?" stay inside one folder."""
    if pattern not in _GLOB_CACHE:
        out, i = [], 0
        while i < len(pattern):
            if pattern.startswith("**/", i):
                out.append("(?:.*/)?")
                i += 3
            elif pattern[i] == "*":
                out.append("[^/]*")
                i += 1
            elif pattern[i] == "?":
                out.append("[^/]")
                i += 1
            else:
                out.append(re.escape(pattern[i]))
                i += 1
        _GLOB_CACHE[pattern] = re.compile("".join(out))
    return _GLOB_CACHE[pattern]


def _match(rel: str, pattern: str) -> bool:
    """Glob match where "*" stays inside one folder and "**/" spans folders."""
    return _glob_re(pattern).fullmatch(rel) is not None


def is_link_only(rel: str) -> bool:
    """True when `rel` (a path relative to the root) matches a LINK_ONLY pattern: the bundle links to that page and
    never reads it."""
    return any(_match(rel, pattern) for pattern in LINK_ONLY)


def plan(root: Path, out: str, with_history: bool, files: list[str] | None = None) -> list[tuple[Part, list[str]]]:
    """Return the parts with their pages, in bundle order. Each page appears once, in the first part that claims it.

    A page on LINK_ONLY is claimed by no ordinary part: all of them go to LINK_PART, which comes last and is left out
    when no page matches. Its pages are in path order, whatever the order of `files`.

    files: the candidate list (tests pass their own); by default from git, else a folder walk.
    """
    if files is None:
        files = _git_files(root)
        if files is None:
            files = _walk_files(root)
    history = {f for f in files if any(_match(f, h) for h in HISTORY)}
    candidates = [f for f in files if not _skipped(f) and f != out and f not in history]
    parts = PARTS + ([HISTORY_PART] if with_history else [])
    pool = candidates + (sorted(history) if with_history else [])
    # SECURITY: taken from the pool, so the rules above hold for link-only pages too. No page under a skipped folder
    # is named, which keeps the private mirror's page names out as well (CWE-200), and a history page is listed only
    # with --with-history.
    linked = sorted({f for f in pool if is_link_only(f)}, key=lambda f: (f.lower(), f))
    claimed: set[str] = set(linked)  # claimed first, so no ordinary part gets a link-only page and none is read
    result = []
    for part in parts:
        pages = [f for f in pool if f not in claimed and any(_match(f, p) for p in part.patterns)]
        order = {name: i for i, name in enumerate(part.first)}
        pages.sort(key=lambda f: (order.get(f, len(order)), f.lower()))
        claimed.update(pages)
        if pages:
            result.append((part, pages))
    if linked:
        result.append((LINK_PART, linked))
    return result


# ---------------------------------------------------------------- rewriting one page

FENCE_RE = re.compile(r"^\s{0,3}(```+|~~~+)")
HEADING_RE = re.compile(r"^(#{1,6})(\s)")
# [text](target) and ![alt](target); target without spaces, optional "title". Reference-style links are left alone.
LINK_RE = re.compile(r"(!?\[[^\]\n]*\]\()([^)\s]+)((?:\s+\"[^\"\n]*\")?\))")
CODE_SPAN_RE = re.compile(r"`[^`\n]*`")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def rebase_link(target: str, page: str) -> str:
    """Rewrite one link target of `page` so it works from the repository root.

    Security: pure string work. A target that climbs above the root is left as it was (it was broken already).
    """
    if not target or SCHEME_RE.match(target) or target.startswith("//") or target.startswith("/"):
        return target
    if target.startswith("#"):
        return page + target
    path, sep, frag = target.partition("#")
    joined = os.path.normpath(os.path.join(os.path.dirname(page), path)).replace(os.sep, "/")
    if joined.startswith(".."):
        return target
    if path.endswith("/") and not joined.endswith("/"):
        joined += "/"
    return joined + sep + frag


def _rewrite_links(line: str, page: str) -> str:
    """Rewrite the links of one line. A link that starts inside a code span is example text and stays as it is;
    a link whose text holds a code span ("[`x`](x.md)") is a real link and is rewritten."""
    spans = [m.span() for m in CODE_SPAN_RE.finditer(line)]

    def repl(x: re.Match) -> str:
        if any(a <= x.start() < b for a, b in spans):
            return x.group(0)
        return x.group(1) + rebase_link(x.group(2), page) + x.group(3)

    return LINK_RE.sub(repl, line)


def transform(text: str, page: str) -> str:
    """Demote headings by one level and rebase links, outside fenced code blocks."""
    lines, fence = [], ""
    for line in text.splitlines():
        m = FENCE_RE.match(line)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence):
                fence = ""
            lines.append(line)
            continue
        if m:
            fence = m.group(1)
            lines.append(line)
            continue
        h = HEADING_RE.match(line)
        if h:
            level = min(len(h.group(1)) + 1, 6)
            line = "#" * level + line[len(h.group(1)):]
        lines.append(_rewrite_links(line, page))
    if fence:
        lines.append(fence)  # close an unclosed fence so it cannot swallow the next page
    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------- building


def _inside_root(root: Path, rel: str) -> Path | None:
    """Resolve the page `rel` under `root`; None when the result is outside the root.

    root: the resolved repository root. rel: a path relative to it. The name comes from git or the folder walk and is
    not trusted: it may hold "..", or name a symbolic link that leads anywhere.
    Returns the resolved absolute path of a page inside the root, else None.

    Security: the one path check for every page, whether the bundle reads it (read_page) or only links to it
    (link_line). The caller must not read the file or take its size when this returns None (CWE-22, CWE-59).
    """
    full = (root / rel).resolve()
    if root != full and root not in full.parents:
        return None  # SECURITY: never follow a link out of the repository (CWE-22, CWE-59)
    return full


def read_page(root: Path, rel: str) -> str | None:
    """Read one page as UTF-8 text with a size cap; None when it resolves outside the root. Raises BundleError."""
    full = _inside_root(root, rel)
    if full is None:
        return None
    try:
        if full.stat().st_size > MAX_FILE_BYTES:
            raise BundleError(f"{rel}: larger than {MAX_FILE_BYTES} bytes")
        return full.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        raise BundleError(f"{rel}: {e.__class__.__name__}") from None


def link_line(root: Path, rel: str, warn: Callable[[str], None] | None = None) -> str | None:
    """Return the line that lists one LINK_ONLY page: a link that works from the repository root, and its size.

    root: the resolved repository root. rel: the page, relative to the root; an untrusted name, as in _inside_root.
    warn: called with one message when the size cannot be taken; None for no message.
    Returns one Markdown list item, or None when the page resolves outside the root: it is then left out of the
    listing, as read_page leaves the text of such a page out.
    Errors: none. A page that is missing or cannot be reached is still listed, with "size not available" in place of
    the size, and `warn` is told. So a problem with a page that is only linked never stops the bundle.

    Security: the page is never opened. Only stat is called, after the same path check as for included pages, so no
    size is taken from a file outside the repository (CWE-22, CWE-59) and memory use does not depend on the size of
    the page (CWE-400). The name is percent-encoded before it is written (CWE-116).
    """
    # SECURITY: only letters, digits, "_.-~/" and "%" are left, so a name cannot end the link or the code span, start
    # other markup or add a line, in the bundle (CWE-116) or in a warning (CWE-117). "surrogateescape" keeps a name
    # that is not UTF-8 (possible in the folder walk) from raising here.
    target = urllib.parse.quote(rel, safe="/", errors="surrogateescape")
    try:
        full = _inside_root(root, rel)
        if full is None:
            return None  # SECURITY: fail closed, no stat and no line for a page that leaves the root (CWE-22, CWE-59)
        size = f"{full.stat().st_size} bytes"  # stat only: the content is never read
    except (OSError, RuntimeError) as e:  # missing, not reachable, or (before Python 3.13) a loop of symbolic links
        size = "size not available"
        if warn is not None:
            warn(f"{target}: {e.__class__.__name__}; listed without its size")
    return f"- [`{target}`]({target}): {size}"


def _anchor(text: str) -> str:
    """GitHub-style heading anchor."""
    t = re.sub(r"[^\w\- ]", "", text.strip().lower())
    return t.replace(" ", "-")


def build(root: Path, out: str = OUT_DEFAULT, with_history: bool = False, files: list[str] | None = None,
          warn: Callable[[str], None] | None = None) -> str:
    """Return the bundle text.

    root, out, with_history, files: as for plan(). warn: called with one message for each LINK_ONLY page whose size
    cannot be taken (see link_line); None for no messages.
    Raises BundleError for an included page that is over MAX_FILE_BYTES or cannot be read.
    """
    parts = plan(root, out, with_history, files)
    # The part for the LINK_ONLY pages, when there is one, is last (see plan). It is taken off here and written after
    # the loop below, so its pages never reach read_page: each gives one line and nothing else.
    links: list[str] = []
    if parts and parts[-1][0].link_only:
        links = [line for line in (link_line(root, page, warn) for page in parts.pop()[1]) if line is not None]
    total = sum(len(p) for _, p in parts)
    count = len(parts) + (1 if links else 0)
    linked_note = ""
    if links:
        linked_note = (" Bulk goal lists are too large to copy in: the last part links to "
                       f"{len(links)} such page{'' if len(links) == 1 else 's'} instead.")
    head = [
        "# P2P-AI documentation, in one file",
        "",
        "<!-- GENERATED FILE: do not edit. Run `python3 scripts/build_docs_bundle.py` to rebuild it. -->",
        "",
        f"This file holds {total} documentation pages of the repository, in {count} parts.{linked_note} It is "
        "generated by `scripts/build_docs_bundle.py` from the pages themselves, which stay the place to edit. Links "
        "point at the original pages. The change log and the security log are left out unless the file is built with "
        "`--with-history`. Test records are in `HistoryTest/`, not here.",
        "",
        "## Contents",
        "",
    ]
    body = []
    for n, (part, pages) in enumerate(parts, 1):
        title = f"Part {n}. {part.title}"
        head.append(f"{n}. [{part.title}](#{_anchor(title)}) - {part.about} ({len(pages)} pages)")
        body += ["", "---", "", f"# {title}", "", part.about, ""]
        body += [f"Pages: {', '.join(f'`{p}`' for p in pages)}", ""]
        for page in pages:
            text = read_page(root, page)
            if text is None:
                continue
            body += ["", f"<!-- source: {page} -->", "", transform(text, page)]
    if links:  # the last part: no page text, one line for each LINK_ONLY page that passed the path check
        title = f"Part {count}. {LINK_PART.title}"
        head.append(f"{count}. [{LINK_PART.title}](#{_anchor(title)}) - {LINK_PART.about} ({len(links)} pages)")
        body += ["", "---", "", f"# {title}", "", LINK_PART.about, ""]
        body += ["These pages are not copied into this file. Which pages are listed here is set by `LINK_ONLY` in "
                 "`scripts/build_docs_bundle.py`.", ""]
        body += links
    return "\n".join(head + body).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point; returns the exit code."""
    ap = argparse.ArgumentParser(description="Build DOCUMENTATION.md from every documentation page.")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--out", default=OUT_DEFAULT)
    ap.add_argument("--with-history", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    out_path = (root / a.out).resolve()
    if root not in out_path.parents:
        print("build-docs-bundle: --out must be inside the repository", file=sys.stderr)  # SECURITY: CWE-22
        return 2
    out_rel = out_path.relative_to(root).as_posix()
    try:
        if a.list:
            for part, pages in plan(root, out_rel, a.with_history):
                print(f"# {part.title} ({len(pages)})")
                mark = "  (link only)" if part.link_only else ""  # a page the bundle links to and does not include
                for p in pages:
                    print(f"  {p}{mark}")
            return 0
        # A LINK_ONLY page whose size cannot be taken is reported here and does not stop the run (see link_line).
        text = build(root, out_rel, a.with_history,
                     warn=lambda message: print(f"build-docs-bundle: warning: {message}", file=sys.stderr))
    except BundleError as e:
        print(f"build-docs-bundle: {e}", file=sys.stderr)
        return 2
    if a.check:
        try:
            current = out_path.read_text(encoding="utf-8")
        except OSError:
            current = ""
        if current != text:
            print(f"{out_rel} is out of date: run python3 scripts/build_docs_bundle.py", file=sys.stderr)
            return 1
        print(f"{out_rel} is up to date")
        return 0
    if out_path.is_symlink():
        print(f"build-docs-bundle: {out_rel} is a symbolic link; refusing to write through it", file=sys.stderr)
        return 2  # SECURITY: CWE-59
    out_path.write_text(text, encoding="utf-8")
    print(f"wrote {out_rel}: {len(text.encode('utf-8'))} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
