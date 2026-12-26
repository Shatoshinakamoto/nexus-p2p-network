#!/usr/bin/env python3
"""Universal roadmap census: one set of totals for every roadmap and to-do document.

Purpose
    Gives this repository the same kind of "universal roadmap with totals" that
    nexus-engine has (docs/roadmap/MASTER-ROADMAP-TOTALS.txt). The index page
    docs/roadmap/UNIVERSAL-ROADMAP.md lists every planning document in a
    "## Sources" table; this script reads those documents and counts their
    task entries, then writes:
      - docs/roadmap/UNIVERSAL-ROADMAP-TOTALS.txt     (the numbers)
      - docs/roadmap/UNIVERSAL-ROADMAP-CHECKLIST.txt  (every counted entry)
    `--check` regenerates in memory and exits 1 if the committed files differ,
    so a stale count is caught by a test or a CI step.

    The same file is used unchanged in P2P-AI, P2P-AI-IDE and the private master repository:
    everything repository-specific lives in the index page, not in this code.

What counts as an entry
    1. Checkbox list items: "[x]" done, "[~]" partial, "[ ]" open, "[-]" deferred.
    2. Rows of Markdown tables whose header has a "Status" or "State" column;
       the status cell is classified by emoji or leading keyword (see classify()).
    Prose is never interpreted as a task. Numbers are source entries, not
    deduplicated engineering work: the totals file says so in plain words.

Inputs / trust boundary
    Only local Markdown files inside the checkout. Document content is data:
    it is never executed, imported or fetched (no network access at all).

Security controls
    - CWE-22 (path traversal): every source path is resolved and must stay under
      the repository root; anything else is reported and skipped.
    - CWE-400 (resource exhaustion): files over MAX_BYTES are skipped and reported.
    - CWE-117 (log/output injection): entry text is stripped of control and
      bidi characters and truncated before it is written to the checklist.
    - Deterministic output (sorted, no timestamps) so --check is reliable
      (NIST SP 800-218 PW.7: verifiable build artefacts).

Dependencies
    Python 3.9+ standard library only (no third-party packages to audit).
"""
from __future__ import annotations

import argparse
import re
import sys
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INDEX = Path("docs/roadmap/UNIVERSAL-ROADMAP.md")
TOTALS = Path("docs/roadmap/UNIVERSAL-ROADMAP-TOTALS.txt")
CHECKLIST = Path("docs/roadmap/UNIVERSAL-ROADMAP-CHECKLIST.txt")
# SECURITY: bound the size of any one source document (CWE-400).
MAX_BYTES = 8 * 1024 * 1024
MAX_TEXT = 160

LINK = re.compile(r"\[[^\]]+\]\(([^)\s#]+)(?:#[^)\s]*)?\)")
CHECK = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+\[([ xX~\-])\]\s+(.*)$")
TABLE_SEP = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?\s*$")
STATE_NAMES = ("done", "partial", "open", "deferred", "unmarked")

DONE_WORDS = ("done", "met", "built", "landed", "merged", "complete", "completed",
              "shipped", "fixed", "implemented", "passed", "pass", "yes", "available", "[impl]")
PARTIAL_WORDS = ("partial", "partly", "in progress", "in-progress", "started", "wip",
                 "prototype", "met-partial", "some", "design", "designed", "[partial]")
OPEN_WORDS = ("open", "planned", "plan", "not started", "todo", "to do", "blocked",
              "missing", "no", "pending", "proposed", "idea", "not built", "next", "[plan]")
DEFERRED_WORDS = ("deferred", "parked", "dropped", "won't", "wont", "later", "held")


@dataclass(frozen=True)
class Entry:
    """One counted roadmap entry.

    Attributes:
        source: repository-relative path of the document (str).
        line: 1-based line number in that document (int).
        kind: "checkbox" or "table".
        state: one of STATE_NAMES.
        category: category given to the source in the index page.
        text: sanitised, truncated entry text.
    """
    source: str
    line: int
    kind: str
    state: str
    category: str
    text: str


def clean(text: str) -> str:
    """Return text safe to write to a one-line report.

    Security: removes control and bidi/format characters (CWE-117, Trojan
    Source CVE-2021-42574 style text) and truncates to MAX_TEXT characters.
    """
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Zl", "Zp"):
            continue  # SECURITY: drop control/format characters (CWE-117).
        out.append(ch)
    s = re.sub(r"\s+", " ", "".join(out)).strip()
    return s if len(s) <= MAX_TEXT else s[: MAX_TEXT - 1] + "…"


def classify(cell: str) -> str:
    """Classify a table status cell into one of STATE_NAMES.

    Emoji win over words because several repos use them as the canonical mark
    (REQUIREMENTS_TRACEABILITY.md uses check mark / yellow / red / white squares).
    """
    c = cell.strip().lower()
    if any(e in c for e in ("✅", "✔", "[x]")):
        return "done"
    if any(e in c for e in ("\U0001F7E1", "\U0001F7E0", "[~]", "◑")):
        return "partial"
    if any(e in c for e in ("❌", "⬜", "\U0001F534", "[ ]")):
        return "open"
    c = re.sub(r"[*_`]", "", c)
    for words, state in ((DEFERRED_WORDS, "deferred"), (PARTIAL_WORDS, "partial"),
                         (DONE_WORDS, "done"), (OPEN_WORDS, "open")):
        for w in words:
            if c == w or c.startswith(w + " ") or c.startswith(w + ",") or c.startswith(w + ";") \
                    or c.startswith(w + ":") or c.startswith(w + "(") or c.startswith(w + "."):
                return state
    # Fallback: the first bold word, e.g. "Workspace sync (L2) **built**".
    m = re.search(r"\*\*([^*]+)\*\*", cell.lower())
    if m and m.group(1).strip() != c:
        return classify(m.group(1))
    return "unmarked"


def split_row(line: str) -> list[str]:
    """Split a Markdown table row into cells, honouring escaped pipes."""
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [c.strip() for c in re.split(r"(?<!\\)\|", s)]


def safe_path(rel: str, base: Path) -> Path | None:
    """Resolve a link relative to base and refuse anything outside ROOT.

    Security: CWE-22 path traversal guard; symlinks are resolved first.
    """
    try:
        p = (base / rel).resolve()
        p.relative_to(ROOT.resolve())
    except (ValueError, OSError):
        return None
    return p


def read_sources(index_text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Return [(path, category)] from the index page's "## Sources" table."""
    sources: list[tuple[str, str]] = []
    problems: list[str] = []
    in_section = False
    for line in index_text.splitlines():
        if line.startswith("## "):
            in_section = line.strip().lower().startswith("## sources")
            continue
        if not in_section or not line.lstrip().startswith("|") or TABLE_SEP.match(line):
            continue
        cells = split_row(line)
        m = LINK.search(cells[0]) if cells else None
        if not m:
            continue
        category = clean(cells[1]) if len(cells) > 1 else "Uncategorised"
        sources.append((m.group(1), category or "Uncategorised"))
    return sources, problems


def scan(path: Path, rel: str, category: str) -> list[Entry]:
    """Extract checkbox and status-table entries from one Markdown document."""
    entries: list[Entry] = []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    status_col: int | None = None
    in_fence = False
    for i, line in enumerate(lines, 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence  # Code blocks are examples, never tasks.
            continue
        if in_fence:
            continue
        m = CHECK.match(line)
        if m:
            mark = m.group(1).lower()
            state = {"x": "done", "~": "partial", " ": "open", "-": "deferred"}[mark]
            entries.append(Entry(rel, i, "checkbox", state, category, clean(m.group(2))))
            continue
        if line.lstrip().startswith("|"):
            nxt = lines[i] if i < len(lines) else ""
            if TABLE_SEP.match(nxt):  # This line is a header row.
                hdr = [h.strip("* ").lower() for h in split_row(line)]
                status_col = next((k for k, h in enumerate(hdr) if h in ("status", "state")), None)
                continue
            if TABLE_SEP.match(line) or status_col is None:
                continue
            cells = split_row(line)
            # HTTP status-code tables ("| ip_literal | 403 | ...") are references, not tasks.
            if status_col < len(cells) and re.fullmatch(r"\d{3}", cells[status_col].strip("` ")):
                continue
            if status_col < len(cells):
                label = " | ".join(c for k, c in enumerate(cells[:3]) if k != status_col)
                entries.append(Entry(rel, i, "table", classify(cells[status_col]), category, clean(label)))
            continue
        status_col = None  # Any non-table line ends the table.
    return entries


def build() -> tuple[str, str, int]:
    """Build (totals_text, checklist_text, problem_count) from the index page."""
    index = ROOT / INDEX
    sources, problems = read_sources(index.read_text(encoding="utf-8"))
    entries: list[Entry] = []
    seen: set[str] = set()
    for link, category in sources:
        p = safe_path(link, index.parent)
        if p is None:
            problems.append(f"refused (outside repository): {clean(link)}")
            continue
        rel = p.relative_to(ROOT.resolve()).as_posix()
        if rel in seen:
            continue
        seen.add(rel)
        if not p.is_file():
            problems.append(f"missing: {rel}")
            continue
        if p.stat().st_size > MAX_BYTES:
            problems.append(f"too large, skipped: {rel}")
            continue
        entries.extend(scan(p, rel, category))

    by_state = Counter(e.state for e in entries)
    by_cat: dict[str, Counter] = defaultdict(Counter)
    by_src: dict[str, Counter] = defaultdict(Counter)
    for e in entries:
        by_cat[e.category][e.state] += 1
        by_src[e.source][e.state] += 1

    def row(c: Counter) -> str:
        total = sum(c.values())
        return f"total={total}; " + "; ".join(f"{s}={c.get(s, 0)}" for s in STATE_NAMES)

    total = len(entries)
    done = by_state.get("done", 0)
    pct = f"{(100.0 * done / total):.1f}" if total else "0.0"
    # The title comes from the index's first heading, not the checkout folder name,
    # so a clone in any folder produces identical output (--check stays stable).
    first = next((ln for ln in index.read_text(encoding="utf-8").splitlines() if ln.startswith("# ")), "# Roadmap")
    title = clean(first[2:]).upper()
    t = [
        f"{title} - NUMERICAL CENSUS",
        f"Index: {INDEX.as_posix()}; generator: scripts/universal_roadmap_inventory.py",
        f"Source documents: {len(seen)}; problems: {len(problems)}",
        "",
        f"ENTRIES_TOTAL = {total}",
        f"DONE = {done}",
        f"PARTIAL = {by_state.get('partial', 0)}",
        f"OPEN = {by_state.get('open', 0)}",
        f"DEFERRED = {by_state.get('deferred', 0)}",
        f"UNMARKED = {by_state.get('unmarked', 0)}",
        f"NOT_DONE = {total - done}",
        f"DONE_PERCENT_OF_ENTRIES = {pct}",
        f"CHECKBOX_ENTRIES = {sum(1 for e in entries if e.kind == 'checkbox')}",
        f"TABLE_STATUS_ROWS = {sum(1 for e in entries if e.kind == 'table')}",
        "",
        "These numbers count source entries, NOT distinct engineering work.",
        "Entries can overlap across documents, be nested, recurring or blocked on hardware.",
        "'Done' is what the document claims; it is not an independent re-verification.",
        "Regenerate with: python3 scripts/universal_roadmap_inventory.py",
        "",
        "BY CATEGORY",
    ]
    t += [f"{cat}: {row(c)}" for cat, c in sorted(by_cat.items())]
    t += ["", "BY SOURCE DOCUMENT"]
    t += [f"{src}: {row(c)}" for src, c in sorted(by_src.items())]
    if problems:
        t += ["", "PROBLEMS"] + sorted(problems)
    ck = [f"{title} CHECKLIST (generated; do not edit by hand)",
          "Format: [state] source:line (kind) text", ""]
    mark = {"done": "[x]", "partial": "[~]", "open": "[ ]", "deferred": "[-]", "unmarked": "[?]"}
    for e in sorted(entries, key=lambda e: (e.source, e.line)):
        ck.append(f"{mark[e.state]} {e.source}:{e.line} ({e.kind}) {e.text}")
    return "\n".join(t) + "\n", "\n".join(ck) + "\n", len(problems)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Exit codes: 0 ok, 1 --check found stale output, 2 bad index."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="compare instead of writing; exit 1 if stale")
    args = ap.parse_args(argv)
    if not (ROOT / INDEX).is_file():
        print(f"error: index not found: {INDEX}", file=sys.stderr)
        return 2
    totals, checklist, problems = build()
    if args.check:
        stale = [p for p, want in ((TOTALS, totals), (CHECKLIST, checklist))
                 if not (ROOT / p).is_file() or (ROOT / p).read_text(encoding="utf-8") != want]
        for p in stale:
            print(f"stale: {p.as_posix()} (run scripts/universal_roadmap_inventory.py)", file=sys.stderr)
        return 1 if stale else 0
    (ROOT / TOTALS).write_text(totals, encoding="utf-8", newline="\n")
    (ROOT / CHECKLIST).write_text(checklist, encoding="utf-8", newline="\n")
    print(totals.split("\n\n")[1])
    if problems:
        print(f"warning: {problems} source problem(s); see the PROBLEMS section", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
