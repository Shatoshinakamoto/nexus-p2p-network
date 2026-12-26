#!/usr/bin/env python3
"""Network status report, calculated from a plain-text sheet (OMS-N4).

Purpose: one page per release that says how the network's tests went and, when asked, how many nodes were online. The
numbers live in a sheet (docs/sheets/network-status.nxs) that anyone can read and recalculate; the page is made from it
by `nexus-sheet render` (nexus-engine crates/nexus-sheet), so page and numbers cannot disagree.

Commands:
  sheet   writes the sheet from HistoryTest/INDEX.csv for a closed span of days, plus optionally one saved
          GET /v1/status answer (--status)
  render  runs `nexus-sheet render` on the template and writes the page
  check   checks that the committed sheet is what `sheet` writes now; with --sheet-bin also that the page is current

Inputs / trust boundaries: INDEX.csv holds text written by many runs and /v1/status is a gateway's answer, both treated
as untrusted. Outputs: the sheet, the page. No network, no shell.

Security controls: CWE-94 / CWE-1236 (a cell from outside never becomes a formula or breaks the table, cell()),
CWE-20 / CWE-400 (name pattern, whole numbers in range, size limits), CWE-200 (only cluster names and counts are taken
from the status answer: no node names, addresses or keys), CWE-78 (the renderer is started as an argument list with a
clean environment and a time limit), CWE-367 / CWE-59 (written to a new file, then renamed), NIST SI-10, AU-10.
Dependencies: Python standard library only.
Exit codes: 0 fine, 1 the check found a difference or the renderer refused, 2 bad arguments or unreadable input.

Example: python3 -I scripts/network_status.py sheet --since 2026-12-19 --until 2026-12-25
"""
from __future__ import annotations

import argparse
import csv
import datetime
import io
import json
import os
import re
import subprocess  # nosec B404 - only render() uses it, with a fixed argument list
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INDEX = ROOT / "HistoryTest" / "INDEX.csv"
SHEET = ROOT / "docs" / "sheets" / "network-status.nxs"
TEMPLATE = ROOT / "docs" / "sheets" / "network-status.md.in"
PAGE = ROOT / "docs" / "features" / "network-status-report.md"
VERDICTS = ("pass", "partial", "fail", "invalid")
MAX_INDEX = 32 << 20  # bytes of INDEX.csv
MAX_STATUS = 1 << 20  # bytes of a saved /v1/status answer
MAX_DAYS = 120
TOP_AREAS = 15
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}")


class BadInput(Exception):
    """An input this program refuses. The text is safe to print."""


def cell(text: str) -> str:
    """Text from outside as one sheet cell.

    SECURITY: the allow-list has no "|", "=", "*", quote or line break, so the text cannot start a formula, end the
    cell or add a row (CWE-94, CWE-1236). Anything else becomes the fixed word "other".
    """
    return text if NAME.fullmatch(text) else "other"


def count(value: object, top: int = 10**9) -> int:
    """A whole number from 0 to top, or BadInput. True and 3.5 are refused (CWE-20)."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= top:
        raise BadInput("a count in the status answer is not a whole number in range")
    return value


def day(text: str) -> datetime.date:
    """YYYY-MM-DD as a date (argparse type)."""
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        raise argparse.ArgumentTypeError("use YYYY-MM-DD")
    try:
        return datetime.date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError("no such day") from None


def read(path: Path, limit: int) -> str:
    """A regular file of at most limit bytes as UTF-8 text."""
    if not path.is_file() or path.stat().st_size > limit:
        raise BadInput(f"{path.name} is missing, not a regular file or too large")
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise BadInput(f"{path.name} is not UTF-8 text") from None


def tally(index: str, since: datetime.date, until: datetime.date) -> tuple[list, list]:
    """Rows (label, pass, partial, fail, invalid) per day and per area for the runs from since to until, both included.

    A day without runs gets no row: a pass share of 0 % would read as a bad day.
    """
    days = {since + datetime.timedelta(n): [0] * 4 for n in range((until - since).days + 1)}
    areas: dict[str, list[int]] = {}
    for row in csv.DictReader(io.StringIO(index)):
        try:
            when = datetime.date.fromisoformat((row.get("date_utc") or "")[:10])
        except ValueError:
            continue
        if when not in days or row.get("verdict") not in VERDICTS:
            continue
        at = VERDICTS.index(row["verdict"])
        days[when][at] += 1
        areas.setdefault(cell(row.get("area") or ""), [0] * 4)[at] += 1
    if not areas:
        raise BadInput("no test runs in these days")
    ranked = sorted(areas.items(), key=lambda a: (-sum(a[1]), a[0]))
    rows = [(name, *n) for name, n in ranked[:TOP_AREAS]]
    if ranked[TOP_AREAS:]:
        rows.append((f"{len(ranked) - TOP_AREAS} smaller areas", *(sum(n[i] for _, n in ranked[TOP_AREAS:]) for i in range(4))))
    return [(d.isoformat(), *n) for d, n in days.items() if any(n)], rows


def clusters(status: str | None) -> list[tuple[str, int, int]]:
    """(cluster, nodes, online) from a saved GET /v1/status answer; [] without one.

    SECURITY: only names and counts are read; whatever else the answer holds is dropped here (CWE-200).
    """
    if status is None:
        return []
    try:
        data = json.loads(status)
    except ValueError:
        raise BadInput("the status answer is not JSON") from None
    found = data.get("clusters") if isinstance(data, dict) else None
    if not isinstance(found, list) or len(found) > 64 or not all(isinstance(c, dict) for c in found):
        raise BadInput("the status answer has no list of clusters")
    return [(cell(str(c.get("name"))), count(c.get("nodes_total")), count(c.get("nodes_online"))) for c in found]


def build(index: str, since: datetime.date, until: datetime.date, status: str | None) -> str:
    """The whole sheet as text. The same input always gives the same bytes."""
    days, areas = tally(index, since, until)
    head = "Passed : Number\nPartial : Number\nFailed : Number\nInvalid : Number\nShare : Number %\n"
    rules = "Runs  := Passed + Partial + Failed + Invalid\nShare := round(Passed / Runs, 3)\n"

    def sheet(name: str, first: str, rows: list) -> str:
        table = "".join(f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} | * | * |\n" for r in rows)
        return (f"\nsheet {name}\n\n{first} : Text\n{head}\n| {first} | Passed | Partial | Failed | Invalid | Runs | Share |\n"
                f"|{' --- |' * 7}\n{table}\n{rules}")

    out = (f"// Test runs of the network from {since} to {until}, both days included (OMS-N4).\n"
           "// Written by scripts/network_status.py from HistoryTest/INDEX.csv; do not edit by hand.\n"
           + sheet("Days", "Day", days) + sheet("Areas", "Area", areas))
    found = clusters(status)
    rows = "".join(f"| {n} | {t} | {o} |\n" for n, t, o in found) or "| no answer saved | 0 | 0 |\n"
    return (out + "\n// Nodes per cluster, from one saved GET /v1/status answer.\nsheet Clusters\n\nCluster : Text\nNodes : Number\n"
            f"Online : Number\n\n| Cluster | Nodes | Online |\n| --- | --- | --- |\n{rows}"
            f"\nsheet Span\n\nDay : Text\n\n| Day |\n| --- |\n| {since} |\n| {until} |\n")


def write(path: Path, text: str) -> None:
    """Replaces path in one step (new file, then rename), so a reader never sees half a file (CWE-367)."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".network-status-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        os.chmod(tmp, 0o644)  # nosec B103 - a documentation page, readable like its neighbours
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def render(binary: str, now: datetime.date, page: Path, check: bool) -> int:
    """Runs `nexus-sheet render`. Returns its exit code (0 fine, 1 refused or different).

    SECURITY: the operator names the program; it gets an argument list (no shell, CWE-78), an empty environment and
    60 seconds.
    """
    path = Path(binary)
    if not path.is_absolute() or not path.is_file():
        raise BadInput("--sheet-bin must be the absolute path of the nexus-sheet program")
    argv = [str(path), "render", str(TEMPLATE), "--now", now.isoformat(), "--check" if check else "--out", str(page)]
    try:
        done = subprocess.run(argv, env={}, timeout=60, check=False)  # nosec B603
    except (OSError, subprocess.TimeoutExpired):
        raise BadInput("nexus-sheet could not be run") from None
    return 1 if done.returncode else 0


def span_of(sheet: str) -> tuple[datetime.date, datetime.date]:
    """The two days a sheet was written for, from its first line."""
    m = re.match(r"// Test runs of the network from (\d{4}-\d{2}-\d{2}) to (\d{4}-\d{2}-\d{2}),", sheet)
    if not m:
        raise BadInput("the sheet does not start with its span of days")
    return day(m[1]), day(m[2])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Network status report from a plain-text sheet")
    sub = ap.add_subparsers(dest="command", required=True)
    s = sub.add_parser("sheet", help="write the sheet")
    s.add_argument("--since", type=day, required=True, help="first day (YYYY-MM-DD)")
    s.add_argument("--until", type=day, required=True, help="last day, included; choose a finished day")
    s.add_argument("--status", type=Path, help="a saved GET /v1/status answer")
    s.add_argument("--out", type=Path, default=SHEET, help="sheet to write")
    r = sub.add_parser("render", help="write the page")
    r.add_argument("--sheet-bin", required=True, help="absolute path of nexus-sheet")
    r.add_argument("--now", type=day, required=True, help="the day the page is dated")
    c = sub.add_parser("check", help="is the committed report current?")
    c.add_argument("--sheet-bin", help="also check the page with this nexus-sheet")
    a = ap.parse_args(argv)
    try:
        if a.command == "sheet":
            if not 0 <= (a.until - a.since).days < MAX_DAYS:
                raise BadInput(f"--until must be 0 to {MAX_DAYS - 1} days after --since")
            write(a.out, build(read(INDEX, MAX_INDEX), a.since, a.until, read(a.status, MAX_STATUS) if a.status else None))
            return 0
        if a.command == "render":
            return render(a.sheet_bin, a.now, PAGE, check=False)
        have = read(SHEET, MAX_STATUS)
        since, until = span_of(have)
        fresh = build(read(INDEX, MAX_INDEX), since, until, None)
        # The cluster part comes from an answer that is not kept, so only the test counts are compared.
        cut = "\n// Nodes per cluster"
        if have.split(cut)[0] != fresh.split(cut)[0]:
            print("docs/sheets/network-status.nxs differs from HistoryTest/INDEX.csv: run `sheet` again", file=sys.stderr)
            return 1
        if a.sheet_bin:
            m = re.search(r"Report date: (\d{4}-\d{2}-\d{2})", read(PAGE, MAX_STATUS))
            if not m:
                raise BadInput("the page has no report date")
            return render(a.sheet_bin, day(m[1]), PAGE, check=True)
        return 0
    except BadInput as e:
        print(f"network_status: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
