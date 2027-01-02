#!/usr/bin/env python3
"""licence_mirror_sync_check.py -- CI sync-check that diffs the three licence mirrors
(desktop TypeScript, web TypeScript, CLI Go) against the authoritative in-repo Go
registry (P2P-AI-Gateways/Go/internal/licence/licence.go), plus an optional
cross-repo check against nexus-engine's registry JSON when that repo is checked out
sibling to this one.

Purpose: prevent silent drift between the authoritative Go registry and any consumer
mirror. A new id added to the registry must be added to every mirror; an out-of-date
mirror fails this check, so CI blocks the merge until it is re-synced.

Trust boundary: reads the Go registry (the in-repo source of truth) and the mirror
files; never mutates any file, never accepts user-supplied ids. The optional
nexus-engine JSON check is advisory when the sibling repo is absent.

Security: NIST CM-7 (configuration management) -- the Go registry is the single
source of truth; all consumers must stay in lockstep. CWE-20 (improper input
validation) -- an unrecognised id in a mirror is a finding, not a silent pass.

Usage:
  python3 scripts/licence_mirror_sync_check.py [--json] [--require-nexus]

Exit codes:
  0 -- all mirrors match the Go registry
  1 -- one or more mirrors diverge, or --require-nexus and the nexus JSON is missing
"""
import argparse
import json
import re
import sys
from pathlib import Path

# Number of ids in the registry (17 original + 8 added by LIC-11 on 2026-12-05 + mnpl-0.1 by ADR-056 on 2026-12-08
# + ltx-2-community and ltx-2x-community from nexus-engine LTX-E26, mirrored 2027-01-02).
EXPECTED_IDS = 28

# SECURITY: read the nexus-engine registry JSON (authoritative upstream) -- fail if absent.
def read_nexus_registry(path: Path) -> dict[str, dict[str, str | list[str]]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: dict[str, dict[str, str | list[str]]] = {}
    for lic in data.get("licenses", []):
        out[lic["id"]] = {"spdx": lic.get("spdx", ""), "flags": sorted(lic.get("flags", []))}
    return out

# SECURITY: parse the TypeScript mirror LICENCES array -- each entry is one line
# { id: "...", spdx: "...", flags: [...], plain: "..." }.
def read_ts_mirror(text: str, label: str) -> dict[str, dict[str, str | list[str]]]:
    id_re = re.compile(r'\{\s*id:\s*"([^"]+)",\s*spdx:\s*"([^"]*)",\s*flags:\s*\[([^\]]*)\]', re.S)
    out: dict[str, dict[str, str | list[str]]] = {}
    for m in id_re.finditer(text):
        rid, spdx, flags_txt = m.group(1), m.group(2), m.group(3)
        flags = sorted(f.strip().strip('"') for f in flags_txt.split(",") if f.strip().strip('"'))
        out[rid] = {"spdx": spdx, "flags": flags}
    return out

# SECURITY: parse the Go CLI mirror licenceInfoMirror -- a Go map literal with
# "id": {Spdx: "...", Flags: []string{"a", "b"}, Plain: "..."}.
def read_go_mirror(text: str, label: str) -> dict[str, dict[str, str | list[str]]]:
    start = text.find("var licenceInfoMirror")
    if start < 0:
        return {}
    end = text.find("}\n\n//", start)
    if end < 0:
        end = len(text)
    block = text[start:end]
    # Any registry-shaped id (lower-case letters, digits, '.', '+', '-'; bounded length). A
    # fixed list of ids here would hide newly added ids from the diff, so the id set comes
    # from the file and the diff against the registry decides what is missing or extra.
    id_re = re.compile(
        r'"([a-z0-9][a-z0-9.+\-]{0,63})"\s*:\s*\{\s*Spdx:\s*"([^"]*)",\s*Flags:\s*'
        r'\[\]string\{([^\}]*)\}',
        re.S,
    )
    out: dict[str, dict[str, str | list[str]]] = {}
    for m in id_re.finditer(block):
        rid, spdx, flags = m.group(1), m.group(2), m.group(3)
        out[rid] = {"spdx": spdx, "flags": sorted(f.strip().strip('"') for f in flags.split(",") if f.strip().strip('"'))}
    return out

def diff_one(nexus: dict, mirror: dict, label: str) -> list[str]:
    findings: list[str] = []
    for rid in sorted(set(nexus) - set(mirror)):
        findings.append(f"{label}: missing id {rid!r} (in nexus, not in mirror)")
    for rid in sorted(set(mirror) - set(nexus)):
        findings.append(f"{label}: extra id {rid!r} (in mirror, not in nexus)")
    for rid in sorted(set(nexus) & set(mirror)):
        n, m = nexus[rid], mirror[rid]
        if n["spdx"] != m["spdx"]:
            findings.append(f"{label}: {rid} spdx mismatch: nexus={n['spdx']!r} mirror={m['spdx']!r}")
        if n["flags"] != m["flags"]:
            findings.append(f"{label}: {rid} flags mismatch: nexus={n['flags']} mirror={m['flags']}")
    return findings

# SECURITY: parse the Go authoritative registry (licence.go) -- the in-repo source of truth.
# It is a Go map literal: LicenceApache2: {spdxOf[LicenceApache2], []string{FlagPermissive, ...}, ""}.
# We resolve the spdxOf and flag constant references by reading the const/var blocks above it.
def _brace_block(text: str, anchor: str) -> str:
    """Return the body of a `{...}` block starting at anchor (exclusive of outer braces).

    SECURITY: brace-counting parser (not a greedy/non-greedy regex) so nested braces like
    []string{...} inside a map entry do not truncate the capture (CWE-20: a truncated parse
    would silently drop entries and hide drift)."""
    i = text.find(anchor)
    if i < 0:
        return ""
    i = text.find("{", i)
    if i < 0:
        return ""
    depth = 0
    start = i + 1
    for j in range(i, len(text)):
        c = text[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[start:j]
    return ""


def read_go_registry(text: str) -> dict[str, dict[str, str | list[str]]]:
    # Resolve id constants: LicenceApache2 = "apache-2.0"
    id_consts: dict[str, str] = {}
    for m in re.finditer(r'Licence(\w+)\s*=\s*"([^"]+)"', text):
        id_consts["Licence" + m.group(1)] = m.group(2)
    # Resolve spdxOf map: LicenceApache2: "Apache-2.0",
    spdx: dict[str, str] = {}
    spdx_block = _brace_block(text, "var spdxOf")
    for m in re.finditer(r'(Licence\w+)\s*:\s*"([^"]*)"', spdx_block):
        cid = id_consts.get(m.group(1), m.group(1))
        spdx[cid] = m.group(2)
    # Resolve flag constants: FlagPermissive = "permissive"
    flag_consts: dict[str, str] = {}
    for m in re.finditer(r'(Flag\w+)\s*=\s*"([^"]+)"', text):
        flag_consts[m.group(1)] = m.group(2)
    # Parse registry map entries. Each entry: LicenceApache2: {spdxOf[...], []string{...}, ""},
    reg_block = _brace_block(text, "var registry")
    out: dict[str, dict[str, str | list[str]]] = {}
    # Match entry header then brace-count its body (body contains nested []string{...}).
    for m in re.finditer(r'(Licence\w+)\s*:\s*\{', reg_block):
        cid = id_consts.get(m.group(1), m.group(1))
        # brace-count from this entry's '{'
        k = m.end() - 1  # points at '{'
        depth = 0
        body = ""
        for j in range(k, len(reg_block)):
            c = reg_block[j]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    body = reg_block[k + 1:j]
                    break
        # flags: []string{FlagPermissive, FlagCommercialOK, ...}
        fm = re.search(r'\[\]string\{([^}]*)\}', body)
        flags: list[str] = []
        if fm:
            for tok in fm.group(1).split(","):
                tok = tok.strip()
                if not tok:
                    continue
                flags.append(flag_consts.get(tok, tok.strip('"')))
        out[cid] = {"spdx": spdx.get(cid, ""), "flags": sorted(flags)}
    return out


# --- LIC-8 project-licence fingerprint tables ------------------------------------------------
# The licence-text fingerprints (registry id -> phrases that must all appear) exist in the CLI
# (project_licence.go), the desktop and web panels (licenceDetect.ts / licence-detect.ts) and in
# nexus-engine (crates/nexus-detect/src/licence_detect.rs, optional cross-repo). A drift would make
# the same LICENSE file detect differently per surface, so they are diffed like the registry.
# SECURITY (CWE-1333): every regex below is linear (no nested quantifiers) over trusted repo files.
import re as _re

_FP_ID = {
    "ts": _re.compile(r'id:\s*"([^"]+)"'),
    "go": _re.compile(r'\{\s*"([^"]+)",\s*\[\]string'),
    "rs": _re.compile(r'\(\s*"([^"]+)",\s*&\['),
}
_FP_END = {"ts": "\n];", "go": "\n}\n", "rs": "\n];"}
_STR = _re.compile(r'"((?:[^"\\]|\\.)*)"')


def read_fingerprints(text: str, kind: str, anchor: str) -> dict[str, list[str]]:
    """Parse one fingerprint table (from `anchor` to its closing line) into id -> phrases.

    Each entry is located by its id pattern; its phrases are every string literal between that
    id and the next entry (string-aware, so a phrase such as "flux.1 [dev] ..." is kept whole).
    """
    i = text.find(anchor)
    if i < 0:
        return {}
    end = text.find(_FP_END[kind], i)
    block = text[i: end if end > 0 else i + 8000]
    ids = list(_FP_ID[kind].finditer(block))
    out: dict[str, list[str]] = {}
    for n, m in enumerate(ids):
        stop = ids[n + 1].start() if n + 1 < len(ids) else len(block)
        out[m.group(1)] = _STR.findall(block[m.end(): stop])
    return out


def fingerprint_findings(repo_root: Path) -> tuple[list[str], list[str]]:
    """Diff every fingerprint table against the CLI's. Returns (findings, notes)."""
    tables = [
        ("cli-go", repo_root / "P2P-AI-Clients/Go/cmd/p2pai/project_licence.go", "go", "var licenceFingerprints"),
        ("desktop-ts", repo_root / "P2P-AI-Desktop/app/src/licenceDetect.ts", "ts", "export const LICENCE_FINGERPRINTS"),
        ("web-ts", repo_root / "P2P-AI-Web/TypeScript/src/lib/licence-detect.ts", "ts", "export const LICENCE_FINGERPRINTS"),
    ]
    nexus_rs = repo_root.parent / "nexus-engine/crates/nexus-detect/src/licence_detect.rs"
    notes: list[str] = []
    if nexus_rs.exists():
        tables.append(("nexus-rs", nexus_rs, "rs", "const TEXT_FINGERPRINTS"))
    else:
        notes.append("nexus-engine licence_detect.rs not found (fingerprint cross-repo check skipped)")
    parsed = []
    findings: list[str] = []
    for label, path, kind, anchor in tables:
        if not path.exists():
            findings.append(f"{label}: fingerprint file missing ({path.name})")
            continue
        fp = read_fingerprints(path.read_text(encoding="utf-8"), kind, anchor)
        if len(fp) < 16:
            findings.append(f"{label}: parsed {len(fp)} fingerprints, expected 16")
        parsed.append((label, fp))
    if not parsed:
        return findings, notes
    base_label, base = parsed[0]
    for label, fp in parsed[1:]:
        for k in sorted(set(base) | set(fp)):
            if base.get(k) != fp.get(k):
                findings.append(f"{label}: fingerprint {k} differs from {base_label}")
    return findings, notes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit JSON report (for CI logs)")
    parser.add_argument("--require-nexus", action="store_true",
                        help="fail if the nexus-engine registry JSON is not present (cross-repo check)")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    go_reg_path = repo_root / "P2P-AI-Gateways" / "Go" / "internal" / "licence" / "licence.go"
    if not go_reg_path.exists():
        print("FATAL: Go registry not found at", go_reg_path, file=sys.stderr)
        return 1
    authoritative = read_go_registry(go_reg_path.read_text(encoding="utf-8"))
    # SECURITY: parser sanity guard -- a regex that silently matched fewer rows would make every
    # mirror look "in sync". Raise EXPECTED_IDS together with the registry (17 -> 25 by LIC-11 -> 26 by ADR-056 -> 28 by LTX-E26).
    if len(authoritative) != EXPECTED_IDS:
        print(f"FATAL: Go registry parsed {len(authoritative)} ids, expected {EXPECTED_IDS}", file=sys.stderr)
        return 1

    # Optional cross-repo check against nexus-engine JSON (authoritative upstream).
    nex_path = repo_root.parent / "nexus-engine" / "registry" / "unx-license-flags.json"
    nexus_note = None
    nexus_findings: list[str] = []
    if nex_path.exists():
        nexus = read_nexus_registry(nex_path)
        nexus_findings = diff_one(nexus, authoritative, "go-registry-vs-nexus")
    else:
        nexus_note = f"nexus-engine registry not found at {nex_path} (cross-repo check skipped)"
        if args.require_nexus:
            print("FATAL:", nexus_note, file=sys.stderr)
            return 1

    mirrors: list[tuple[str, dict]] = []
    ts_desktop = repo_root / "P2P-AI-Desktop" / "app" / "src" / "licence.ts"
    ts_web = repo_root / "P2P-AI-Web" / "TypeScript" / "src" / "lib" / "licence.ts"
    go_cli = repo_root / "P2P-AI-Clients" / "Go" / "cmd" / "p2pai" / "main.go"

    for label, path in [
        ("desktop-ts", ts_desktop),
        ("web-ts", ts_web),
        ("cli-go", go_cli),
    ]:
        if not path.exists():
            print(f"FATAL: mirror not found: {label} ({path})", file=sys.stderr)
            return 1
        text = path.read_text(encoding="utf-8")
        if label == "cli-go":
            mirrors.append((label, read_go_mirror(text, label)))
        else:
            mirrors.append((label, read_ts_mirror(text, label)))

    all_findings: list[str] = list(nexus_findings)
    for label, mirror in mirrors:
        all_findings.extend(diff_one(authoritative, mirror, label))
    fp_findings, fp_notes = fingerprint_findings(repo_root)
    all_findings.extend(fp_findings)

    if args.json:
        report = {
            "go_registry": str(go_reg_path),
            "authoritative_ids": len(authoritative),
            "nexus_registry": str(nex_path) if nex_path.exists() else None,
            "nexus_note": nexus_note,
            "mirrors": [
                {"label": lbl, "ids": len(m)} for lbl, m in mirrors
            ],
            "fingerprint_notes": fp_notes,
            "findings": all_findings,
            "ok": not all_findings,
        }
        print(json.dumps(report, indent=2))
    else:
        if nexus_note:
            print("NOTE:", nexus_note)
        if all_findings:
            print(f"licence_mirror_sync_check: {len(all_findings)} finding(s)")
            for f in all_findings:
                print("  -", f)
            sys.exit(1)
        print(f"licence_mirror_sync_check: OK -- {len(authoritative)} ids match across {len(mirrors)} mirror(s)")
    return 0 if not all_findings else 1


if __name__ == "__main__":
    sys.exit(main())
