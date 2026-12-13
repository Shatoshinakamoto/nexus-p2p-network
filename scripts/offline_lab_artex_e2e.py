#!/usr/bin/env python3
# offline_lab_artex_e2e.py -- full-path end-to-end check of the ARTEX offline-lab engine (ADR-063):
# upload the "user's own code" to a RUNNING gateway, start an `engine: artex` offline lab through
# POST /v1/labs, and prove the whole container path worked: a lab runner carrying the ARTEX engine
# picked the job up inside a no-network container, the egress canaries passed (the gateway refuses a
# report without a valid runner attestation, which the runner only produces when the canaries pass),
# ARTEX ran, and a signed report archive (findings.json + findings.sarif + redacted report.md) came
# back. This is the gateway -> node -> lab-runner CONTAINER slice that the Go unit tests and the
# native-engine script (offline_lab_e2e.py) do not cover; it needs a real container stack, so it is
# a PC / container-host check, not a cloud one.
#
# Trust boundaries & security (CLAUDE.md):
#   - Standard library only; run with `python3 -I` (no site-packages, no CWD import) so a planted
#     module beside the target cannot be imported (the target dir is untrusted test input).
#   - The target is scripts/testdata/offline-lab-target/app.py: an INTENTIONALLY vulnerable fixture
#     (CWE-89/-78/-798 planted) that is reviewed INSIDE the sealed lab. The planted "secret" is fake.
#   - The admin key is read from --admin-key or $GATEWAY_ADMIN_KEY and is NEVER logged (CWE-532); the
#     captured report is scanned for it and the run aborts if it would be written out.
#   - No TLS verification is ever disabled; the gateway is reached over its own loopback listener.
#   - The authorization statement sent is "own_code" (ADR-063 6.3): we own the fixture.
#
# Exit codes: 0 = full path verified; 1 = a check failed; 2 = setup/usage error.
#
# Usage:
#   python3 -I scripts/offline_lab_artex_e2e.py --gateway http://127.0.0.1:8088 \
#       --admin-key "$GATEWAY_ADMIN_KEY" [--mode static|dynamic] [--wall-s 600] [--out DIR] [--keep]
"""End-to-end check of the ARTEX offline-lab engine against a running container stack (ADR-063)."""
from __future__ import annotations

import argparse
import io
import json
import os
import pathlib
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
TARGET = ROOT / "scripts" / "testdata" / "offline-lab-target" / "app.py"

# Set from --ca-cert: a verifying TLS context for a stack that serves https with its own CA. We NEVER
# disable verification (CLAUDE.md); without a CA, an https URL uses the system trust store.
_TLS_CTX: ssl.SSLContext | None = None


def _req(method: str, url: str, key: str, *, body: bytes | None = None,
         ctype: str | None = None, timeout: float = 30.0) -> tuple[int, bytes, dict]:
    """Make one authenticated HTTP request. Returns (status, body, headers). Never logs the key."""
    req = urllib.request.Request(url, data=body, method=method)
    req.add_header("Authorization", "Bearer " + key)  # SECURITY: key only in the header, never logged
    if ctype:
        req.add_header("Content-Type", ctype)
    # SECURITY: pass the verifying context for https; never a context that skips verification.
    ctx = _TLS_CTX if url.lower().startswith("https") else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:  # noqa: S310 -- fixed loopback URL
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), dict(exc.headers or {})


def _multipart(fields: dict[str, str], filename: str, data: bytes) -> tuple[bytes, str]:
    """Build a minimal multipart/form-data body (stdlib only, no requests)."""
    boundary = "----p2plabe2e" + uuid.uuid4().hex
    buf = io.BytesIO()
    for k, v in fields.items():
        buf.write(f"--{boundary}\r\n".encode())
        buf.write(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode())
        buf.write(v.encode() + b"\r\n")
    buf.write(f"--{boundary}\r\n".encode())
    buf.write(f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'.encode())
    buf.write(b"Content-Type: text/x-python\r\n\r\n")
    buf.write(data + b"\r\n")
    buf.write(f"--{boundary}--\r\n".encode())
    return buf.getvalue(), f"multipart/form-data; boundary={boundary}"


def strip_py_comments(src: bytes) -> bytes:
    """Return src with every comment AND docstring removed, preserving executable code.

    Why: the on-disk fixture carries comments (``# CWE-89 ...``) and docstrings that NAME every planted
    flaw, required by CLAUDE.md for the humans who maintain it. Uploading that as-is would let ARTEX
    read the answers out of the prose, so --strip-comments uploads a copy with the giveaways gone to
    measure what the model finds on its own. SECURITY: this edits only the uploaded COPY, never the
    fixture on disk, and only ever removes comments and standalone string literals — the vulnerable
    code (string-built SQL, shell=True, the hard-coded key) is untouched. It parses with ast and
    re-emits with ast.unparse, which drops comments and lets us delete docstring statements; on any
    syntax error it raises (fail closed), so a malformed strip can never silently upload the original.
    """
    import ast

    tree = ast.parse(src)
    for node in ast.walk(tree):
        # A docstring is the first statement of a module/class/function and is a bare string literal.
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if (body and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)):
                # Replace the docstring with a no-op `pass` only if it would otherwise empty the body;
                # otherwise just drop it, so the code structure and semantics are preserved.
                if len(body) == 1:
                    body[0] = ast.Expr(value=ast.Constant(value=...))  # Ellipsis: valid, says nothing
                else:
                    del body[0]
    ast.fix_missing_locations(tree)
    return ast.unparse(tree).encode("utf-8") + b"\n"


def upload_target(gw: str, key: str, strip_comments: bool = False) -> str:
    """Upload the vulnerable fixture and return its 32-hex file id. Raises on failure.

    When strip_comments is set, the uploaded copy has its comments removed (strip_py_comments) so the
    run shows what ARTEX finds without the answers written in the fixture's comments.
    """
    data = TARGET.read_bytes()
    if strip_comments:
        data = strip_py_comments(data)
    body, ctype = _multipart({"purpose": "chat_input"}, "app.py", data)
    status, raw, _ = _req("POST", gw + "/v1/files", key, body=body, ctype=ctype, timeout=60)
    if status not in (200, 201):  # the gateway returns 201 Created for a new upload
        raise RuntimeError(f"upload failed: HTTP {status}: {raw[:400]!r}")
    fid = (json.loads(raw).get("id") or json.loads(raw).get("file_id") or "")
    if not fid:
        raise RuntimeError(f"upload returned no file id: {raw[:400]!r}")
    return fid


def run_lab(gw: str, key: str, file_id: str, wall_s: int, max_findings: int) -> dict:
    """Start an engine=artex offline lab and return the parsed response. Blocks until the run ends."""
    payload = {
        "engine": "artex",
        "inputs": [{"name": "app.py", "file_id": file_id}],
        "wall_s": wall_s,
        "max_findings": max_findings,
        # SECURITY: ADR-063 6.3 -- we confirm we own the target (the fixture is ours).
        "authorization": {"statement": "own_code", "note": "offline_lab_artex_e2e fixture"},
    }
    body = json.dumps(payload).encode()
    # The lab is synchronous; allow the full budget plus a margin for placement + attestation.
    status, raw, _ = _req("POST", gw + "/v1/labs", key, body=body,
                          ctype="application/json", timeout=wall_s + 180)
    if status != 200:
        raise RuntimeError(f"/v1/labs HTTP {status}: {raw[:600]!r}")
    return json.loads(raw)


def download_artifact(gw: str, key: str, out: dict) -> bytes | None:
    """Fetch the report archive the run produced, if any. Returns the zip bytes or None."""
    ev = out.get("evidence") or {}
    art = ev.get("artifact") or {}
    art_id = art.get("id") or art.get("artifact_id")
    if not art_id:
        return None
    status, raw, _ = _req("GET", gw + f"/v1/artifacts/{art_id}/download", key, timeout=120)
    if status != 200:
        raise RuntimeError(f"artifact download HTTP {status}: {raw[:300]!r}")
    return raw


# Classification of an offline-lab run from its report, so the e2e verdict is honest about WHAT
# happened (CLAUDE.md: never report a false pass). Three outcomes:
#   "complete"  -- ARTEX finished and the target was fully assessed.
#   "partial"   -- ARTEX STARTED and assessed the target but ran out of the time budget; the result is
#                  real but incomplete. Acceptable only with --allow-incomplete.
#   "not_started" -- ARTEX never started / never assessed anything (an infrastructure failure, e.g. the
#                  server would not come up, login failed, or the workspace was unreadable). Always a FAIL.
# The distinction is drawn from the driver's model_note, which states the reason a run is incomplete.
_NOT_STARTED_MARKERS = (
    "did not start",          # cmd/p2plab-artex fail(): "ARTEX run did not start: ..."
    "nothing was assessed",   # driver: login/create/scope failures
    "login failed",
    "produced no report",
)
_PARTIAL_MARKERS = (
    "lab budget",             # "ARTEX task did not finish within the lab budget ..."
    "did not finish",
    "ended without success",  # finished but failed/errored/cancelled, with partial findings
    "only partial",
)


def classify_run(summary: dict) -> str:
    """Return 'complete' | 'partial' | 'not_started' from a report summary (incomplete + model_note)."""
    if not summary.get("incomplete"):
        return "complete"
    note = (summary.get("model_note") or "").lower()
    if any(m in note for m in _NOT_STARTED_MARKERS):
        return "not_started"
    if any(m in note for m in _PARTIAL_MARKERS):
        return "partial"
    # Incomplete for a reason we do not recognise: treat as not_started (fail-closed, CLAUDE.md).
    return "not_started"


def check_report(zip_bytes: bytes) -> tuple[bool, list[str], dict]:
    """Confirm the archive carries the three report files; return (ok, members, summary)."""
    zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    members = zf.namelist()

    def find(suffix: str) -> str | None:
        return next((m for m in members if m.endswith(suffix)), None)

    fj, sarif, rmd = find("findings.json"), find("findings.sarif"), find("report.md")
    ok = bool(fj and sarif and rmd)
    summary: dict = {"members": members}
    if fj:
        rep = json.loads(zf.read(fj))
        summary["engine"] = rep.get("engine")
        summary["incomplete"] = rep.get("incomplete", False)
        summary["findings"] = len(rep.get("findings") or [])
        # The driver's model_note says WHY a run is incomplete; it is how we tell "ARTEX never started"
        # (a hard infrastructure failure) from "ARTEX ran but hit the time budget" (a partial result).
        summary["model_note"] = rep.get("model_note", "")
    if sarif:
        sar = json.loads(zf.read(sarif))
        runs = sar.get("runs") or [{}]
        inv = (runs[0].get("invocations") or [{}])[0]
        summary["executionSuccessful"] = inv.get("executionSuccessful")
    return ok, members, summary


def main() -> int:
    ap = argparse.ArgumentParser(description="ARTEX offline-lab engine full-path e2e (ADR-063).")
    ap.add_argument("--gateway", default=os.environ.get("GATEWAY_URL", "http://127.0.0.1:8088"))
    ap.add_argument("--admin-key", default=os.environ.get("GATEWAY_ADMIN_KEY", ""))
    ap.add_argument("--mode", choices=["static", "dynamic"], default="static",
                    help="informational only; the runner sets the mode via P2P_SANDBOX_LAB_ARTEX_MODE")
    ap.add_argument("--wall-s", type=int, default=600)
    ap.add_argument("--max-findings", type=int, default=50)
    ap.add_argument("--ca-cert", default=os.environ.get("GATEWAY_CA_CERT", ""),
                    help="PEM CA bundle to verify the gateway's https certificate (for a self-signed loopback stack)")
    ap.add_argument("--out", default="", help="folder to write the captured report into (for HistoryTest)")
    ap.add_argument("--strip-comments", action="store_true",
                    help="upload a comment-free copy of the fixture (the on-disk fixture is unchanged) "
                         "so the result shows what ARTEX finds without the planted-flaw comments")
    ap.add_argument("--require-finding", action="store_true",
                    help="also fail unless ARTEX recorded at least one finding (model-dependent)")
    ap.add_argument("--allow-incomplete", action="store_true",
                    help="accept a run where ARTEX STARTED and assessed the target but did not finish "
                         "within the budget (a partial result) as a pass; a run where ARTEX never "
                         "started still fails")
    ap.add_argument("--gate", choices=["findings", "container-path"], default="findings",
                    help="findings (default): require a complete run, or a partial WITH >=1 finding "
                         "(with --allow-incomplete). container-path: pass once ARTEX STARTED and a "
                         "signed report returned over the full gateway->node->lab path, regardless of "
                         "finding count -- verifies the container path only (ARTEX stays experimental; "
                         "model quality is a separate, swappable concern). 'not_started' still fails.")
    args = ap.parse_args()

    key = args.admin_key.strip()
    if not key:
        print("ERROR: no admin key (pass --admin-key or set GATEWAY_ADMIN_KEY)", file=sys.stderr)
        return 2
    if not TARGET.exists():
        print(f"ERROR: target fixture missing: {TARGET}", file=sys.stderr)
        return 2

    gw = args.gateway.rstrip("/")
    if args.ca_cert:
        if not pathlib.Path(args.ca_cert).is_file():
            print(f"ERROR: --ca-cert not found: {args.ca_cert}", file=sys.stderr)
            return 2
        # SECURITY: a verifying context that trusts the given CA; verification stays ON (CLAUDE.md).
        global _TLS_CTX
        _TLS_CTX = ssl.create_default_context(cafile=args.ca_cert)
    print(f"[1/4] gateway {gw}  mode {args.mode}  wall_s {args.wall_s}")

    try:
        fid = upload_target(gw, key, strip_comments=args.strip_comments)
        stripped = " (comments stripped)" if args.strip_comments else ""
        print(f"[2/4] uploaded target app.py{stripped} -> file {fid[:8]}...")
        t0 = time.time()
        out = run_lab(gw, key, fid, args.wall_s, args.max_findings)
        dt = int(time.time() - t0)
    except Exception as exc:  # noqa: BLE001 -- surface any failure as a clear e2e failure
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    ev = out.get("evidence") or {}
    engine = out.get("engine")
    att = out.get("attestation")
    print(f"[3/4] lab finished in {dt}s  engine={engine}  status={ev.get('status')}  "
          f"attestation={'present' if att else 'MISSING'}")

    failures: list[str] = []
    # The gateway returns a report only after verifying the runner's signed attestation, which the
    # runner signs only when the egress canaries passed -> a 200 with an attestation IS the canary
    # proof. We still assert it is present and names this engine.
    if engine != "artex":
        failures.append(f"engine was {engine!r}, expected 'artex'")
    if not att:
        failures.append("no signed attestation (gateway would not return a report without one)")

    zip_bytes = None
    try:
        zip_bytes = download_artifact(gw, key, out)
    except Exception as exc:  # noqa: BLE001
        failures.append(f"artifact download failed: {exc}")

    # The lab's own status is a first signal: a "failed" status must NEVER read as a pass on its own
    # (that was the false-pass bug — the script ignored status entirely). We still look at the report
    # to tell WHY it failed (ARTEX did not start vs. only hit the budget).
    status = str(ev.get("status") or "").lower()

    summary: dict = {}
    outcome = "unknown"
    if zip_bytes:
        # SECURITY: never write a captured report that contains the admin key (CWE-532).
        if key.encode() in zip_bytes:
            print("FAIL: admin key found in report archive -- refusing to capture", file=sys.stderr)
            return 1
        ok, members, summary = check_report(zip_bytes)
        if not ok:
            failures.append(f"report archive missing one of findings.json/findings.sarif/report.md: {members}")
        if args.out:
            od = pathlib.Path(args.out)
            od.mkdir(parents=True, exist_ok=True)
            (od / "report.zip").write_bytes(zip_bytes)
            (od / "response.json").write_text(json.dumps(out, indent=2, sort_keys=True))
            print(f"      captured report + response into {od}")
        outcome = classify_run(summary)
        note = summary.get("model_note") or ""
        # Honest verdict (CLAUDE.md: never a false pass):
        #  - not_started -> always FAIL: ARTEX never assessed the target, so a signed, well-formed but
        #    EMPTY report must not pass just because the files are present and the attestation is valid.
        #  - partial -> the target WAS assessed but the run hit the budget; a real but incomplete result.
        #    Fail by default (not a clean pass); accept only with --allow-incomplete.
        #  - complete -> pass.
        nfind = summary.get("findings", 0)
        if outcome == "not_started":
            # ARTEX never started / assessed nothing: a hard failure under BOTH gates (the container
            # path includes ARTEX coming up and returning a signed report).
            failures.append(f"ARTEX did not start / assessed nothing -- the run is not a pass "
                            f"(lab status={status or 'unknown'}; note: {note!r})")
        elif args.gate == "container-path":
            # Container-path gate: ARTEX started and a signed report returned over the full
            # gateway->node->lab path (engine, attestation and report files were already asserted
            # above). The finding count depends on the model and is out of scope here, so a 'partial' or
            # 'complete' with 0 findings PASSES. This gate is for merging ARTEX as experimental/off by
            # default; it does NOT claim the model found anything.
            pass
        elif outcome == "partial":
            # findings gate: a "partial" is only meaningful if ARTEX actually assessed something -- a
            # budget-hit run with ZERO findings assessed nothing, so it is NOT an acceptable partial even
            # with --allow-incomplete (CWE-754, no false pass). Only a partial WITH findings can be
            # accepted, and only when --allow-incomplete is set.
            if nfind == 0:
                failures.append(f"ARTEX ran but assessed nothing (partial, 0 findings) -- not a pass; "
                                f"the target was not actually reviewed (note: {note!r})")
            elif not args.allow_incomplete:
                failures.append(f"ARTEX found {nfind} finding(s) but did not finish within the budget "
                                f"(partial); re-run with a larger --wall-s, or pass --allow-incomplete "
                                f"to accept a partial with findings (note: {note!r})")
        if args.require_finding and summary.get("findings", 0) == 0:
            failures.append("no findings recorded (model-dependent; --require-finding was set)")
    elif not failures:
        failures.append("the run returned no report artifact")

    # A failed lab status with no report, or that we could not classify as a genuine partial, is a FAIL.
    if status == "failed" and outcome not in ("partial",) and not failures:
        failures.append(f"lab status was 'failed' and the run did not complete (outcome={outcome})")

    print(f"[4/4] outcome={outcome}  report summary: "
          f"{json.dumps({k: v for k, v in summary.items() if k != 'members'})}")
    if failures:
        print("RESULT: FAIL", file=sys.stderr)
        for f in failures:
            print("  - " + f, file=sys.stderr)
        return 1
    kind = "PASS" if outcome == "complete" else "PASS (partial, --allow-incomplete)"
    print(f"RESULT: {kind} -- full gateway->node->lab-artex container path verified "
          f"(canaries passed, signed attestation, report with {summary.get('findings', '?')} finding(s), "
          f"outcome={outcome}, incomplete={summary.get('incomplete')})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
