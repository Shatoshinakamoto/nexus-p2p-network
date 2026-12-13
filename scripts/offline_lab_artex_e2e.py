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


def upload_target(gw: str, key: str) -> str:
    """Upload the vulnerable fixture and return its 32-hex file id. Raises on failure."""
    data = TARGET.read_bytes()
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
    ap.add_argument("--require-finding", action="store_true",
                    help="also fail unless ARTEX recorded at least one finding (model-dependent)")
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
        fid = upload_target(gw, key)
        print(f"[2/4] uploaded target app.py -> file {fid[:8]}...")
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

    summary: dict = {}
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
        if args.require_finding and summary.get("findings", 0) == 0:
            failures.append("no findings recorded (model-dependent; --require-finding was set)")
    elif not failures:
        failures.append("the run returned no report artifact")

    print(f"[4/4] report summary: {json.dumps(summary.get('members') and {k: v for k, v in summary.items() if k != 'members'} or summary)}")
    if failures:
        print("RESULT: FAIL", file=sys.stderr)
        for f in failures:
            print("  - " + f, file=sys.stderr)
        return 1
    print("RESULT: PASS -- full gateway->node->lab-artex container path verified "
          f"(canaries passed, signed attestation, report with {summary.get('findings', '?')} finding(s), "
          f"incomplete={summary.get('incomplete')})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
