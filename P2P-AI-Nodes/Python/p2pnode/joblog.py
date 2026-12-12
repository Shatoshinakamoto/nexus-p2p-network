"""Job log lines (NODE-SPEC section 12, request attribution).

Purpose: one log line when a run_inference job is accepted, with the job id and the gateway's request id
(``gateway_request_id``, the ``X-Request-Id`` the client got back), and one line when any job's terminal event is
posted, with the outcome. With them an operator can follow one request from the client through the gateway's access
log to this node. The Python counterpart of the Go node's ``joblog.go``.

Inputs / trust boundaries: values come from a verified (signed) gateway command but are treated as untrusted text.

Security controls:
  - CWE-117 / CWE-113: the request id is kept only when it matches ``^[A-Za-z0-9._:-]{1,64}$``; the job id and error
    code are cleaned of control and format characters and cut (``activity.clean_text``).
  - CWE-532: only ids and outcome codes, never a prompt, answer, file, tool argument, key or token (NIST AU-3).
  - Shared vectors ``spec/vectors.json`` ``job_log`` keep all five nodes on the same rule.

Dependencies: Python standard library only.
"""
import logging
import re
import threading
import time

from . import activity

log = logging.getLogger("p2pnode")
_RID_RE = re.compile(r"[A-Za-z0-9._:-]{1,64}")


def gateway_request_id(v):
    """The ``gateway_request_id`` when it is a string the allow-list accepts, else ``""`` (left out)."""
    if not isinstance(v, str) or not _RID_RE.fullmatch(v):
        return ""
    return v


_CTX = {}  # job id -> (start monotonic, model_digest, stage_id); bounded (CWE-770)
_CTX_LOCK = threading.Lock()
_MAX_CTX = 4096


def accepted(job_id, body):
    """Write the line for an accepted run_inference job (PRC-E-11: with JSON logs it also carries the job fields)."""
    body = body or {}
    rid = gateway_request_id(body.get("gateway_request_id")) or "-"
    f = {"job_id": str(job_id), "gateway_request_id": rid if rid != "-" else "",
         "model_digest": body.get("model_digest"), "stage_id": body.get("stage_id")}
    with _CTX_LOCK:
        if len(_CTX) < _MAX_CTX:
            _CTX[str(job_id)] = (time.monotonic(), f["model_digest"], f["stage_id"])
    log.info("job %s accepted (gateway request %s)", activity.clean_text(str(job_id), 64), rid, extra={"fields": f})


def ended(job_id, event):
    """Write the line for a job's terminal event: ``completed`` or the error code."""
    outcome = "completed"
    if isinstance(event, dict) and event.get("type") == "error":
        err = event.get("error")
        code = activity.clean_text(err.get("code"), 40) if isinstance(err, dict) and isinstance(err.get("code"), str) else ""
        outcome = "error " + (code or "unknown")
    f = {"job_id": str(job_id)}
    with _CTX_LOCK:
        c = _CTX.pop(str(job_id), None)
    if c:
        f.update(duration_ms=int((time.monotonic() - c[0]) * 1000), model_digest=c[1], stage_id=c[2])
    if isinstance(event, dict):
        for k in ("load_duration", "prompt_eval_duration", "eval_duration"):
            if k in event:
                f[k + "_ns"] = event[k]
        f["tokens"] = event.get("tokens")
    log.info("job %s ended: %s", activity.clean_text(str(job_id), 64), outcome, extra={"fields": f})
