"""Smoke test of the ARTEX lab image's p2plab entry (ADR-063 increment 2), run from the PC.

Starts a smoke-only stand-in broker (same contract as internal/node/lab_broker.go, answered by the
PC's Ollama) in its own container, and the lab container sharing nothing but that socket folder.
SECURITY: the lab container keeps the real seal of deploy/volunteer/compose.lab.yml: network none,
read-only root, every capability dropped, no-new-privileges, UID 10002, limits, tmpfs /work. Only
the broker container has a network. No ARTEX safety option is changed.
Usage: smoke.py <image> <broker-binary> <model> <wall-seconds>. Exit code: p2plab's own.
Dependencies: Python standard library; podman connection p2p-hyperv.
"""
import io
import subprocess
import sys
import tarfile
import time

image, broker_bin, model, wall = sys.argv[1:5]
GO = ("docker.io/library/golang:1.27.4-alpine@sha256:"
      "70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280")
BROKER, LAB, VOL = "artex-smoke-broker", "artex-smoke-lab", "artex-smoke-infer"


def pod(*args, check=True, timeout=120):
    """Run one podman command (argv only, no shell); return its combined output."""
    r = subprocess.run(["podman", "--connection", "p2p-hyperv", *args], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
                       timeout=timeout)
    if check and r.returncode:
        raise SystemExit(f"podman {args[0]} failed: {r.stdout}")
    return r.stdout


def cleanup():
    """Remove only this smoke's own containers and volume."""
    pod("rm", "-f", "-t", "2", LAB, BROKER, check=False)
    pod("volume", "rm", "-f", VOL, check=False)


# Prints the listeners, the report files and the exit code; /work is a tmpfs, so read it in place.
SCRIPT = r"""
(sleep 25; echo "== processes"; for p in /proc/[0-9]*; do tr '\0' ' ' < $p/cmdline 2>/dev/null | cut -c1-120; echo; done | grep -v '^$';
 echo "== tcp listeners (hex addr:port)"; awk '$4=="0A"{print $2}' /proc/net/tcp /proc/net/tcp6; echo "== interfaces"; cut -d: -f1 /proc/net/dev | tail -n +3) >&2 &
/usr/local/bin/p2plab; rc=$?
echo "== p2plab exit code $rc"; ls -la /work /work/out 2>&1
for f in /work/out/*; do [ -f "$f" ] && { echo "== $f"; head -c 20000 "$f"; echo; }; done
exit $rc
"""
cleanup()
try:
    pod("volume", "create", "--opt", "type=tmpfs", "--opt", "device=tmpfs",
        "--opt", "o=size=1m,uid=10001,gid=10001,mode=0750", VOL)
    pod("create", "--name", BROKER, "--user", "10001:10001", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "-v", f"{VOL}:/infer:z", GO, "/broker",
        "-ollama", "http://host.containers.internal:11434", "-model", model)
    # A tar stream sets mode 0755, which a copy from a Windows folder loses.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tar.gettarinfo(broker_bin, "broker")
        info.mode, info.uid, info.gid, info.uname, info.gname = 0o755, 0, 0, "", ""
        with open(broker_bin, "rb") as fh:
            tar.addfile(info, fh)
    subprocess.run(["podman", "--connection", "p2p-hyperv", "cp", "-", f"{BROKER}:/"],
                   input=buf.getvalue(), check=True, timeout=120)
    pod("start", BROKER)
    time.sleep(3)
    print(pod("logs", BROKER), flush=True)
    rc = subprocess.run([
        "podman", "--connection", "p2p-hyperv", "run", "--name", LAB, "--network", "none",
        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--user", "10002:10001", "--pids-limit", "512", "--memory", "2g", "--memory-swap", "2g",
        "--cpus", "2", "--tmpfs", "/work:rw,exec,nosuid,nodev,size=2048m,mode=0777",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777",
        "-v", f"{VOL}:/run/p2p-lab-infer:ro,z",
        "-e", "P2P_LAB_ENGINE=artex", "-e", "P2P_LAB_ARTEX_MODE=static",
        "-e", "P2P_LAB_INFER_SOCKET=/run/p2p-lab-infer/infer.sock", "-e", "P2P_LAB_OUT=/work/out",
        "-e", "P2P_LAB_TARGET=smoke", "-e", f"P2P_LAB_MAX_WALL_S={wall}",
        "--entrypoint", "/bin/sh", image, "-c", SCRIPT,
    ], stdout=sys.stdout, stderr=subprocess.STDOUT, timeout=int(wall) + 120).returncode
    print("== broker log\n" + pod("logs", BROKER), flush=True)
finally:
    cleanup()
sys.exit(rc)
