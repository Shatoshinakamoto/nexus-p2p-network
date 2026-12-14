"""Mode A bring-up test of the ARTEX lab image (ADR-063 increment 3), run from the PC.

Starts a stand-in broker (same contract as internal/node/lab_broker.go; local Ollama or a script) in its
own container, and the lab container sharing nothing but that socket folder.
SECURITY: the lab container is started as compose.lab.yml's offline-lab-artex service: network none,
read-only root, cap-drop ALL plus the same 7 capabilities, no-new-privileges on, container-root inside
rootless Podman's user namespace, same limits. Only the broker container has a network.
P2P_LAB_ARTEX_ALLOW_UNISOLATED is never set. Nothing here is a full gateway/node run.
Usage: smoke_a.py <image> <broker-binary> <model|script:FILE> <wall-seconds>. Exit code: p2plab's own.
Dependencies: Python standard library; podman connection p2p-hyperv (rootless).
"""
import io
import os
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
echo "== id: $(id); no_new_privs/caps:"; grep -E "NoNewPrivs|CapEff|CapBnd" /proc/self/status
echo "== uid_map:"; cat /proc/self/uid_map
mkdir -p /work/target && cat > /work/target/app.py <<'PY'
import os, sqlite3
from flask import Flask, request
app = Flask(__name__)
@app.get("/user")
def user():
    q = "SELECT * FROM users WHERE name = '" + request.args["name"] + "'"
    return str(sqlite3.connect("app.db").execute(q).fetchall())
@app.get("/ping")
def ping():
    return os.popen("ping -c 1 " + request.args["host"]).read()
PY
# DIAGNOSTIC (SMOKE_TIGHTEN_PG=1): the image's 0775 folder is copied into the tmpfs, so the driver's
# MkdirAll 0700 is a no-op. This makes the folder the 0700 the driver intends. It only tightens access.
[ "${SMOKE_TIGHTEN_PG:-}" = 1 ] && { chmod 0700 /work/artex-pg; echo "== DIAGNOSTIC: /work/artex-pg set to 0700 before p2plab"; }
chmod 755 /work/target; chmod 644 /work/target/app.py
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
        "-ollama", "http://host.containers.internal:11434", "-model", model,
        *(["-script", "/script.json"] if model.startswith("script:") else []))
    # A tar stream sets mode 0755, which a copy from a Windows folder loses.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tar.gettarinfo(broker_bin, "broker")
        info.mode, info.uid, info.gid, info.uname, info.gname = 0o755, 0, 0, "", ""
        with open(broker_bin, "rb") as fh:
            tar.addfile(info, fh)
        if model.startswith("script:"):
            with open(model[7:], "rb") as fh:
                data = fh.read()
            info = tarfile.TarInfo("script.json")
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))
    subprocess.run(["podman", "--connection", "p2p-hyperv", "cp", "-", f"{BROKER}:/"],
                   input=buf.getvalue(), check=True, timeout=120)
    pod("start", BROKER)
    time.sleep(3)
    print(pod("logs", BROKER), flush=True)
    rc = subprocess.run([
        "podman", "--connection", "p2p-hyperv", "run", "--name", LAB, "--network", "none",
        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--user", "0:0", *[f"--cap-add={c}" for c in
            ("SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE", "FOWNER", "SETPCAP", "KILL")],
        "--pids-limit", "1024", "--memory", "4g", "--memory-swap", "4g", "--ulimit", "core=0",
        "--cpus", "2", "--tmpfs", "/work:rw,exec,nosuid,nodev,size=6144m,mode=0755",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=128m,mode=0755",
        "-v", f"{VOL}:/run/p2p-lab-infer:ro,z",
        "-e", "P2P_LAB_ENGINE=artex", "-e", "P2P_LAB_ARTEX_MODE=static",
        "-e", "P2P_LAB_INFER_SOCKET=/run/p2p-lab-infer/infer.sock", "-e", "P2P_LAB_OUT=/work/out",
        "-e", "P2P_LAB_TARGET=smoke", *(["-e", "LANG=C.UTF-8"] if os.environ.get("SMOKE_UTF8") else []), "-e", "SMOKE_TIGHTEN_PG=" + os.environ.get("SMOKE_TIGHTEN_PG", ""), "-e", f"P2P_LAB_MAX_WALL_S={wall}",
        "--entrypoint", "/bin/sh", image, "-c", SCRIPT,
    ], stdout=sys.stdout, stderr=subprocess.STDOUT, timeout=int(wall) + 120).returncode
    print("== broker log\n" + pod("logs", BROKER), flush=True)
finally:
    cleanup()
sys.exit(rc)
