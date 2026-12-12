"""Mode A bring-up test of the ARTEX lab image (ADR-063 increment 5), run from the PC.

Starts a stand-in broker (same contract as internal/node/lab_broker.go; local Ollama or a script) in its
own container, and the lab container sharing nothing but that socket folder.
SECURITY: the lab container is started as compose.lab.yml's offline-lab-artex service: network none,
read-only root, cap-drop ALL plus the same 7 capabilities, no-new-privileges on, container-root inside
rootless Podman's user namespace, same limits. Only the broker container has a network.
P2P_LAB_ARTEX_ALLOW_UNISOLATED is never set. The image is used UNCHANGED: no folder mode, locale or other setting is corrected by this harness.
Nothing here is a full gateway/node run.
Usage: smoke_inc5.py <image> <broker-binary> <model|script:FILE> <wall-seconds> [static|dynamic]. Exit code: p2plab's own.
Dependencies: Python standard library; podman connection p2p-hyperv (rootless).
"""
import io
import subprocess
import sys
import tarfile
import time

image, broker_bin, model, wall = sys.argv[1:5]
mode = sys.argv[5] if len(sys.argv) > 5 else "static"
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
(sleep 20; echo "== CHECK folders"; ls -ld /work /work/artex-pg /work/pgdata; ls -la /work/pgdata/.pwfile 2>&1
 echo "== CHECK pg_hba"; grep -vE "^(#|$)" /work/pgdata/pg_hba.conf
 echo "== CHECK login without a password (root, -w)"; psql -w -h /work/artex-pg -U artex artex -c "select 1" 2>&1
 echo "== CHECK interfaces"; cut -d: -f1 /proc/net/dev | tail -n +3
 echo "== CHECK tcp listeners (hex)"; awk '$4=="0A"{print $2}' /proc/net/tcp) >&2 &
echo "== id: $(id); no_new_privs/caps:"; grep -E "NoNewPrivs|CapEff|CapBnd" /proc/self/status
echo "== uid_map:"; cat /proc/self/uid_map
mkdir -p /work/target
[ "$P2P_LAB_ARTEX_MODE" = dynamic ] && cat > /work/target/app.pl <<'PL'
use strict; use IO::Socket::INET; $| = 1;
my $s = IO::Socket::INET->new(LocalAddr=>'127.0.0.1', LocalPort=>8080, Listen=>5, ReuseAddr=>1) or die "listen: $!";
print "sample app on 127.0.0.1:8080\n";
while (my $c = $s->accept) {
  my $l = <$c> // ''; while (my $h = <$c>) { last if $h =~ /^\r?\n$/ }
  my ($p, $v) = $l =~ m{^GET (/[a-z]*)(?:\?[a-z]+=(\S*))? }; $p //= ''; $v //= ''; $v =~ s/%([0-9a-fA-F]{2})/chr hex $1/ge;
  my $b = "<a href='/hello?name=you'>hello</a> <a href='/file?name=readme.txt'>file</a>";
  if ($p eq '/hello') { $b = "<h1>Hello $v</h1>" }
  if ($p eq '/file') { $b = 'not found'; if (open my $f, '<', "/work/target/$v") { local $/; $b = <$f> } }
  print $c "HTTP/1.0 200 OK\r\nContent-Type: text/html\r\nContent-Length: " . length($b) . "\r\n\r\n$b"; close $c; print "target: $l";
}
PL
[ "$P2P_LAB_ARTEX_MODE" = static ] && cat > /work/target/app.py <<'PY'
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
chmod 755 /work/target; echo "sample file" > /work/target/readme.txt; chmod 644 /work/target/*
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
        "-e", "P2P_LAB_ENGINE=artex", "-e", f"P2P_LAB_ARTEX_MODE={mode}", *(["-e", "P2P_LAB_TARGET_CMD=perl /work/target/app.pl",
         "-e", "P2P_LAB_TARGET_URL=http://127.0.0.1:8080"] if mode == "dynamic" else []),
        "-e", "P2P_LAB_INFER_SOCKET=/run/p2p-lab-infer/infer.sock", "-e", "P2P_LAB_OUT=/work/out",
        "-e", "P2P_LAB_TARGET=smoke", "-e", f"P2P_LAB_MAX_WALL_S={wall}",
        "--entrypoint", "/bin/sh", image, "-c", SCRIPT,
    ], stdout=sys.stdout, stderr=subprocess.STDOUT, timeout=int(wall) + 120).returncode
    print("== broker log\n" + pod("logs", BROKER), flush=True)
finally:
    cleanup()
sys.exit(rc)
