#!/usr/bin/env bash
# =============================================================================
# File: scripts/real/train_board_e2e.sh
# Purpose: end-to-end check of the training board (rows DST-10b and LTS-6) with the real programs of both repositories
#          and a real model: a Go gateway with GATEWAY_TRAIN_BOARD=on, `p2pai train`, and nexus-engine's nexus-distil and
#          nexus-runtime (lora-provider, lora-accept). Two provider machines offer, both claim one job, the requester's
#          program chooses, the sealed data goes to that one, it trains, the requester measures the adapter on own rows,
#          and the credits move. Then the public distillation ledger goes over the board to a third machine.
# Inputs (environment): GATEWAY_BIN, P2PAI_BIN, NEXUS_BIN_DIR (built nexus-runtime, nexus-distil, nexus-share),
#          TRAIN_MODEL (a GGUF base model), TRAIN_DATA and TRAIN_HELDOUT (JSONL rows). Optional: TRAIN_ROWS (160),
#          TRAIN_ROWS_HELD (24), TRAIN_ROWS_CHECK (24), TRAIN_STEPS (40), TRAIN_LR_NANO (200000), TRAIN_OUT (a folder that
#          receives the public records of the run).
# Security: loopback only; throwaway keys; everything in a mktemp folder that is removed at the end; no key and no data
#          row is printed. Checks CWE-639 (files only for the two parties), CWE-200 and CWE-311 (no readable row on the
#          board, plain data refused), CWE-863 (another account cannot use an offer), CWE-362 (credits are moved, not
#          made), NIST CM-7 (off by default, the provider's switch withdraws its offer), NIST SI-7 (restart).
# Dependencies: bash, python3 (standard library, run with -I).
# =============================================================================
set -euo pipefail
: "${GATEWAY_BIN:?}" "${P2PAI_BIN:?}" "${NEXUS_BIN_DIR:?}" "${TRAIN_MODEL:?}" "${TRAIN_DATA:?}" "${TRAIN_HELDOUT:?}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
W="$(mktemp -d)"
# SECURITY: the folder holds throwaway keys and plain training rows; it never outlives the run.
trap 'rm -rf -- "$W"' EXIT
umask 077
python3 -I -u - "$REPO" "$W" <<'PY'
import hashlib, itertools, json, os, secrets, shutil, socket, subprocess, sys, time, urllib.error, urllib.request
repo, w = sys.argv[1:3]
env = os.environ
num = lambda k, d: int(env.get(k, d))
model = os.path.realpath(env["TRAIN_MODEL"])
gateway, p2pai, engine = (os.path.realpath(env[k]) for k in ("GATEWAY_BIN", "P2PAI_BIN", "NEXUS_BIN_DIR"))
ROWS, HELD, CHECK = num("TRAIN_ROWS", "160"), num("TRAIN_ROWS_HELD", "24"), num("TRAIN_ROWS_CHECK", "24")
START, CAP, PRICE = 1000, 500, 200  # credits: the requester's balance, the most it pays, what both providers ask
seen = []

# --- The gateway ----------------------------------------------------------------------------------------------------
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    node_port = s.getsockname()[1]
url = f"http://127.0.0.1:{port}"
admin = secrets.token_hex(24)
settings = {
    "PATH": env["PATH"], "HOME": w, "GATEWAY_LISTEN": f"127.0.0.1:{port}", "GATEWAY_NODE_LISTEN": f"127.0.0.1:{node_port}",
    "GATEWAY_ADMIN_KEY": admin, "GATEWAY_ENROLL_TOKEN": secrets.token_hex(24), "GATEWAY_SIGNING_KEY": secrets.token_hex(24),
    "GATEWAY_STATE_FILE": f"{w}/state.json", "GATEWAY_ATTACHMENT_DIR": f"{w}/attachments",
    "GATEWAY_WORKSPACE_DIR": f"{w}/workspaces", "GATEWAY_NODE_KEY_FILE": f"{w}/node.key", "GATEWAY_REPUTATION": "on", "GATEWAY_NODE_REQUIRE_APPROVAL": "true",
    "GATEWAY_CREDITS": "on", "GATEWAY_CREDITS_FILE": f"{w}/credits.json",
}
board_on = {"GATEWAY_TRAIN_BOARD": "on", "GATEWAY_TRAIN_BOARD_DIR": f"{w}/board"}
running = None

def call(key, method, path, body=None):
    """One request; returns status and body."""
    req = urllib.request.Request(url + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

def start(more):
    global running
    log = open(f"{w}/gateway.log", "ab")
    running = subprocess.Popen([gateway], env={**settings, **more}, stdout=log, stderr=log)
    for _ in range(100):
        try:
            if call("", "GET", "/health")[0] == 200:
                return
        except OSError:
            pass
        assert running.poll() is None, open(f"{w}/gateway.log").read()[-1500:]
        time.sleep(0.1)
    raise SystemExit("the gateway did not start")

def stop():
    global running
    if running:
        running.terminate()
        running.wait(30)
        running = None

def run(args, ok=(0,), **more):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env={**env, **more})
    seen.append(p.stdout + p.stderr)
    assert p.returncode in ok, (os.path.basename(args[0]), args[1:3], p.returncode, p.stdout[-800:], p.stderr[-800:])
    return p

def tool(prog, *args):
    return json.loads(run([f"{engine}/{prog}", *args]).stdout)

class Person:
    """An API key of the gateway and a folder."""
    def __init__(self, name):
        self.d = f"{w}/{name}"
        os.makedirs(self.d)
        made = json.loads(call(admin, "POST", "/v1/admin/keys", {"name": name})[1])
        self.key, self.id = made["key"], made["id"]
        with open(f"{self.d}/api.key", "w") as f:
            f.write(self.key + "\n")
    def train(self, *args, ok=(0,)):
        return run([p2pai, "train", *args], ok, P2P_AI_URL=url, P2P_AI_KEY_FILE=f"{self.d}/api.key")
    def refused(self, code, *args):
        p = self.train(*args, ok=(1, 2))
        assert code in p.stderr, (code, p.stderr)
    def credits(self):
        c = json.loads(call(self.key, "GET", "/v1/usage")[1]).get("credits") or {}
        return c.get("balance", 0), c.get("pending", 0)

try:
    start({})
    me, stranger = Person("me"), Person("stranger")
    me.refused("not_found", "status")
    print("without its switch the gateway has no board")
    two = [Person("a"), Person("b")]
    stop()
    # The requester's credits: served tokens earn them; here the ledger file is written before the start.
    with open(f"{w}/credits.json", "w") as f:
        json.dump({"version": 1, "records": {me.id: {"months": {}, "pending": [], "balance": START, "earned": START,
                                                     "spent": 0, "voided": 0, "charged": {}}}}, f)
    start(board_on)
    assert me.credits() == (START, 0), me.credits()

    # --- Two providers offer ------------------------------------------------------------------------------------------
    cid = tool("nexus-share", "cid", model)["cid"]
    signer = lambda folder: tool("nexus-distil", "data-key", "--key-dir", folder)["signer"]
    asker = signer(f"{me.d}/keys")
    for p in two:
        says = dict(line.split(" ", 1) for line in p.train("status").stdout.splitlines()[:2])
        p.c = {k: f"{p.d}/{k}" for k in ("inbox", "outbox", "work", "ledger", "keys")}
        p.c |= {"level": "open", "adapter_key": f"{p.d}/keys/adapter.pk8", "max_minutes_per_day": 1440,
                "max_hours_per_job": 3, "require_ac_power": False,
                "models": [{"path": model, "cid": cid, "licence": "apache-2.0"}],
                "board": {"id": says["board"], "account": says["account"], "price": PRICE}}
        os.makedirs(p.c["inbox"])
        p.signer = signer(p.c["keys"])
        def write(p=p, **changes):
            p.c.update(changes)
            with open(f"{p.d}/new.json", "w") as f:
                json.dump(p.c, f)
            os.replace(f"{p.d}/new.json", f"{p.d}/provider.json")
        p.write = write
        p.write()
        p.step = lambda p=p: tool("nexus-runtime", "lora-provider", "--config", f"{p.d}/provider.json")
        p.carry = lambda p=p: p.train("provide", "--inbox", p.c["inbox"], "--outbox", p.c["outbox"], "--once").stdout
        assert p.step()["state"] == "nothing_to_do"
        stranger.refused("other_account", "post", f"{p.c['outbox']}/offer.json")
        assert "offer posted" in p.carry()
    print("two providers signed their offers; another account cannot post one of them")

    # --- One job --------------------------------------------------------------------------------------------------------
    def take(src, n, dst):
        with open(src, encoding="utf-8") as f:
            rows = [json.loads(x) for x in itertools.islice(f, n)]
        assert len(rows) == n, f"{src} has fewer than {n} rows"
        with open(dst, "w", encoding="utf-8") as f:
            f.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
        return rows
    sent = take(env["TRAIN_DATA"], ROWS, f"{me.d}/train.jsonl")
    take(env["TRAIN_HELDOUT"], CHECK, f"{me.d}/mine.jsonl")
    data = open(f"{me.d}/train.jsonl", "rb").read()
    mine = ("--ledger", f"{me.d}/ledger", "--key-dir", f"{me.d}/keys")
    with open(f"{me.d}/spec.json", "w") as f:
        json.dump({
            "base_cid": cid,
            "data": {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data), "rows": ROWS, "class": "public",
                     "heldout_rows": HELD},
            "placement": "open", "providers": [],
            "settings": {"steps": num("TRAIN_STEPS", "40"), "batch": 1, "rank": 8, "alpha_milli": 16000,
                         "lr_nano": num("TRAIN_LR_NANO", "200000"), "max_seq": 512, "seed": 1, "top_k": 0},
            "needs": {"ram_mb": 2048, "vram_mb": 0, "disk_mb": 256, "max_hours": 3},
            "price_cap": CAP, "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400)),
        }, f)
    job = tool("nexus-distil", "job", f"{me.d}/spec.json", *mine)["job_cid"]
    record = f"{me.d}/ledger/{job}.json"
    me.train("post", record)
    assert me.credits() == (START - CAP, 0), me.credits()
    for p in two:
        assert f"job brought {job}" in p.carry()
        s = p.step()
        assert s["state"] == "claimed" and s["job_cid"] == job, s
        assert "claimed" in p.carry()
    offers = lambda: me.train("fetch", job, "--out", f"{me.d}/offers").stdout.split()
    got = tool("nexus-distil", "claims", record, *offers(), *mine)
    assert got["pick"]["others"] == 1 and not got["refused"], got
    rel = tool("nexus-distil", "release", record, *offers(), "--data", f"{me.d}/train.jsonl", "--out", f"{me.d}/{job}.nxl",
               *mine, "--release-yes")
    (p, other) = two if two[0].signer == rel["to"] else two[::-1]
    claim = next(os.path.basename(f) for f in offers() if json.load(open(f"{f}/claim.json"))["sig"]["public_key"] == rel["to"])
    print(f"both claimed the job, the requester's program chose one; {CAP} credits are held")
    me.refused("not a sealed package", "send", claim, f"{me.d}/train.jsonl")
    me.train("send", claim, f"{me.d}/{job}.nxl")
    for who in (stranger, other):
        assert call(who.key, "GET", f"/v1/training/files/{claim}")[0] == 404
    assert call(admin, "GET", f"/v1/training/files/{claim}")[0] == 404
    needles = [json.dumps(r["prompt"], ensure_ascii=False)[1:41] for r in sent]
    def board_text():
        return b"".join(open(os.path.join(d, f), "rb").read() for d, _, fs in os.walk(f"{w}/board") for f in fs)
    held = board_text()
    assert len(held) > len(data) and not any(n.encode() in held for n in needles)
    print("the sealed data is there for the chosen provider only, and no row is readable on the board")

    # --- Training, a restart of the gateway, the verdict ----------------------------------------------------------------
    assert "data arrived" in p.carry()
    t = time.monotonic()
    s = p.step()
    assert s["state"] == "kept", s
    print(f"trained in {(time.monotonic() - t) / 60:.1f} min")
    stop()
    start(board_on)
    assert "result delivered" in p.carry()
    assert other.step()["state"] in ("waiting_for_data", "nothing_to_do")
    back = f"{me.d}/offers/{claim}"
    assert back in offers() and os.path.exists(f"{back}/adapter.nxu") and os.path.exists(f"{back}/adapter.nxr")
    assert call(p.key, "GET", f"/v1/training/files/{claim}")[0] == 404, "sealed data must go when the result is there"
    v = tool("nexus-runtime", "lora-accept", "--job", record, "--from", back, "--model", model, "--data", f"{me.d}/train.jsonl",
             "--heldout", f"{me.d}/mine.jsonl", "--out", f"{me.d}/accepted.nxu", *mine)
    assert v["state"] == "accepted", v
    print(f"after a restart of the gateway: adapter fetched and accepted on {CHECK} own rows, loss "
          f"{v['loss']['before_micro'] / 1e6:.4f} -> {v['loss']['after_micro'] / 1e6:.4f}")
    assert p.credits() == (0, 0)
    verdict = [f for f in os.listdir(f"{me.d}/ledger") if f.endswith(".json")
               and json.load(open(f"{me.d}/ledger/{f}")).get("format") == "nexus-lora-verdict-v1"]
    me.train("post", *(f"{me.d}/ledger/{f}" for f in verdict))
    assert me.credits() == (START - PRICE, 0) and p.credits() == (0, PRICE) and other.credits() == (0, 0)
    print(f"{PRICE} credits went to the provider as pending, the rest went back, nothing was made")
    assert "finished" in p.carry() and not os.path.exists(f"{p.c['outbox']}/{job}")
    # The provider's own switch takes its offer from the board.
    p.write(level="off")
    assert p.step()["state"] == "off"
    assert "offer withdrawn" in p.carry()
    left = stranger.train("list", "--kind", "offer").stdout.splitlines()
    assert len(left) == 1 and other.signer[:16] in left[0], left
    print("switching a provider off takes its offer from the board")

    # --- The public ledger ----------------------------------------------------------------------------------------------
    t = f"{repo}/P2P-AI-Nodes/Go/sharepkg/testdata"
    records = [f"{t}/{f}.json" for f in ("distil-plan", "distil-result", "distil-check")]
    got = tool("nexus-distil", "import", *records, "--ledger", f"{two[0].d}/lessons")
    assert got["new"] == 3, got
    two[0].train("push", "--ledger", f"{two[0].d}/lessons")
    assert "posted 0," in me.train("push", "--ledger", f"{me.d}/ledger").stdout, "LoRA records are not ledger records"
    stranger.train("pull", "--out", f"{stranger.d}/pulled")
    files = [f"{stranger.d}/pulled/{f}" for f in sorted(os.listdir(f"{stranger.d}/pulled"))]
    got = tool("nexus-distil", "import", *files, "--ledger", f"{stranger.d}/ledger")
    assert got["new"] == 3 and not got["refused"] and not got["forks"], got
    print("a third machine fetched the distillation ledger and verified it")

    out = "".join(seen) + open(f"{w}/gateway.log", encoding="utf-8", errors="replace").read()
    assert not any(n in out for n in needles), "a row was printed"
    assert not any(x.key in out for x in (me, stranger, *two)) and admin not in out, "a key was printed"
    assert not any(n.encode() in board_text() for n in needles)
    if env.get("TRAIN_OUT"):
        os.makedirs(env["TRAIN_OUT"], exist_ok=True)
        for f in sorted(os.listdir(f"{me.d}/ledger")):
            if f.endswith(".json"):
                shutil.copy(f"{me.d}/ledger/{f}", env["TRAIN_OUT"])
finally:
    stop()
PY
echo "PASS: train_board_e2e"
