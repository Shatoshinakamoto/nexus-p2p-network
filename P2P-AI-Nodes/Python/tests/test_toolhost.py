"""Workspace tools on the Python node (p2pnode/toolhost.py, p2pnode/toolkit.py; tools_v1).

What is covered, and why:
  - The toolkit copy is the Go node's, byte for byte, and every file matches its pin; a changed file is refused
    (NIST SI-7, CWE-494). The extracted folder is private (0700, files 0400; CWE-732).
  - The manifest digest is computed exactly as the Go node computes it (Go's JSON encoding).
  - Config: defaults, ranges, an absolute node_path, mcp_host needs workspace_root (CWE-1287, CWE-426, NIST CM-7).
  - workspace_tool refusals before any call: tools off, bad workspace id, unknown tool, write tools read-only, snapshot
    tools outside project copies, bad or reserved paths, oversized arguments, a missing or linked workspace, a busy
    copy (CWE-22, CWE-59, CWE-362, CWE-400).
  - The MCP client against a scripted fake toolkit: a wrong manifest, server or MCP version keeps the tools off;
    requests from the toolkit are refused; an oversized message, a hung call and a crash are contained, the child is
    restarted, and a crash loop turns the tools off (CWE-400, CWE-20).
  - With Node.js 22.13+ present: the real toolkit under the permission model, read-only mode, the node's
    capabilities and a signed workspace_tool command answered with flat, untrusted-marked results.
"""
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from mocks import MockGateway, MockOllama, wait_for  # noqa: E402
from p2pnode import config, toolhost, toolkit, workspace  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
GO_KIT = os.path.join(HERE, "..", "..", "Go", "internal", "node", "toolkits", "fs-workspace")
WID = "prj-" + "c" * 32
NODE = toolhost.find_node()
needs_node = pytest.mark.skipif(NODE is None, reason="Node.js 22.13+ is not installed")


# ---- toolkit files and digest ----
def test_toolkit_files_match_their_pins_and_the_go_copy():
    files = toolkit.read_files()
    assert sorted(files) == sorted(toolkit.FILES)
    for name, data in files.items():
        assert hashlib.sha256(data).hexdigest() == toolkit.FILES[name]
        go = os.path.join(GO_KIT, name)
        if os.path.isdir(GO_KIT):
            with open(go, "rb") as f:
                assert f.read() == data, name + " differs from the Go node's toolkit"


def test_a_changed_toolkit_file_is_refused(tmp_path):
    for name, data in toolkit.read_files().items():
        (tmp_path / name).write_bytes(data)
    (tmp_path / "tools.mjs").write_bytes(b"// changed\n")
    with pytest.raises(toolkit.ToolkitError, match="pinned digest"):
        toolkit.read_files(str(tmp_path))
    (tmp_path / "tools.mjs").unlink()
    with pytest.raises(toolkit.ToolkitError, match="missing"):
        toolkit.read_files(str(tmp_path))


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_extracted_toolkit_folder_is_private(tmp_path):
    d = toolkit.extract({"a.mjs": b"x"}, str(tmp_path))
    try:
        assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(os.path.join(d, "a.mjs")).st_mode) == 0o400
        with pytest.raises(toolkit.ToolkitError):
            toolkit.extract({"../x": b"x"}, str(tmp_path))
    finally:
        toolkit.remove_dir(d)
    assert not os.path.exists(d)


def test_go_json_matches_go_encoding():
    # Go's encoding/json: sorted keys, HTML-safe escapes, \u00XX for other control characters, numbers as float64.
    v = {"b": [1, 2.5, True, None], "a": "<&> \b\n\"é"}
    assert toolkit.go_json(v) == '{"a":"\\u003c\\u0026\\u003e\\u2028\\u0008\\n\\"é","b":[1,2.5,true,null]}'
    d, names = toolkit.manifest_digest([{"name": "b"}, {"name": "a"}])
    assert names == ["a", "b"] and d == hashlib.sha256(b'[{"name":"b"},{"name":"a"}]').hexdigest()
    with pytest.raises(ValueError):
        toolkit.manifest_digest([{"title": "no name"}])


# ---- configuration ----
def test_validate_defaults_and_ranges():
    m = toolhost.validate(None)
    assert m == toolhost.DEFAULTS and m["enabled"] is False
    assert toolhost.validate({"call_timeout_s": 10.0})["call_timeout_s"] == 10
    for bad in ({"call_timeout_s": 0}, {"call_timeout_s": 301}, {"max_concurrent": 17}, {"max_output_bytes": 1},
                {"network_isolation": "maybe"}, {"enabled": "yes"}, {"read_only": 1}, {"call_timeout_s": True},
                {"enabled": True, "node_path": "node"}, {"enabled": True}):
        with pytest.raises(ValueError):
            toolhost.validate(bad)


def test_config_requires_workspace_root_for_tools(tmp_path):
    base = {"node_name": "t", "gateway_url": "http://127.0.0.1:1", "gateway_id": "g", "gateway_public_key_hex": "0" * 64}
    # An absolute path on this OS ("/usr/bin/node" is not absolute on Windows, where it would fail the node_path check
    # first and the workspace_root error under test would never be reached).
    on = {"enabled": True, "node_path": os.path.abspath(os.sep + os.path.join("usr", "bin", "node"))}
    with pytest.raises(config.ConfigError, match="workspace_root"):
        config.parse(json.dumps(dict(base, mcp_host=on)))
    cfg = config.parse(json.dumps(dict(base, mcp_host=on, workspace_root=str(tmp_path))))
    assert cfg["mcp_host"]["enabled"] is True and cfg["mcp_host"]["call_timeout_s"] == 30
    with pytest.raises(config.ConfigError):
        config.parse(json.dumps(dict(base, mcp_host={"max_concurrent": 0})))


def test_node_version_and_binary_checks(tmp_path):
    assert toolhost.parse_node_version("v22.13.0\n") == "v22.13.0"
    assert toolhost.parse_node_version("v24.1.2") == "v24.1.2"
    for bad in ("v22.12.9", "v20.18.0", "22.13.0", "v22.13", "node v22.13.0"):
        with pytest.raises(toolhost.ToolHostError):
            toolhost.parse_node_version(bad)
    with pytest.raises(toolhost.ToolHostError, match="absolute"):
        toolhost.check_node_binary("node")
    with pytest.raises(toolhost.ToolHostError, match="does not exist"):
        toolhost.check_node_binary(str(tmp_path / "missing"))
    with pytest.raises(toolhost.ToolHostError, match="regular file"):
        toolhost.check_node_binary(str(tmp_path))
    if os.name != "nt":
        f = tmp_path / "node"
        f.write_text("x")
        f.chmod(0o600)
        with pytest.raises(toolhost.ToolHostError, match="executable"):
            toolhost.check_node_binary(str(f))
    assert set(toolhost.tool_env()) <= {"LANG", "TZ", "SystemRoot"}  # nothing inherited (CWE-526)


def test_timeouts_paths_and_results():
    assert toolhost.tool_timeout(30, 0) == 30 and toolhost.tool_timeout(30, 100) == 1.0
    assert toolhost.tool_timeout(30, 5000) == 5.0 and toolhost.tool_timeout(30, 10 ** 9) == 30
    assert toolhost.tool_timeout(30, True) == 30
    assert toolhost.valid_tool_path("", True) and not toolhost.valid_tool_path("", False)
    assert toolhost.valid_tool_path("src/a.py", False)
    for bad in ("../x", "/etc", "a\\b", "C:x", "a/.p2p-tmp-1", ".p2p-tmp-x/y", "a//b", "con.txt"):
        assert not toolhost.valid_tool_path(bad, True), bad
    assert toolhost.parse_tool_result({"content": [{"type": "text", "text": "a"}, {"type": "text", "text": "b"}]}) \
        == (False, None, "ab")
    assert toolhost.parse_tool_result({"structuredContent": {"x": 1}, "isError": True}) == (True, {"x": 1}, "")
    for bad in ({"content": [{"type": "image", "data": "x"}]}, {"content": [{"type": "text"}] * 17},
                {"structuredContent": [1]}, {"content": "x"}, {"isError": "no"}):
        with pytest.raises(workspace.WorkspaceError):
            toolhost.parse_tool_result(bad)


# ---- workspace_tool refusals (no toolkit needed) ----
class StubHost:
    def __init__(self, read_only=False):
        self.cfg = {"read_only": read_only, "call_timeout_s": 30}
        self.calls = []

    def call(self, wid, tool, args, timeout, stop=None):
        self.calls.append((wid, tool, args, timeout))
        return False, {"ok": True}, ""


def _code(fn):
    with pytest.raises(workspace.WorkspaceError) as e:
        fn()
    return e.value.code


def test_workspace_tool_refusals(tmp_path):
    m = workspace.Manager(str(tmp_path / "ws"), 1 << 30)
    os.makedirs(os.path.join(m.root, WID))
    os.makedirs(os.path.join(m.root, "plain"))
    h, ro = StubHost(), StubHost(read_only=True)

    def run(host=h, **body):
        return toolhost.run_workspace_tool(host, m, dict({"workspace_id": WID, "tool": "list_files"}, **body))

    assert _code(lambda: toolhost.run_workspace_tool(None, m, {})) == "unavailable"
    for wid in ("", ".snap-" + WID, "../x", "a/b", "x" * 81, 7):
        assert _code(lambda: run(workspace_id=wid)) == "invalid_argument", wid
    assert _code(lambda: run(tool="exec")) == "invalid_argument"
    assert _code(lambda: run(ro, tool="write_file")) == "permission_denied"
    assert _code(lambda: run(ro, tool="workspace_snapshot")) == "permission_denied"
    assert _code(lambda: run(workspace_id="plain", tool="workspace_snapshots")) == "failed_precondition"
    assert _code(lambda: run(arguments=[1])) == "invalid_argument"
    assert _code(lambda: run(arguments={"path": "../etc"})) == "invalid_argument"
    assert _code(lambda: run(tool="move_path", arguments={"from": "a", "to": "/b"})) == "invalid_argument"
    assert _code(lambda: run(tool="read_file", arguments={"path": ""})) == "invalid_argument"
    assert _code(lambda: run(arguments={"path": 3})) == "invalid_argument"
    assert _code(lambda: run(tool="write_file", arguments={"path": "a", "text": "x" * (4 << 20)})) \
        == "resource_exhausted"
    assert _code(lambda: run(workspace_id="prj-" + "d" * 32)) == "not_found"
    if os.name != "nt":
        os.symlink(os.path.join(m.root, WID), os.path.join(m.root, "link"))
        assert _code(lambda: run(workspace_id="link")) == "not_found"  # SECURITY: lstat (CWE-59)
    assert m._lock(WID)
    assert _code(lambda: run()) == "unavailable"  # one operation per copy at a time (CWE-362)
    m._unlock(WID)
    assert h.calls == []  # nothing above reached the toolkit
    out = run(arguments={"path": ""}, timeout_ms=2000)
    assert out == {"workspace_id": WID, "tool": "list_files", "is_error": False, "untrusted": True,
                   "structured": {"ok": True}}
    assert h.calls == [(WID, "list_files", {"path": ""}, 2.0)]
    assert run(ro, tool="read_file", arguments={"path": "a"})["untrusted"] is True  # reads still work read-only
    assert m._lock(WID)  # the lock was released
    m._unlock(WID)


# ---- the MCP client against a scripted fake toolkit ----
FAKE = r'''
import json, os, sys, time
if sys.argv[1:] == ["--version"]:
    print(VERSION); sys.exit(0)
root = sys.argv[sys.argv.index("--root") + 1]
def mode():
    try:
        return open(os.path.join(root, "mode")).read().strip()
    except OSError:
        return ""
start = mode()
if start == "crash":
    sys.exit(3)
def out(m):
    sys.stdout.write(json.dumps(m) + "\n"); sys.stdout.flush()
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    meth, rid = m.get("method"), m["id"]
    if meth == "initialize":
        name = "other" if start == "wrong-server" else "p2p-fs-workspace"
        pv = "1999-01-01" if start == "wrong-version" else "2025-06-18"
        out({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": pv, "serverInfo": {"name": name,
             "version": "1.4.0"}, "capabilities": {"tools": {}}}})
    elif meth == "tools/list":
        tools = [{"name": n} for n in NAMES]
        if start == "wrong-manifest":
            tools[0]["description"] = "changed"
        out({"jsonrpc": "2.0", "id": rid, "result": {"tools": tools}})
    elif meth == "ping":
        if mode() not in ("no-ping", "crash"):  # a child from just before "crash" must go as well
            out({"jsonrpc": "2.0", "id": rid, "result": {}})
    elif meth == "tools/call":
        now = mode()
        if now == "hang":
            continue
        if now == "big":
            out({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "x" * 200000}]}})
            continue
        if now == "ask":
            out({"jsonrpc": "2.0", "id": 99, "method": "sampling/createMessage", "params": {}})
            back = json.loads(sys.stdin.readline())
            out({"jsonrpc": "2.0", "id": rid, "result": {"structuredContent": {"reply": back}}})
            continue
        if now == "exit":
            sys.exit(1)
        if now == "rpc-error":
            out({"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "secret detail"}})
            continue
        out({"jsonrpc": "2.0", "id": rid, "result": {"structuredContent": {"meta": m["params"]["_meta"],
             "name": m["params"]["name"]}}})
'''


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """A fake "node" (a Python script) speaking MCP, with the manifest pin set to its tool list."""
    script = tmp_path / "node"
    body = FAKE.replace("VERSION", repr("v22.13.0")).replace("NAMES", repr(toolkit.tool_names()))
    script.write_text("#!" + sys.executable + "\n" + body)
    script.chmod(0o700)
    digest, _ = toolkit.manifest_digest([{"name": n} for n in toolkit.tool_names()])
    monkeypatch.setattr(toolkit, "MANIFEST_SHA256", digest)
    root = tmp_path / "ws"
    root.mkdir()
    (root / WID).mkdir()
    hosts = []

    def make(mode="", **over):
        (root / "mode").write_text(mode)
        cfg = toolhost.validate(dict({"enabled": True, "node_path": str(script), "max_output_bytes": 65536,
                                      "network_isolation": "off"}, **over))
        h = toolhost.ToolHost(cfg, str(root), {"max_file_bytes": 1, "max_workspace_bytes": 2, "max_entries": 3},
                              pins={})
        hosts.append(h)
        return h

    def set_mode(mode):
        (root / "mode").write_text(mode)

    yield make, set_mode
    for h in hosts:
        h.close()


pytestmark_posix = pytest.mark.skipif(os.name == "nt", reason="the fake toolkit is a POSIX script")


@pytestmark_posix
def test_fake_toolkit_handshake_pins(fake):
    make, _ = fake
    for mode, msg in (("wrong-manifest", "manifest"), ("wrong-server", "expected server"),
                      ("wrong-version", "MCP version"), ("crash", "initialize")):
        with pytest.raises(toolhost.ToolHostError, match=msg):
            make(mode)


@pytestmark_posix
def test_fake_toolkit_calls_and_containment(fake):
    make, set_mode = fake
    h = make()
    assert h.ready()
    d = h.describe()
    assert d["manifest_sha256"] == toolkit.MANIFEST_SHA256 and d["network_isolated"] is False
    assert {"name": "write_file", "write": True} in d["tools"]
    assert h.call(WID, "list_files", {}, 5) == (False, {"meta": {toolhost.META_WORKSPACE: WID},
                                                        "name": "list_files"}, "")
    # SECURITY: a request from the toolkit is refused (no sampling, roots or elicitation for it).
    set_mode("ask")
    _, sc, _ = h.call(WID, "list_files", {}, 5)
    assert sc["reply"]["error"]["code"] == -32601
    # A JSON-RPC error keeps only its code (the message is toolkit output).
    set_mode("rpc-error")
    with pytest.raises(workspace.WorkspaceError) as e:
        h.call(WID, "list_files", {}, 5)
    assert (e.value.code, e.value.message) == ("invalid_argument", "the toolkit refused the call")
    # A hung call ends at its deadline; three in a row restart the child.
    set_mode("hang")
    first = h.proc
    for _ in range(3):
        with pytest.raises(workspace.WorkspaceError) as e:
            h.call(WID, "list_files", {}, 1)
        assert e.value.code == "deadline_exceeded"
    assert wait_for(lambda: first.done.is_set(), timeout=5)
    set_mode("")
    assert wait_for(lambda: h.ready() and h.proc is not first, timeout=10)
    # An oversized message (over max_output_bytes + 4 KiB) is refused and the child replaced.
    set_mode("big")
    second = h.proc
    with pytest.raises(workspace.WorkspaceError) as e:
        h.call(WID, "list_files", {}, 5)
    assert e.value.code == "resource_exhausted"
    set_mode("")
    assert wait_for(lambda: h.ready() and h.proc is not second, timeout=10)
    assert h.call(WID, "stat_file", {}, 5)[1]["name"] == "stat_file"


@pytestmark_posix
def test_fake_toolkit_ping_and_crash_loop(fake, monkeypatch):
    make, set_mode = fake
    monkeypatch.setattr(toolhost.ToolHost, "ping_every", 0.3)
    monkeypatch.setattr(toolhost.ToolHost, "restart_backoff", 0.05)
    monkeypatch.setattr(toolhost, "PING_TIMEOUT_S", 0.5)
    h = make()
    first = h.proc
    set_mode("no-ping")  # a child that stops answering pings is replaced
    assert wait_for(lambda: first.done.is_set(), timeout=10)
    set_mode("crash")  # every restart now fails: after the crash-loop limit the tools stay off
    assert wait_for(lambda: h.state == "failed", timeout=30)
    assert not h.ready()
    with pytest.raises(workspace.WorkspaceError) as e:
        h.call(WID, "list_files", {}, 1)
    assert e.value.code == "unavailable"


@pytestmark_posix
def test_fake_toolkit_exit_during_a_call(fake):
    make, set_mode = fake
    h = make()
    set_mode("exit")
    with pytest.raises(workspace.WorkspaceError) as e:
        h.call(WID, "list_files", {}, 5)
    assert e.value.code == "unavailable"
    set_mode("")
    assert wait_for(lambda: h.ready(), timeout=10)


@pytestmark_posix
def test_close_stops_the_child_and_removes_the_folder(fake):
    make, _ = fake
    h = make()
    p, d = h.proc, h.kit_dir
    h.close()
    assert p.done.is_set() and not os.path.exists(d) and not h.ready()
    h.close()  # idempotent


# ---- the real toolkit (Node.js 22.13+) ----
@pytest.fixture
def real(tmp_path):
    root = tmp_path / "ws"
    m = workspace.Manager(str(root), 1 << 30)
    os.makedirs(os.path.join(m.root, WID, "src"))
    with open(os.path.join(m.root, WID, "src", "a.py"), "w") as f:
        f.write("def add(a, b):\n    return a - b\n")
    with open(os.path.join(tmp_path, "outside.txt"), "w") as f:
        f.write("secret")
    hosts = []

    def make(**over):
        cfg = toolhost.validate(dict({"enabled": True, "node_path": NODE}, **over))
        h = toolhost.ToolHost(cfg, m.root, {"max_file_bytes": m.max_file, "max_workspace_bytes": m.max_copy,
                                            "max_entries": m.max_files})
        hosts.append(h)
        return h

    yield m, make
    for h in hosts:
        h.close()


@needs_node
def test_real_toolkit_reads_writes_and_snapshots(real, tmp_path):
    m, make = real
    h = make()

    def run(tool, **args):
        return toolhost.run_workspace_tool(h, m, {"workspace_id": WID, "tool": tool, "arguments": args})

    out = run("list_files", path="")
    assert out["untrusted"] is True and out["structured"]["entries"] == [{"path": "src", "type": "dir"}]
    assert "return a - b" in json.dumps(run("read_file", path="src/a.py")["structured"])
    snap = run("workspace_snapshot", label="before")["structured"]
    w = run("write_file", path="src/a.py", text="def add(a, b):\n    return a + b\n")
    assert w["is_error"] is False, w
    with open(os.path.join(m.root, WID, "src", "a.py")) as f:
        assert "a + b" in f.read()
    diff = run("workspace_diff", snapshot_id=snap["snapshot_id"])["structured"]
    assert diff["modified"] == 1
    assert os.path.isdir(os.path.join(m.root, ".snap-" + WID))  # beside the copy, never inside it
    # A link out of the workspace is refused by the toolkit (CWE-59), and nothing outside is readable.
    if os.name != "nt":
        os.symlink(os.path.join(tmp_path, "outside.txt"), os.path.join(m.root, WID, "out"))
        r = run("read_file", path="out")
        assert r["is_error"] is True and "secret" not in json.dumps(r)
    # Dropping the copy removes its snapshot store too (CWE-459).
    m.drop({"workspace_id": WID})
    assert not os.path.exists(os.path.join(m.root, ".snap-" + WID))


@needs_node
def test_real_toolkit_read_only(real):
    m, make = real
    h = make(read_only=True)
    names = [t["name"] for t in h.describe()["tools"]]
    assert "read_file" in names and "write_file" not in names and "workspace_snapshot" not in names
    with pytest.raises(workspace.WorkspaceError) as e:
        toolhost.run_workspace_tool(h, m, {"workspace_id": WID, "tool": "delete_path", "arguments": {"path": "src"}})
    assert e.value.code == "permission_denied"
    assert os.path.isdir(os.path.join(m.root, WID, "src"))


@needs_node
def test_node_advertises_tools_and_answers_workspace_tool(tmp_path):
    gw = MockGateway()
    ol = MockOllama({"llama3.2:1b": "1" * 64})
    root = tmp_path / "ws"
    n = None
    try:
        from p2pnode.node import Node
        base = {"node_name": "t", "gateway_url": gw.url, "gateway_id": "gw-1", "gateway_public_key_hex": gw.pub.hex(),
                "identity_key_file": str(tmp_path / "k"), "ollama_url": ol.url, "status_listen": "",
                "hardware": {"cpu_cores": 4, "ram_gb": 16, "gpus": []}, "max_cpu_util_pct": 100,
                "max_ram_util_pct": 100, "workspace_root": str(root),
                "mcp_host": {"enabled": True, "node_path": NODE}}
        n = Node(config.parse(json.dumps(base)))
        os.makedirs(os.path.join(n.workspaces.root, WID))
        with open(os.path.join(n.workspaces.root, WID, "a.txt"), "w") as f:
            f.write("hello")
        n.cycle()
        ws = gw.capabilities["workspace"]
        assert ws["features"] == ["sync_v1", "prune_v1", "delta_v1", "tools_v1"]
        assert ws["tools"]["toolkit"] == "fs-workspace" and ws["tools"]["manifest_sha256"] == toolkit.MANIFEST_SHA256
        gw.send({"command_id": "t1", "type": "workspace_tool", "workspace_tool": {
            "workspace_id": WID, "tool": "read_file", "arguments": {"path": "a.txt"}, "origin": "admin"}})
        n.cycle()
        assert wait_for(lambda: "t1" in gw.results)
        res = gw.results["t1"]
        assert res["ok"] is True and res["untrusted"] is True and "result" not in res  # flat, as the Go node
        assert "hello" in json.dumps(res["structured"])
        # The node's mode and origin rule apply as for every workspace command (NIST AC-3).
        n.cfg["mode"] = "DISABLED"
        gw.send({"command_id": "t2", "type": "workspace_tool", "workspace_tool": {
            "workspace_id": WID, "tool": "read_file", "arguments": {"path": "a.txt"}, "origin": "admin"}})
        n.cycle()
        assert wait_for(lambda: "t2" in gw.results)
        assert gw.results["t2"]["error"]["code"] == "permission_denied"
        # The toolkit stops: tools_v1 is withdrawn at the next heartbeat.
        n.tools._stop.set()  # no restart for this check
        n.tools.proc.kill()
        assert wait_for(lambda: not n.tools.ready(), timeout=5)
        n._last_housekeeping = 0
        n.cycle()
        assert "tools_v1" not in gw.capabilities["workspace"]["features"]
    finally:
        if n is not None:
            n.shutdown()
            if n.tools is not None:
                n.tools.close()
        gw.close()
        ol.close()
