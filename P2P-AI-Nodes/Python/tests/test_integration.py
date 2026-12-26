"""Integration tests: real Node against mock gateway + mock Ollama (and real Ollama when P2P_REAL_OLLAMA=1)."""
import json
import pathlib
import sys
import time

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
sys.path.insert(0, str(pathlib.Path(__file__).parents[1]))
from mocks import MockGateway, MockOllama, wait_for  # noqa: E402
from p2pnode import compression, config, hardware  # noqa: E402
from p2pnode.node import Node  # noqa: E402

D1, D2, D3 = "1" * 64, "2" * 64, "3" * 64


@pytest.fixture
def env(tmp_path):
    gw = MockGateway()
    ol = MockOllama({"llama3.2:1b": D1, "llama3.2:3b": D2, "qwen2.5:7b": D3, "random-model:1": "f" * 64})
    cfg = config.parse(json.dumps({
        "node_name": "t", "gateway_url": gw.url, "gateway_id": "gw-1", "gateway_public_key_hex": gw.pub.hex(),
        "identity_key_file": str(tmp_path / "k"), "ollama_url": ol.url, "status_listen": "",
        "hardware": {"cpu_cores": 4, "ram_gb": 16, "gpus": []}, "compress_min_bytes": 16,
        # real loadavg-based CPU sampling on a busy CI runner must not trip the overload policy (limit is exclusive; sample caps at 100)
        "max_cpu_util_pct": 100, "max_ram_util_pct": 100}))
    node = Node(cfg)
    yield gw, ol, node
    node.shutdown()
    gw.close()
    ol.close()


def cmd(i, t, **body):
    return {"command_id": i, "type": t, t: body}


def test_register_and_capabilities(env):
    gw, ol, n = env
    n.cycle()
    assert gw.auth_ok and gw.capabilities["peer_id"] == n.ident.peer_id
    assert gw.capabilities["max_loaded_models"] == 2 and gw.capabilities["recommended_models"] == ["llama3.1:8b", "llama3.2:3b"]
    assert gw.capabilities["serve_public_network"] is False  # default: the node did not opt in
    assert gw.capabilities["serve_master"] is False  # ADR-037: master work is opt-in
    assert len(gw.heartbeats) == 1


def test_models_this_node_does_not_serve_are_not_reported(env, tmp_path):
    """A shared host Ollama may hold other models: the node reports only the ones it serves (CWE-200)."""
    gw, ol, n = env
    ol.loaded.update({"llama3.2:1b", "random-model:1"})
    n.cycle()
    # allowed_models is empty: the default catalog decides, as for the policy.
    assert [m["name"] for m in gw.capabilities["loaded"]] == ["llama3.2:1b"]
    assert "random-model:1" not in gw.capabilities["models"] and "llama3.2:3b" in gw.capabilities["models"]
    assert [m["name"] for m in gw.heartbeats[-1]["status"]["loaded"]] == ["llama3.2:1b"]
    # as in the Go node, the owner's model is invisible to every caller (limits, auto_load, idle detection)
    assert n.idle_probe().loaded_models == 1
    cfg = dict(n.cfg, allowed_models=["random-model:1"], identity_key_file=str(tmp_path / "k2"))
    n2 = Node(cfg)
    try:
        caps = n2.capabilities()
        assert [m["name"] for m in caps["loaded"]] == ["random-model:1"]
        assert caps["models"] == ["random-model:1"]
        assert [m["name"] for m in n2.worker_status()["loaded"]] == ["random-model:1"]
    finally:
        n2.shutdown()


def test_gateway_identity_mismatch_refused(env):
    gw, ol, n = env
    gw.gateway_id_reply = "evil"
    with pytest.raises(RuntimeError):
        n.register()


def test_load_cap_and_unload(env):
    gw, ol, n = env
    n.cycle()
    gw.send(cmd("l1", "load_model", model={"name": "llama3.2:1b", "digest": D1}))
    gw.send(cmd("l2", "load_model", model={"name": "llama3.2:3b", "digest": D2}))
    gw.send(cmd("l3", "load_model", model={"name": "qwen2.5:7b", "digest": D3}))
    n.cycle()
    assert n.wait_model_idle(10)  # model commands end on the model worker
    assert gw.results["l1"]["ok"] and gw.results["l2"]["ok"]
    assert not gw.results["l3"]["ok"] and gw.results["l3"]["error"]["message"] == "too_many_models"
    assert ol.loaded == {"llama3.2:1b", "llama3.2:3b"}
    gw.send(cmd("u1", "unload_model", digest=D1))
    n.cycle()
    assert n.wait_model_idle(10)
    assert gw.results["u1"]["ok"] and ol.loaded == {"llama3.2:3b"}


def test_model_not_allowed_by_allowlist(env):
    gw, ol, n = env
    n.cycle()
    gw.send(cmd("x", "load_model", model={"name": "random-model:1", "digest": "f" * 64}))
    n.cycle()
    assert n.wait_model_idle(10)
    assert gw.results["x"]["error"]["code"] == "permission_denied"
    assert not ol.loaded


def test_bad_envelopes_rejected(env):
    gw, ol, n = env
    n.cycle()
    c = cmd("e1", "health_check")
    gw.send(c, expires=1)  # expired
    gw.send(cmd("e2", "health_check"), gateway_id="other")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    gw.send(cmd("e3", "health_check"), key=Ed25519PrivateKey.generate())
    n.cycle()
    assert all(not gw.results[k]["ok"] for k in ("e1", "e2", "e3"))
    gw.send(cmd("ok", "health_check"))
    n.cycle()
    assert gw.results["ok"]["ok"]
    env_ok = gw.envelope(cmd("r", "health_check"))
    gw.queue += [env_ok, env_ok]
    n.cycle()
    assert gw.results["r"]["error"]["code"] == "replay"


def test_unknown_command_rejected(env):
    gw, ol, n = env
    n.cycle()
    gw.send({"command_id": "sh", "type": "exec_shell", "exec_shell": {"cmd": "calc"}})
    n.cycle()
    assert gw.results["sh"]["error"]["code"] == "invalid_argument"


def test_inference_stream_compression_files(env):
    gw, ol, n = env
    n.cycle()
    ol.loaded.add("llama3.2:1b")
    prompt = "hello world " * 10
    body = dict(job_id="j1", model_digest=D1, prompt_gzip_b64=compression.compress_b64(prompt.encode()),
                options={"max_tokens": 64, "temperature": 0.1, "context_tokens": 512},
                files=[{"name": "f.txt", "gzip_b64": compression.compress_b64(b"FILEBODY"), "sha256": compression.sha256_hex(b"FILEBODY")}])
    gw.send(cmd("r1", "run_inference", **body))
    n.cycle()
    assert wait_for(lambda: any(e["type"] == "completed" for e in gw.events.get("j1", [])))
    ev = gw.events["j1"]
    assert ev[0]["type"] == "queued"
    done = ev[-1]
    text = "".join(e.get("token", "") for e in ev)
    assert "FILEBODY" in text and "hello" in text
    assert compression.decompress_b64(done["result_gzip_b64"], 1 << 20).decode() == text
    assert done["result_sha256"] == compression.sha256_hex(text.encode())
    path, sent = [r for r in ol.requests if r[0] == "/api/generate" and r[1].get("prompt")][0]
    assert sent["options"] == {"num_predict": 64, "temperature": 0.1, "num_ctx": 512}


def test_output_token_cap(env):
    """NODE-SPEC 7: num_predict is always sent, and the node stops reading at the cap if the backend ignores it."""
    gw, ol, n = env
    n.cycle()
    ol.loaded.add("llama3.2:1b")
    words = " ".join("w%d" % i for i in range(40))
    gw.send(cmd("c1", "run_inference", job_id="jcap", model_digest=D1, prompt=words, options={"max_tokens": 3}))
    gw.send(cmd("c2", "run_inference", job_id="jdef", model_digest=D1, prompt="a b"))
    n.cycle()
    ended = lambda j: bool(gw.events.get(j)) and gw.events[j][-1]["type"] in ("completed", "error")  # noqa: E731
    assert wait_for(lambda: ended("jcap") and ended("jdef"))
    # Second round: max_concurrent_jobs is 2, so a third job sent at once could be refused as resource_exhausted.
    gw.send(cmd("c3", "run_inference", job_id="jbad", model_digest=D1, prompt="a b", options={"max_tokens": -1}))
    n.cycle()
    assert wait_for(lambda: ended("jbad"))
    done = gw.events["jcap"][-1]
    assert done["type"] == "completed" and done["tokens"] == 3
    assert "".join(e.get("token", "") for e in gw.events["jcap"]) == "echo:w0 w1 w2 "  # mock prefixes "echo:"
    sent = {r[1]["prompt"]: r[1] for r in ol.requests if r[0] == "/api/generate" and r[1].get("prompt")}
    assert sent[words]["options"]["num_predict"] == 3
    assert sent["a b"]["options"]["num_predict"] == 4096  # absent max_tokens: the node's own limit
    bad = gw.events["jbad"][-1]
    assert bad["type"] == "error" and bad["error"]["code"] == "invalid_argument"
    assert len([1 for r in ol.requests if r[0] == "/api/generate" and r[1].get("prompt") == "a b"]) == 1


def test_completed_event_carries_backend_timings(env):
    """NODE-SPEC 3.3: Ollama's timings reach the gateway in the completed event, checked (CWE-20)."""
    gw, ol, n = env
    n.cycle()
    ol.loaded.add("llama3.2:1b")

    def ended(job):
        return bool(gw.events.get(job)) and gw.events[job][-1]["type"] in ("completed", "error")

    def run(job, prompt, **extra):
        gw.send(cmd("c-" + job, "run_inference", job_id=job, model_digest=D1, prompt=prompt, **extra))
        n.cycle()
        assert wait_for(lambda: ended(job))
        done = gw.events[job][-1]
        assert done["type"] == "completed"
        return done

    good = {"load_duration": 1500000, "prompt_eval_duration": 2500000, "eval_duration": 3500000}
    ol.timings = dict(good)
    done = run("jtime", "a b")
    assert {k: done[k] for k in good} == good
    assert "done_reason" not in done and "prompt_eval_count" not in done
    # The prompt token count and the reason "length" travel with it; any other reason does not.
    ol.timings = {"prompt_eval_count": 7, "done_reason": "length"}
    done = run("jlength", "a b")
    assert (done["prompt_eval_count"], done["done_reason"]) == (7, "length")
    ol.timings = {"prompt_eval_count": 10**9 + 1, "done_reason": "<b>x</b>"}
    done = run("jodd", "a b")
    assert "done_reason" not in done and "prompt_eval_count" not in done
    # Hostile or broken backend numbers are left out; the job itself still completes.
    ol.timings = {"load_duration": -5, "prompt_eval_duration": "soon", "eval_duration": 0.5}
    done = run("jbad", "a b")
    assert not set(good) & set(done)
    # The output-token cap stops the stream before Ollama's final chunk: no timings are sent.
    ol.timings = dict(good)
    done = run("jcap", " ".join(f"w{i}" for i in range(40)), options={"max_tokens": 3})
    assert not set(good) & set(done)
    assert done["done_reason"] == "length"  # the node itself cut the answer


def test_resource_admission_refuses_overcommit(env):
    """NODE-SPEC 4: a model that can't fit in free RAM + VRAM, or any load or job while RAM use is above the limit, is
    refused with resource_exhausted before Ollama is asked to do anything."""
    gw, ol, n = env
    if hardware.ram_status(16 * 2**30)[1] < 0:
        pytest.skip("no RAM reading on this host")
    n.cycle()
    ol.sizes["qwen2.5:7b"] = 1 << 52  # 4 PiB: larger than any test machine's free memory
    gw.send(cmd("big", "load_model", model={"name": "qwen2.5:7b", "digest": D3}))
    gw.send(cmd("fits", "load_model", model={"name": "llama3.2:1b", "digest": D1}))
    n.cycle()
    assert wait_for(lambda: "big" in gw.results and "fits" in gw.results)
    assert gw.results["big"]["error"] == {"code": "resource_exhausted", "message": "insufficient_memory"}
    assert gw.results["fits"]["ok"]
    assert ol.loaded == {"llama3.2:1b"}  # the big model was never sent to Ollama
    # RAM use above the limit: no new load and no job. 1 % is below any real reading.
    n.cfg["max_ram_util_pct"] = 1
    gw.send(cmd("hot", "load_model", model={"name": "llama3.2:3b", "digest": D2}))
    gw.send(cmd("job", "run_inference", job_id="jram", model_digest=D1, prompt="a b"))
    gw.send(cmd("again", "load_model", model={"name": "llama3.2:1b", "digest": D1}))  # already loaded: a no-op, allowed
    n.cycle()
    assert wait_for(lambda: all(k in gw.results for k in ("hot", "job", "again")))
    assert gw.results["hot"]["error"] == {"code": "resource_exhausted", "message": "overloaded"}
    assert gw.results["job"]["error"] == {"code": "resource_exhausted", "message": "overloaded"}
    assert gw.events["jram"][-1]["error"]["code"] == "resource_exhausted"
    assert gw.results["again"]["ok"]
    assert ol.loaded == {"llama3.2:1b"}


def test_inference_tool_calls_and_chat(env):
    gw, ol, n = env
    n.cycle()
    ol.loaded.add("llama3.2:1b")
    tools = [{"type": "function", "function": {"name": "get_weather", "parameters": {}}}]
    gw.send(cmd("t1", "run_inference", job_id="jt", model_digest=D1, prompt="", messages=[{"role": "user", "content": "w?"}], tools=tools))
    gw.send(cmd("t2", "run_inference", job_id="jc", model_digest=D1, prompt="", messages=[{"role": "user", "content": "hi"}]))
    n.cycle()
    assert wait_for(lambda: all(any(e["type"] == "completed" for e in gw.events.get(j, [])) for j in ("jt", "jc")))
    calls = [e for e in gw.events["jt"] if e.get("tool_calls")]
    assert calls[0]["tool_calls"][0]["function"]["name"] == "get_weather"
    assert "".join(e.get("token", "") for e in gw.events["jc"]) == "hi there"


def test_public_network_origin_refused_unless_opted_in(env):
    gw, ol, n = env
    n.cycle()
    ol.loaded.add("llama3.2:1b")
    gw.send(cmd("pn1", "run_inference", job_id="jpn1", model_digest=D1, prompt="a b", origin="public_network"))
    n.cycle()
    assert gw.results["pn1"]["ok"] is False and gw.results["pn1"]["error"]["message"] == "origin_denied"
    assert gw.results["pn1"]["error"]["code"] == "permission_denied"
    assert wait_for(lambda: any(e["type"] == "error" for e in gw.events.get("jpn1", [])))
    n.cfg["serve_public_network"] = True
    gw.send(cmd("pn2", "run_inference", job_id="jpn2", model_digest=D1, prompt="a b", origin="public_network"))
    n.cycle()
    assert wait_for(lambda: any(e["type"] == "completed" for e in gw.events.get("jpn2", [])))
    n.cfg["serve_public_network"] = False
    gw.send(cmd("pn3", "run_inference", job_id="jpn3", model_digest=D1, prompt="a b", origin="owner"))  # other origins unaffected
    n.cycle()
    assert wait_for(lambda: any(e["type"] == "completed" for e in gw.events.get("jpn3", [])))
    gw.send(cmd("pn4", "health_check", origin="public_network"))  # no user data: allowed
    n.cycle()
    assert gw.results["pn4"]["ok"] is True


def test_master_origin_refused_when_opted_out(env):
    """ADR-032 phase 2: serve_master (default false) gates origin "master"; public opt-in is separate."""
    gw, ol, n = env
    n.cfg["serve_master"] = True
    n.cycle()
    ol.loaded.add("llama3.2:1b")
    gw.send(cmd("m1", "run_inference", job_id="jm1", model_digest=D1, prompt="a b", origin="master"))
    n.cycle()
    assert wait_for(lambda: any(e["type"] == "completed" for e in gw.events.get("jm1", [])))
    n.cfg["serve_master"] = False
    n.cfg["serve_public_network"] = True  # a public opt-in is not a master opt-in
    gw.send(cmd("m2", "run_inference", job_id="jm2", model_digest=D1, prompt="a b", origin="master"))
    n.cycle()
    assert gw.results["m2"]["ok"] is False and gw.results["m2"]["error"]["message"] == "origin_denied"
    assert wait_for(lambda: any(e["type"] == "error" for e in gw.events.get("jm2", [])))
    gw.send(cmd("m3", "health_check", origin="master"))  # no user data: allowed
    n.cycle()
    assert gw.results["m3"]["ok"] is True


def test_serve_master_config_is_strict():
    base = {"node_name": "t", "gateway_url": "http://127.0.0.1:1", "gateway_id": "g", "gateway_public_key_hex": "ab" * 32}
    assert config.parse(json.dumps(base))["serve_master"] is False
    assert config.parse(json.dumps({**base, "serve_master": True}))["serve_master"] is True
    with pytest.raises(config.ConfigError):
        config.parse(json.dumps({**base, "serve_master": "false"}))


def test_serve_public_network_config_is_strict():
    base = {"node_name": "t", "gateway_url": "http://127.0.0.1:1", "gateway_id": "g", "gateway_public_key_hex": "ab" * 32}
    assert config.parse(json.dumps(base))["serve_public_network"] is False
    assert config.parse(json.dumps({**base, "serve_public_network": True}))["serve_public_network"] is True
    with pytest.raises(config.ConfigError):
        config.parse(json.dumps({**base, "serve_public_network": "true"}))


def test_inference_policy_and_errors(env):
    gw, ol, n = env
    n.cycle()
    gw.send(cmd("n1", "run_inference", job_id="jn", model_digest=D1, prompt="x"))  # not loaded
    n.cycle()
    ol.loaded.add("llama3.2:1b")
    gw.send(cmd("n2", "run_inference", job_id="jctx", model_digest=D1, prompt="x", options={"context_tokens": 10**6}))
    gw.send(cmd("n3", "run_inference", job_id="jbomb", model_digest=D1, prompt_gzip_b64=compression.compress_b64(b"\0" * 20_000_000)))
    n.cycle()
    assert gw.results["n1"]["error"]["message"] == "not_loaded"
    assert gw.results["n2"]["error"]["message"] == "context_too_large"
    assert wait_for(lambda: any(e["type"] == "error" for e in gw.events.get("jbomb", [])))
    assert gw.events["jbomb"][-1]["error"]["code"] == "invalid_argument"


def test_rate_limit_and_cancel(env):
    gw, ol, n = env
    n.cfg["max_concurrent_jobs"] = 1
    n.executor.cfg["max_concurrent_jobs"] = 1
    n.cycle()
    assert n.executor.admit("a") is None
    assert n.executor.admit("b") == "resource_exhausted"
    n.executor.cancel("a")
    n.executor.active.pop("a")
    assert n.executor.admit("c") is None


def test_reconcile_enforces_cap_and_heartbeat_status(env):
    gw, ol, n = env
    ol.loaded.update({"llama3.2:1b", "llama3.2:3b", "qwen2.5:7b"})
    n.cycle()
    assert len(ol.loaded) <= 2
    ol.loaded.discard  # noqa
    assert "active_jobs" in gw.heartbeats[0]["status"]


def test_reregister_on_401(env):
    gw, ol, n = env
    n.cycle()
    gw.token = "changed"
    with pytest.raises(Exception):
        n.cycle()
    assert not n.registered
    n.cycle()
    assert n.registered


def test_run_once_exit_codes(env, tmp_path):
    gw, ol, n = env
    assert n.run(once=True) == 0
    gw.close()
    n2 = Node(n.cfg)
    assert n2.run(once=True) == 1


def _run_in_thread(n):
    """Start n.run() in a thread; returns (thread, result list) so a test can call shutdown() and join."""
    import threading
    out = []
    t = threading.Thread(target=lambda: out.append(n.run()), daemon=True)
    t.start()
    return t, out


def test_cancel_job_ends_running_job(env):
    """NODE-SPEC 11: cancel_job stops a streaming job with error{cancelled}."""
    gw, ol, n = env
    ol.loaded.add("llama3.2:1b")
    ol.chunk_delay = 0.05
    n.cycle()
    gw.send(cmd("r", "run_inference", job_id="jc", model_digest=D1, prompt=" ".join(["w"] * 200)))
    n.cycle()
    assert wait_for(lambda: any(e["type"] == "token" for e in gw.events.get("jc", [])))
    gw.send(cmd("c", "cancel_job", job_id="jc"))
    n.cycle()
    assert wait_for(lambda: gw.events["jc"][-1]["type"] == "error")
    assert gw.events["jc"][-1]["error"] == {"code": "cancelled", "message": "job cancelled"}


def test_shutdown_ends_running_jobs_with_unavailable(env):
    """NODE-SPEC 11 shutdown: no more heartbeats, every running job ends with error{unavailable} at once (so the
    gateway can fail over), run() returns 0 well inside the grace period, and the status server closes."""
    import socket
    gw, ol, n = env
    ol.loaded.add("llama3.2:1b")
    ol.chunk_delay = 0.05  # 200 words take ~10 s, far longer than the test
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    n.cfg["status_listen"] = "127.0.0.1:%d" % port
    n.cfg["heartbeat_interval_s"] = 0.05
    gw.send(cmd("r", "run_inference", job_id="js", model_digest=D1, prompt=" ".join(["w"] * 200)))
    t, out = _run_in_thread(n)
    assert wait_for(lambda: any(e["type"] == "token" for e in gw.events.get("js", [])))
    started = time.monotonic()
    n.shutdown()
    t.join(4)
    assert not t.is_alive() and out == [0]
    assert time.monotonic() - started < 3  # the job stopped at its next chunk, not after the grace period
    assert n.drained
    assert gw.events["js"][-1] == {"type": "error", "error": {"code": "unavailable", "message": "node shutting down"}}
    beats = len(gw.heartbeats)
    time.sleep(0.2)
    assert len(gw.heartbeats) == beats  # no heartbeat after shutdown
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
    # A command still being handled after shutdown began starts no job.
    gw.send(cmd("late", "run_inference", job_id="jl", model_digest=D1, prompt="x"))
    n.handle_envelope(gw.queue.pop())
    assert gw.results["late"]["error"]["code"] == "unavailable"
    assert gw.events["jl"][-1]["error"]["code"] == "unavailable"


def test_shutdown_abandons_jobs_stuck_in_ollama(env, monkeypatch):
    """A job still waiting for Ollama's first chunk after the grace period is abandoned; run() still returns."""
    from p2pnode import lifecycle
    gw, ol, n = env
    monkeypatch.setattr(lifecycle, "SHUTDOWN_GRACE_S", 0.3)
    ol.loaded.add("llama3.2:1b")
    ol.hang = 3.0
    n.cfg["heartbeat_interval_s"] = 0.05
    gw.send(cmd("r", "run_inference", job_id="jh", model_digest=D1, prompt="x"))
    t, out = _run_in_thread(n)
    assert wait_for(lambda: any(e["type"] == "scheduled" for e in gw.events.get("jh", [])))
    started = time.monotonic()
    n.shutdown()
    t.join(3)
    assert out == [0] and time.monotonic() - started < 2
    assert n.drained is False
    assert n.executor.active_jobs() == 1


def test_terminal_events_and_results_are_retried(env, monkeypatch):
    """NODE-SPEC 11 retry: a 5xx on a terminal event or command result is retried (at most 3 attempts); a 4xx is not;
    token events are never retried."""
    from p2pnode import lifecycle
    monkeypatch.setattr(lifecycle.time, "sleep", lambda s: None)
    gw, ol, n = env
    ol.loaded.add("llama3.2:1b")
    n.cycle()
    gw.fail_terminal, gw.fail_results = 1, 1
    gw.send(cmd("r1", "run_inference", job_id="j1", model_digest=D1, prompt="a b"))
    n.cycle()
    assert wait_for(lambda: any(e["type"] == "completed" for e in gw.events.get("j1", [])))
    assert gw.terminal_attempts["j1"] == 2 and gw.result_attempts["r1"] == 2
    gw.fail_terminal, gw.fail_status = 5, 503
    gw.send(cmd("r2", "run_inference", job_id="j2", model_digest=D1, prompt="a b"))
    n.cycle()
    assert wait_for(lambda: gw.terminal_attempts.get("j2") == 3)
    time.sleep(0.2)
    assert gw.terminal_attempts["j2"] == 3 and not any(e["type"] == "completed" for e in gw.events["j2"])
    gw.fail_terminal, gw.fail_status = 1, 404
    gw.send(cmd("r3", "run_inference", job_id="j3", model_digest=D1, prompt="a b"))
    n.cycle()
    assert wait_for(lambda: gw.terminal_attempts.get("j3") == 1)
    time.sleep(0.2)
    assert gw.terminal_attempts["j3"] == 1  # a 404 is final


def test_reconnect_backoff_is_jittered(env, monkeypatch):
    """NODE-SPEC 11 reconnect: failed cycles wait b*(0.5+r/2) with b = 1, 2, 4, ... and run() keeps going."""
    from p2pnode import lifecycle
    gw, ol, n = env
    gw.close()  # gateway down: every cycle fails
    waits = []
    monkeypatch.setattr(lifecycle.random, "random", lambda: 0.5)

    def fake_wait(s):
        waits.append(s)
        if len(waits) >= 4:
            n.stop.set()
        return n.stop.is_set()
    monkeypatch.setattr(n.stop, "wait", fake_wait)
    assert n.run() == 0
    assert waits == [0.75, 1.5, 3.0, 6.0]


@pytest.mark.skipif(not __import__("os").environ.get("P2P_REAL_OLLAMA"), reason="set P2P_REAL_OLLAMA=1 with Ollama running")
def test_real_ollama_tags():
    from p2pnode.ollama import OllamaClient
    c = OllamaClient("http://127.0.0.1:11434")
    assert c.alive()
    for t in c.tags():
        assert len(t["digest"]) == 64


def test_auto_load_recovers_after_ollama_restart(env):
    """With auto_load on, a node whose Ollama lost its loaded models (restart) loads the
    first allowed, installed model again; it never pulls and never loads a non-allowed model."""
    gw, ol, n = env
    n.cfg["auto_load"] = True
    n.cfg["allowed_models"] = ["not-installed:1", "llama3.2:3b"]
    ol.loaded.clear()  # simulates the provider Ollama restarting
    n.cycle()
    assert wait_for(lambda: "llama3.2:3b" in ol.loaded)
    assert ol.loaded == {"llama3.2:3b"}
    assert not any(p == "/api/pull" for p, _ in ol.requests)


def test_auto_load_off_by_default(env):
    gw, ol, n = env
    assert n.cfg["auto_load"] is False
    ol.loaded.clear()
    n.cycle()
    assert not ol.loaded


def test_auto_load_skipped_without_model_slots(env):
    gw, ol, n = env
    n.cfg.update({"auto_load": True, "max_loaded_models": 0, "allowed_models": ["llama3.2:1b"]})
    ol.loaded.clear()
    n.cycle()
    time.sleep(0.2)  # a wrongly started background load would have finished by now
    assert not ol.loaded


def test_auto_load_config_must_be_bool():
    with pytest.raises(config.ConfigError):
        config.parse(json.dumps({"node_name": "t", "gateway_url": "http://x", "gateway_id": "g",
                                 "gateway_public_key_hex": "00" * 32, "auto_load": "yes"}))


def test_enroll_token_file(tmp_path):
    """enroll_token_file is read from its own file; malformed or missing files fail closed."""
    assert config.read_enroll_token("") == ""
    good = tmp_path / "tok"
    good.write_text("  enroll-token-0123456789\n", encoding="ascii")
    assert config.read_enroll_token(str(good)) == "enroll-token-0123456789"
    for bad in ("short", "enroll token 0123456789", "enroll-token-0123\r\nX-Evil: 1"):
        p = tmp_path / "bad"
        p.write_text(bad, encoding="ascii")
        with pytest.raises(config.ConfigError):
            config.read_enroll_token(str(p))
    with pytest.raises(config.ConfigError):
        config.read_enroll_token(str(tmp_path / "missing"))


def test_hello_carries_enroll_token(env, tmp_path):
    gw, ol, n = env
    tok = tmp_path / "tok"
    tok.write_text("enroll-token-0123456789", encoding="ascii")
    cfg = dict(n.cfg, enroll_token_file=str(tok), identity_key_file=str(tmp_path / "k2"))
    n2 = Node(cfg, ol)
    seen = []
    orig = n2.gw.json

    def spy(method, path, obj=None, headers=None):
        if path == "/v1/node/hello":
            seen.append(dict(headers or {}))
        return orig(method, path, obj, headers)

    n2.gw.json = spy
    n2.register()
    assert seen == [{"Authorization": "Bearer enroll-token-0123456789"}]


def test_platform_file_vectors(env, tmp_path):
    """platform_file (NODE-SPEC section 10): the shared vectors are accepted or refused exactly
    like every other node; a valid record is sent as "platform" in capabilities. Security: oversized
    and malformed files fail closed at start-up (CWE-20, CWE-770)."""
    gw, ol, n = env
    vec = json.loads((pathlib.Path(__file__).parents[2] / "spec" / "vectors.json").read_text())["platform_file"]
    assert vec
    for i, c in enumerate(vec):
        p = tmp_path / f"p{i}.json"
        p.write_text(c["content"], encoding="utf-8")
        if c["ok"]:
            assert isinstance(config.read_platform(str(p)), dict), c["name"]
        else:
            with pytest.raises(config.ConfigError):
                config.read_platform(str(p))
    assert config.read_platform("") is None
    with pytest.raises(config.ConfigError):
        config.read_platform(str(tmp_path / "missing"))
    tf = tmp_path / "true.json"
    tf.write_text('{"capabilities_version": true}', encoding="utf-8")
    with pytest.raises(config.ConfigError):
        config.read_platform(str(tf))  # bool must not pass as 1
    assert "platform" not in n.capabilities()
    n2 = Node(dict(n.cfg, platform_file=str(tmp_path / "p0.json"), identity_key_file=str(tmp_path / "k3")), ol)
    assert n2.capabilities()["platform"]["capabilities_version"] == 1
    with pytest.raises(config.ConfigError):
        Node(dict(n.cfg, platform_file=str(tmp_path / "p2.json"), identity_key_file=str(tmp_path / "k4")), ol)


# ---- NODE-SPEC 4.1: model disk quota for pulls ----
GIB = 1 << 30
PD = "e" * 64  # the digest the mock's pull installs


def _pull_node(tmp_path, ol, gw, **over):
    base = {"node_name": "t", "gateway_url": gw.url, "gateway_id": "gw-1", "gateway_public_key_hex": gw.pub.hex(),
            "identity_key_file": str(tmp_path / "kq"), "ollama_url": ol.url, "status_listen": "",
            "hardware": {"cpu_cores": 4, "ram_gb": 16, "gpus": []}, "max_cpu_util_pct": 100, "max_ram_util_pct": 100,
            "allow_pull": True}
    base.update(over)
    return Node(config.parse(json.dumps(base)))


def _layer(d, total, done=0):
    return {"status": "pulling", "digest": "sha256:" + d, "total": total, "completed": done}


@pytest.mark.parametrize("quota,used,events,size,expect_code,expect_msg,installed,deleted", [
    # no quota: refused before Ollama is called
    (0, 0, [{"status": "success"}], 1000, "permission_denied", "disk_quota_unset", False, False),
    # installed models already fill the quota
    (1, GIB, [{"status": "success"}], 1000, "resource_exhausted", "disk_quota_exceeded", False, False),
    # the announced layer would cross the quota: the node stops reading, nothing is installed
    (2, GIB, [{"status": "pulling manifest"}, _layer("a" * 64, GIB + 1)] + [_layer("a" * 64, GIB + 1, i) for i in range(20)]
     + [{"status": "success"}], 1000, "resource_exhausted", "disk_quota_exceeded", False, False),
    # Ollama reports an error
    (5, 0, [{"status": "pulling manifest"}, {"error": "pull model manifest: file does not exist"}], 1000, "internal",
     "pull failed", False, False),
    # small layers announced, but the installed result is above the quota: deleted again
    (2, GIB, [_layer("a" * 64, 10), {"status": "success"}], GIB + 1, "resource_exhausted", "disk_quota_exceeded", False, True),
    # fits
    (2, GIB, [_layer("a" * 64, GIB // 2), {"status": "success"}], GIB // 2, None, None, True, False),
])
def test_pull_disk_quota(tmp_path, quota, used, events, size, expect_code, expect_msg, installed, deleted):
    gw = MockGateway()
    ol = MockOllama({"llama3.2:1b": D1})
    ol.sizes["llama3.2:1b"] = used
    ol.pull_events, ol.pull_size, ol.pull_delay = events, size, 0.02
    n = _pull_node(tmp_path, ol, gw, max_model_disk_gb=quota)
    try:
        n.cycle()
        start = time.monotonic()
        gw.send(cmd("p", "load_model", model={"name": "llama3.1:8b", "digest": PD}))
        n.cycle()
        assert n.wait_model_idle(10)
        r = gw.results["p"]
        if expect_code is None:
            assert r["ok"] and "llama3.1:8b" in ol.loaded
        else:
            assert not r["ok"] and r["error"]["code"] == expect_code and r["error"]["message"] == expect_msg
            assert "llama3.1:8b" not in ol.loaded
        assert ("llama3.1:8b" in ol.installed) == installed
        assert any(p == "/api/delete" for p, _ in ol.requests) == deleted
        pulls = [b for p, b in ol.requests if p == "/api/pull"]
        if expect_msg in ("disk_quota_unset",) or (expect_msg == "disk_quota_exceeded" and used >= quota * GIB):
            assert not pulls  # refused before Ollama is called
        else:
            assert pulls == [{"model": "llama3.1:8b", "stream": True}]
        if expect_msg == "disk_quota_exceeded" and not deleted and pulls:
            # SECURITY: stopped at the first layer report, not after the 20 progress lines that follow (CWE-400)
            assert time.monotonic() - start < 20 * 0.02
    finally:
        n.shutdown()
        gw.close()
        ol.close()


def test_pull_without_quota_logs_warning(tmp_path, caplog):
    gw, ol = MockGateway(), MockOllama({})
    try:
        with caplog.at_level("WARNING", logger="p2pnode"):
            n = _pull_node(tmp_path, ol, gw)
        assert any("max_model_disk_gb is 0" in r.getMessage() for r in caplog.records)
        n.shutdown()
    finally:
        gw.close()
        ol.close()
