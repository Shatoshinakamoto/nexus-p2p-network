"""Unit tests driven by the shared cross-language vectors (spec/vectors.json)."""
import base64
import json
import os
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from p2pnode import compression, config, crypto, models, policy, hardware  # noqa: E402
from p2pnode.executor import BACKEND_TIMING_FIELDS, MAX_TIMING_NS, RateLimiter, backend_timings, prepare_prompt  # noqa: E402

V = json.loads((pathlib.Path(__file__).parents[2] / "spec" / "vectors.json").read_text())


def test_peer_id():
    i = crypto.Identity(bytes.fromhex(V["peer_id"]["seed_hex"]))
    assert i.public_key.hex() == V["peer_id"]["public_key_hex"]
    assert i.peer_id == V["peer_id"]["peer_id"]


def test_auth_signature():
    a = V["auth"]
    i = crypto.Identity(bytes.fromhex(V["peer_id"]["seed_hex"]))
    sb = crypto.auth_bytes(bytes.fromhex(a["client_nonce_hex"]), bytes.fromhex(a["server_nonce_hex"]), a["gateway_id"])
    assert sb.hex() == a["signed_bytes_hex"]
    assert i.sign(sb).hex() == a["signature_hex"]


def _env():
    e = V["envelope"]
    return e, {"payload_b64": e["payload_b64"], "signature_hex": e["signature_hex"], "gateway_id": e["gateway_id"],
               "issued_at_unix": e["issued_at_unix"], "expires_at_unix": e["expires_at_unix"], "nonce_hex": e["nonce_hex"]}


@pytest.mark.parametrize("c", V["envelope_cases"]["cases"], ids=lambda c: c["name"])
def test_envelope_cases(c):
    """NODE-SPEC 3.1 parsing, shared with the other four nodes: each malformed field has its own error code, and the
    replay cache keys on the decoded nonce, so re-cased hex can't replay an envelope (CWE-294)."""
    ec = V["envelope_cases"]
    v = crypto.EnvelopeVerifier(ec["gateway_id"], bytes.fromhex(ec["gateway_public_key_hex"]))
    if "first" in c:
        assert v.verify({**ec["base"], **c["first"]}, now=ec["now"])["type"] == "health_check"
    env = {**ec["base"], **c["set"]}
    for k in c["remove"]:
        env.pop(k)
    try:
        got = "ok" if v.verify(env, now=ec["now"])["type"] == "health_check" else "wrong command"
    except crypto.EnvelopeError as e:
        got = e.code
    assert got == c["expect"]


def test_envelope_vector_and_failures():
    e, env = _env()
    pub = bytes.fromhex(e["gateway_public_key_hex"])
    assert crypto.envelope_bytes(e["gateway_id"], 1000, 1100, bytes.fromhex(e["nonce_hex"]),
                                 base64.b64decode(e["payload_b64"])).hex() == e["signed_bytes_hex"]
    v = crypto.EnvelopeVerifier("gw-1", pub)
    assert v.verify(env, now=1010)["type"] == "health_check"
    with pytest.raises(crypto.EnvelopeError) as x:
        v.verify(env, now=1010)
    assert x.value.code == "replay"

    def code(mod, now=1010, gid="gw-1"):
        vv = crypto.EnvelopeVerifier(gid, pub)
        with pytest.raises(crypto.EnvelopeError) as ex:
            vv.verify({**env, **mod}, now=now)
        return ex.value.code
    assert code({}, gid="other") == "untrusted_gateway"
    assert code({}, now=1100) == "expired"
    assert code({}, now=900) == "from_future"
    assert code({"expires_at_unix": 1500}) == "ttl_too_long"
    assert code({"signature_hex": "00" * 64}) == "bad_signature"
    assert code({"gateway_id": "gw-1", "payload_b64": base64.b64encode(b"{}").decode()}) == "bad_signature"
    assert code({"nonce_hex": "zz"}) == "invalid_argument"


@pytest.mark.parametrize("c", V["policy"], ids=lambda c: c["name"])
def test_policy_vectors(c):
    assert policy.authorize(c["policy"], c["request"], c["state"]) == c["expect"]


def test_default_catalog_matches_vectors():
    assert models.DEFAULT_CATALOG == V["default_catalog"]


@pytest.mark.parametrize("c", V["select"], ids=lambda c: c["name"])
def test_select_vectors(c):
    assert models.select_models(c["hardware"], None, c["max_models"]) == c["expect"]


def test_compression_vectors():
    c = V["compression"]
    out = compression.decompress_b64(c["gzip_b64"], 1 << 20)
    assert out.decode() == c["plain_utf8"] and compression.sha256_hex(out) == c["plain_sha256"]
    assert compression.decompress_b64(compression.compress_b64(b"abc"), 10) == b"abc"
    with pytest.raises(compression.CompressionError):
        compression.decompress_b64(c["bomb_gzip_b64"], c["bomb_limit"])
    with pytest.raises(compression.CompressionError):
        compression.decompress_b64("!!!", 10)
    with pytest.raises(compression.CompressionError):
        compression.decompress_b64(base64.b64encode(b"notgzip").decode(), 10)


def test_prepare_prompt_files_and_limits():
    cfg = {"max_decompressed_bytes": 1000, "max_prompt_bytes": 500}
    f = {"name": "a.txt", "gzip_b64": compression.compress_b64(b"filedata"), "sha256": compression.sha256_hex(b"filedata")}
    out = prepare_prompt({"prompt": "hi", "files": [f]}, cfg)
    assert "filedata" in out and out.startswith("hi")
    with pytest.raises(compression.CompressionError):
        prepare_prompt({"prompt": "hi", "files": [dict(f, sha256="0" * 64)]}, cfg)
    with pytest.raises(compression.CompressionError):
        prepare_prompt({"prompt": "x" * 600}, cfg)
    with pytest.raises(compression.CompressionError):
        prepare_prompt({"prompt": "  "}, cfg)


def test_rate_limiter():
    t = [0.0]
    r = RateLimiter(2, clock=lambda: t[0])
    assert r.allow() and r.allow() and not r.allow()
    t[0] = 30.0
    assert r.allow()


def test_config_validation(tmp_path):
    good = {"node_name": "n", "gateway_url": "http://x", "gateway_id": "g", "gateway_public_key_hex": "a" * 64}
    c = config.parse(json.dumps(good))
    assert c["max_loaded_models"] == 2 and c["tls"]["pin_sha256"] == ""
    for bad in ({}, {**good, "mode": "X"}, {**good, "gateway_url": "ftp://x"}, {**good, "gateway_public_key_hex": "zz"},
                {**good, "rate_limit_per_min": 0}):
        with pytest.raises(config.ConfigError):
            config.parse(json.dumps(bad))
    with pytest.raises(config.ConfigError):
        config.parse("not json")


def test_nvidia_smi_parse():
    g = hardware.parse_nvidia_smi("NVIDIA RTX 4090, 24564, 20000, 12, 45\ngarbage\n")
    assert len(g) == 1 and round(g[0]["vram_gb"]) == 24 and g[0]["temp_c"] == 45
    assert g[0]["vendor"] == "nvidia" and g[0]["backend"] == "cuda"


ROCM = ("device,Card Series,Card Model,Card Vendor,VRAM Total Memory (B),VRAM Total Used Memory (B),GPU use (%),"
        "Temperature (Sensor edge) (C)\ncard0,Radeon RX 7900 XTX,0x744c,Advanced Micro Devices,25753026560,"
        "1073741824,7,41\ngarbage,x\n")
WMI = "AMD Radeon RX 6800|4293918720|Advanced Micro Devices, Inc.|31.0.1\nMicrosoft Basic Display Adapter|0|Microsoft|10\n"


def test_rocm_smi_parse_mocked():
    g = hardware.parse_rocm_smi(ROCM)
    assert len(g) == 1 and g[0]["vendor"] == "amd" and g[0]["backend"] == "rocm"
    assert round(g[0]["vram_gb"]) == 24 and round(g[0]["vram_free_gb"]) == 23
    assert g[0]["util_pct"] == 7 and g[0]["temp_c"] == 41 and g[0]["model"] == "Radeon RX 7900 XTX"
    assert hardware.parse_rocm_smi("") == [] and hardware.parse_rocm_smi("a,b\n1,2\n") == []


def test_wmi_parse_mocked_amd_windows():
    g = hardware.parse_wmi(WMI)
    assert len(g) == 1 and g[0]["vendor"] == "amd" and g[0]["backend"] == "directml" and g[0]["driver"] == "31.0.1"


def test_vendor_neutral_helpers_and_apple():
    assert [hardware.vendor_from_text(x) for x in ("NVIDIA RTX", "Radeon RX", "Intel Arc", "Apple M2", "x")] == \
        ["nvidia", "amd", "intel", "apple", "other"]
    assert hardware.default_backend("amd") == "rocm" and hardware.default_backend("intel") == "vulkan"
    a = hardware.apple_gpu("Darwin", "arm64", 16)
    assert a[0]["backend"] == "metal" and a[0]["vram_gb"] == 12 and hardware.apple_gpu("Linux", "x86_64", 16) == []


def test_detect_override_infers_backend_from_vendor():
    hw = hardware.detect({"gpus": [{"vendor": "amd", "model": "RX 7900", "vram_gb": 24}], "ram_gb": 32, "cpu_cores": 8})
    assert hw["gpus"][0]["backend"] == "rocm"



# --- ollama_url policy (NODE-SPEC 10.1, SSRF defence CWE-918) ---
from p2pnode import netpolicy  # noqa: E402


@pytest.mark.parametrize("c", V["ollama_url"]["urls"], ids=lambda c: c["url"] or "<empty>")
def test_ollama_url_vectors(c):
    if c["expect"] == "ok":
        netpolicy.check_url(c["url"], c["allow_remote"])
    else:
        with pytest.raises(netpolicy.PolicyError):
            netpolicy.check_url(c["url"], c["allow_remote"])


@pytest.mark.parametrize("c", V["ollama_url"]["addresses"], ids=lambda c: f'{c["ip"]}-{c["scheme"]}-{c["allow_remote"]}')
def test_ollama_address_vectors(c):
    assert netpolicy.address_allowed(c["ip"], c["scheme"], c["allow_remote"]) == (c["expect"] == "allow")


def _cfg(**kw):
    base = {"node_name": "n", "gateway_url": "http://127.0.0.1:1", "gateway_id": "g", "gateway_public_key_hex": "0" * 64}
    base.update(kw)
    return json.dumps(base)


def test_config_rejects_metadata_ollama_url():
    with pytest.raises(config.ConfigError):
        config.parse(_cfg(ollama_url="http://169.254.169.254"))
    with pytest.raises(config.ConfigError):
        config.parse(_cfg(ollama_url="https://8.8.8.8", ollama_allow_remote="yes"))
    assert config.parse(_cfg(ollama_url="https://8.8.8.8", ollama_allow_remote=True))["ollama_allow_remote"] is True


def test_connect_checked_refuses_resolved_metadata(monkeypatch):
    # A name that passes the text check but resolves to a blocked address (DNS rebinding) must not be connected to.
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))])
    with pytest.raises(netpolicy.PolicyError):
        netpolicy.connect_checked("rebind.example", 80, "http", False, 1)


# --- Windows CPU utilisation math (NODE-SPEC 8.1) ---
@pytest.mark.parametrize("c", V["cpu_util_windows"], ids=lambda c: c["name"])
def test_cpu_util_windows_vectors(c):
    t = lambda x: (x["idle"], x["kernel"], x["user"])  # noqa: E731
    assert abs(hardware.cpu_util_from_times(t(c["prev"]), t(c["cur"])) - c["expect"]) < 1e-9


# --- RAM readings for resource admission (NODE-SPEC 8.2) ---
@pytest.mark.parametrize("c", V["meminfo"]["linux"], ids=lambda c: c["name"])
def test_meminfo_linux_vectors(c):
    assert hardware.parse_meminfo(c["text"]) == (c["expect"]["total_bytes"], c["expect"]["available_bytes"])


@pytest.mark.parametrize("c", V["meminfo"]["vm_stat"], ids=lambda c: c["name"])
def test_meminfo_vm_stat_vectors(c):
    assert hardware.parse_vm_stat(c["text"]) == c["expect_available_bytes"]


@pytest.mark.parametrize("c", V["meminfo"]["reading"], ids=lambda c: c["name"])
def test_meminfo_reading_vectors(c):
    pct, avail = hardware.ram_reading(c["total_bytes"], c["available_bytes"])
    assert abs(pct - c["expect"]["ram_util_pct"]) < 1e-9 and avail == c["expect"]["available_bytes"]


def test_ram_status_live_and_mem_free():
    pct, avail = hardware.ram_status(16 * 2**30)
    assert (avail == -1 and pct == 0.0) or (avail > 0 and 0.0 <= pct <= 100.0)
    gpus = [{"backend": "cuda", "vram_free_gb": 2.0}, {"backend": "rocm", "vram_free_gb": 1.0},
            {"backend": "metal", "vram_free_gb": 8.0}, {"backend": "directml", "vram_free_gb": 4.0}]
    assert hardware.mem_free_bytes(1000, 0, gpus) == 1000 + 3 * 2**30  # static VRAM values are not counted
    assert hardware.mem_free_bytes(1000, 600, []) == 600  # capped at the reported RAM (memory-limited Ollama)
    assert hardware.mem_free_bytes(-1, 600, gpus) == -1


def test_config_max_ram_util_pct():
    assert config.parse(_cfg())["max_ram_util_pct"] == 95
    assert config.parse(_cfg(max_ram_util_pct=100))["max_ram_util_pct"] == 100
    assert config.parse(_cfg(max_ram_util_pct=1.5))["max_ram_util_pct"] == 1.5
    for bad in (0, 0.5, 101, -1, "90", True, None, [90]):
        with pytest.raises(config.ConfigError):
            config.parse(_cfg(max_ram_util_pct=bad))


def test_config_load_limits_bounded(capsys):
    """CPU, GPU and temperature limits: never negative; above any reading = the bound, with a note (CWE-1284)."""
    for key, top in (("max_cpu_util_pct", 100), ("max_gpu_util_pct", 100), ("max_temp_c", 110)):
        for ok in (0, 80.5, top):
            assert config.parse(_cfg(**{key: ok}))[key] == ok
        assert capsys.readouterr().err == ""
        assert config.parse(_cfg(**{key: 950}))[key] == top
        assert key in capsys.readouterr().err
        for bad in (-1, "90", True, None, [90], float("nan")):
            with pytest.raises(config.ConfigError):
                config.parse(_cfg(**{key: bad}))


def test_cpu_sampler_keeps_last_and_throttles():
    seq = iter([(0, 0, 0), (50, 80, 20), (40, 90, 20), (90, 190, 20)])
    s = hardware.CpuSampler(lambda: next(seq))
    assert s.pct(0.0) == 0.0
    assert s.pct(0.1) == 0.0  # too soon: no read
    assert s.pct(2.0) == 50.0
    assert s.pct(4.0) == 50.0  # backwards counter keeps last
    assert s.pct(6.0) == 50.0


@pytest.mark.skipif(os.name != "nt", reason="Windows GetSystemTimes path")
def test_windows_cpu_util_live():
    import threading
    import time
    hardware.cpu_util_pct()
    stop = time.monotonic() + 1.5
    def spin():
        while time.monotonic() < stop:
            pass
    ts = [threading.Thread(target=spin) for _ in range(os.cpu_count() or 1)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    got = hardware.cpu_util_pct()
    assert 0 < got <= 100


# --- Output-token cap (NODE-SPEC 7, vectors max_tokens; CWE-770) ---
from p2pnode.executor import OptionsError, output_token_limit  # noqa: E402


@pytest.mark.parametrize("c", V["max_tokens"], ids=lambda c: c["name"])
def test_max_tokens_vectors(c):
    if c["expect"] == "invalid_argument":
        with pytest.raises(OptionsError):
            output_token_limit(c["options"], c["limit"])
    else:
        got = output_token_limit(c["options"], c["limit"])
        assert got == c["expect"] and type(got) is int


def test_max_tokens_absent_options_and_non_object():
    assert output_token_limit(None, 7) == 7
    for bad in ([], "x", 3):
        with pytest.raises(OptionsError):
            output_token_limit(bad, 7)


def test_config_max_output_tokens():
    assert config.parse(_cfg())["max_output_tokens"] == 4096
    assert config.parse(_cfg(max_output_tokens=256))["max_output_tokens"] == 256
    assert config.parse(_cfg(max_output_tokens=256.0))["max_output_tokens"] == 256
    for bad in (0, -1, 1.5, "4096", True, None, 1048577, [4096]):
        with pytest.raises(config.ConfigError):
            config.parse(_cfg(max_output_tokens=bad))


# ---- NODE-SPEC 11: lifecycle (vectors "backoff") ----
from p2pnode import lifecycle  # noqa: E402


@pytest.mark.parametrize("c", V["backoff"]["delay"])
def test_backoff_delay_vectors(c):
    assert lifecycle.backoff_delay(c["backoff_s"], c["r"]) == pytest.approx(c["delay_s"], abs=1e-9)


@pytest.mark.parametrize("c", V["backoff"]["next"])
def test_next_backoff_vectors(c):
    assert lifecycle.next_backoff(c["backoff_s"]) == c["next_s"]


@pytest.mark.parametrize("c", V["backoff"]["retry"])
def test_retryable_vectors(c):
    assert lifecycle.retryable(c["status"]) is c["retry"]


def test_lifecycle_constants_match_vectors():
    b = V["backoff"]
    assert lifecycle.ATTEMPTS == b["attempts"]
    assert list(lifecycle.RETRY_DELAYS_S) == b["retry_delays_s"]
    assert lifecycle.SHUTDOWN_GRACE_S == b["shutdown_grace_s"]
    for _ in range(200):  # jitter stays within [b/2, b)
        assert 30.0 <= lifecycle.jittered(60.0) < 60.0


def test_send_with_retry(monkeypatch):
    monkeypatch.setattr(lifecycle.time, "sleep", lambda s: None)

    class E(Exception):
        def __init__(self, status):
            super().__init__(status)
            self.status = status

    def runner(statuses, stopping=lambda: False):
        calls = []

        def send():
            calls.append(1)
            s = statuses[len(calls) - 1] if len(calls) <= len(statuses) else None
            if s is not None:
                raise E(s)
            return "ok"
        try:
            return lifecycle.send_with_retry(send, lambda e: e.status, stopping), len(calls)
        except E as e:
            return e.status, len(calls)

    assert runner([503]) == ("ok", 2)            # one retry after 5xx
    assert runner([0, 429]) == ("ok", 3)         # network error, then 429, then success
    assert runner([503, 503, 503]) == (503, 3)   # at most 3 attempts
    assert runner([404]) == (404, 1)             # 4xx is final
    assert runner([401]) == (401, 1)
    assert runner([503], stopping=lambda: True) == (503, 1)  # never retried during shutdown


# ---- NODE-SPEC 4.1: model disk quota (vectors "pull_quota") ----
from p2pnode import pull_quota  # noqa: E402


@pytest.mark.parametrize("c", V["pull_quota"], ids=lambda c: c["name"])
def test_pull_quota_vectors(c):
    """Every case runs start, feed per progress object, then finish, and must stop with the same verdict at the same
    event as the shared vectors (the same check runs in all five nodes)."""
    q = pull_quota.PullQuota(c["quota_bytes"], c["used_bytes"])
    verdict, at = q.start(), None
    if not verdict:
        for i, ev in enumerate(c["events"]):
            verdict = q.feed(ev)
            if verdict:
                at = i
                break
    if not verdict:
        verdict = q.finish(c["used_after"])
    assert (verdict or "ok", at) == (c["expect"], c["stop_at"])


def test_pull_quota_sizes_and_config():
    # quota_bytes floors; used_bytes skips missing, negative, boolean and non-numeric sizes and caps huge ones.
    assert pull_quota.quota_bytes(1.5) == 1610612736 and pull_quota.quota_bytes(0) == 0
    assert pull_quota.used_bytes([{"size": 10}, {"size": -5}, {"size": True}, {"size": "9"}, {}, {"size": 2.7}]) == 12
    assert pull_quota.used_bytes([{"size": 1e300}]) == 1 << 51
    assert config.parse(_cfg())["max_model_disk_gb"] == 0
    assert config.parse(_cfg(max_model_disk_gb=2.5))["max_model_disk_gb"] == 2.5
    assert config.parse(_cfg(max_model_disk_gb=1048576))["max_model_disk_gb"] == 1048576
    # SECURITY: a typo must not silently lift or break the quota (CWE-1287).
    for bad in (-1, 1048577, "10", True, None, [10]):
        with pytest.raises(config.ConfigError):
            config.parse(_cfg(max_model_disk_gb=bad))
@pytest.mark.parametrize("value,want", [
    (1500000, 1500000), (0, 0), (MAX_TIMING_NS, MAX_TIMING_NS), (2.5e9, 2500000000),
    (-1, None), (1.5, None), (MAX_TIMING_NS + 1, None), (2.0**54, None), (float("inf"), None), (float("nan"), None),
    ("1500000", None), (True, None), (False, None), (None, None), ({"ns": 1}, None), ([1], None),
])
def test_backend_timings_bounds(value, want):
    """NODE-SPEC 3.3: only whole numbers in [0, 2^53-1] are forwarded, as integers; the rest is left out (CWE-20)."""
    got = backend_timings({f: value for f in BACKEND_TIMING_FIELDS})
    if want is None:
        assert got == {}
    else:
        assert got == {f: want for f in BACKEND_TIMING_FIELDS}
        assert all(type(v) is int for v in got.values())


def test_backend_timings_without_final_chunk():
    assert backend_timings(None) == {} and backend_timings("done") == {} and backend_timings({"done": True}) == {}
