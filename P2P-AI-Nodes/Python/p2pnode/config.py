"""Node configuration (NODE-SPEC section 10). Validates every field; unknown keys are ignored, bad values rejected."""
import json
import os
import sys

from . import netpolicy, reach, selftrain

VERSION = "0.1.0"
MODES = ("PUBLIC", "PRIVATE", "TRUSTED", "ADMIN_ONLY", "DISABLED")
HARD_MAX_MODELS = 2
# Upper bound for max_output_tokens (NODE-SPEC section 7): far above any model's context, low enough to stop typos.
MAX_OUTPUT_TOKENS_CAP = 1048576
# Upper bound for max_model_disk_gb (NODE-SPEC section 4.1): 2^50 bytes, far above any disk.
MAX_MODEL_DISK_GB = 1048576

DEFAULTS = {
    "node_name": "", "gateway_url": "", "gateway_id": "", "gateway_public_key_hex": "",
    "identity_key_file": "node.key", "enroll_token_file": "", "platform_file": "", "sandbox_socket": "", "gateway_dial": "",
    # Project copies (workspace.py): off unless workspace_root is set; workspace_max_bytes caps all copies together.
    "workspace_root": "", "workspace_max_bytes": 2 << 30, "ollama_url": "http://127.0.0.1:11434",
    "ollama_allow_remote": False, "mode": "PUBLIC",
    "max_loaded_models": 2, "allowed_models": [], "allow_pull": False, "max_model_disk_gb": 0, "auto_load": False, "serve_public_network": False, "serve_master": False, "max_context_tokens": 8192,
    "discovery": "off", "discovery_directories": [], "discovery_denylist": [], "discovery_allow_regions": [], "discovery_require_terms": False, "discovery_probes": 5,
    "max_gpu_util_pct": 95.0, "max_cpu_util_pct": 95.0, "max_temp_c": 85.0, "max_ram_util_pct": 95.0,
    "heartbeat_interval_s": 5.0,
    "rate_limit_per_min": 60, "max_concurrent_jobs": 2, "compress_min_bytes": 1024, "compress_results": True,
    "max_decompressed_bytes": 16 * 1024 * 1024, "max_prompt_bytes": 1024 * 1024, "max_output_tokens": 4096,
    "tls": {"ca_file": "", "client_cert_file": "", "client_key_file": "", "pin_sha256": ""},
    "status_listen": "127.0.0.1:8081", "hardware": {"cpu_cores": 0, "ram_gb": 0, "gpus": []},
    # Idle-time self-training (selftrain.py, ADR-023): the operator's opt-in with its caps; off by default.
    "self_training": selftrain.DEFAULTS,
    # The node's own relay dial (reach.py, ADR-026 phase 2b): relays for a gateway_url that is a relay name; off when
    # empty. Replaces a separate `p2preach dial` process and gateway_dial.
    "reach": reach.DEFAULTS,
    # Workspace tools (toolhost.py, tools_v1): the fs-workspace toolkit under Node.js 22.13+; off by default and only
    # with workspace_root set. Keys and ranges as the Go node's mcp_host block.
    "mcp_host": {"enabled": False, "node_path": "", "read_only": False, "call_timeout_s": 30, "max_concurrent": 4,
                 "max_output_bytes": 1 << 20, "network_isolation": "auto"},
}


class ConfigError(ValueError):
    pass


def _is_hex(s, n):
    return isinstance(s, str) and len(s) == n and all(c in "0123456789abcdef" for c in s)


def validate(cfg):
    auto = cfg.get("discovery") == "auto"
    if auto:
        # SECURITY: auto mode joins discovered open gateways tokenless; a fixed gateway or token must not be set, so no
        # credential can reach a gateway the operator did not name (CWE-522).
        if not isinstance(cfg["node_name"], str) or not cfg["node_name"]:
            raise ConfigError("node_name is required")
        for k in ("gateway_url", "gateway_id", "gateway_public_key_hex", "enroll_token_file"):
            if cfg[k] != "":
                raise ConfigError(f"{k} must be empty when discovery is auto")
    else:
        for k in ("node_name", "gateway_url", "gateway_id"):
            if not isinstance(cfg[k], str) or not cfg[k]:
                raise ConfigError(f"{k} is required")
        if not cfg["gateway_url"].startswith(("http://", "https://")):
            raise ConfigError("gateway_url must be http(s)")
    if not isinstance(cfg["ollama_allow_remote"], bool):
        raise ConfigError("ollama_allow_remote must be true or false")
    try:
        # SECURITY: NODE-SPEC 10.1 ollama_url policy; refuse metadata/remote endpoints at startup (CWE-918).
        netpolicy.check_url(cfg["ollama_url"], cfg["ollama_allow_remote"])
    except netpolicy.PolicyError as e:
        raise ConfigError(str(e)) from e
    if not auto and not _is_hex(cfg["gateway_public_key_hex"].lower(), 64):
        raise ConfigError("gateway_public_key_hex must be 64 hex chars")
    if cfg["mode"] not in MODES:
        raise ConfigError("mode invalid")
    if not (0 <= int(cfg["max_loaded_models"])):
        raise ConfigError("max_loaded_models must be >= 0")
    for k in ("max_context_tokens", "rate_limit_per_min", "max_concurrent_jobs", "compress_min_bytes",
              "max_decompressed_bytes", "max_prompt_bytes"):
        if int(cfg[k]) <= 0:
            raise ConfigError(f"{k} must be > 0")
    mot = cfg["max_output_tokens"]
    # SECURITY: strict whole number (bool is an int subclass in Python; 4096.0 is the same JSON number as 4096, as in
    # the other four nodes) so a typo cannot lift or disable the output cap (CWE-770, CWE-1287).
    if isinstance(mot, float) and mot.is_integer():
        mot = cfg["max_output_tokens"] = int(mot)
    if isinstance(mot, bool) or not isinstance(mot, int) or not 1 <= mot <= MAX_OUTPUT_TOKENS_CAP:
        raise ConfigError(f"max_output_tokens must be a whole number from 1 to {MAX_OUTPUT_TOKENS_CAP}")
    mru = cfg["max_ram_util_pct"]
    # SECURITY: a number from 1 to 100 only; a string, boolean or 0 would silently disable or break the RAM check
    # that refuses gateway overcommit (NODE-SPEC section 4; CWE-1287, CWE-770). 100 turns the check off on purpose.
    if isinstance(mru, bool) or not isinstance(mru, (int, float)) or not 1 <= mru <= 100:
        raise ConfigError("max_ram_util_pct must be a number from 1 to 100")
    # SECURITY: numbers only and never negative. A value no reading reaches (above 100 %, above 110 degrees C) used to
    # switch the check off without a word (CWE-1284, CWE-770); it becomes the bound and is reported, so a node with such
    # a file still starts after an update. 100 % stays the way to switch a check off.
    for key, top in (("max_cpu_util_pct", 100), ("max_gpu_util_pct", 100), ("max_temp_c", 110)):
        val = cfg[key]
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not val >= 0:
            raise ConfigError(f"{key} must be a number from 0 to {top}")
        if val > top:
            print(f"config: {key} is above {top}, which no reading reaches; using {top}. Please correct the config file.",
                  file=sys.stderr)
            cfg[key] = top
    mdq = cfg["max_model_disk_gb"]
    # SECURITY: the model disk quota bounds what a gateway can make the node download (NODE-SPEC section 4.1;
    # CWE-400, CWE-770). A number only: a string or boolean must not silently change it. 0 = no quota, so pulls are
    # refused (deny by default).
    if isinstance(mdq, bool) or not isinstance(mdq, (int, float)) or not 0 <= mdq <= MAX_MODEL_DISK_GB:
        raise ConfigError(f"max_model_disk_gb must be a number from 0 to {MAX_MODEL_DISK_GB}")
    if float(cfg["heartbeat_interval_s"]) <= 0:
        raise ConfigError("heartbeat_interval_s must be > 0")
    if not isinstance(cfg["allowed_models"], list):
        raise ConfigError("allowed_models must be a list")
    if not isinstance(cfg["auto_load"], bool):
        raise ConfigError("auto_load must be true or false")
    # SECURITY: strict type check so a string such as "false" cannot turn public-network serving on (CWE-20).
    if not isinstance(cfg["serve_public_network"], bool):
        raise ConfigError("serve_public_network must be true or false")
    # ADR-032 M5: work from the P2P-AI master gateway (origin "master"); default true (opt-out), strict boolean.
    if not isinstance(cfg["serve_master"], bool):
        raise ConfigError("serve_master must be true or false")
    from . import discovery  # lazy: only the discovery keys are checked here
    try:
        discovery.validate_config(cfg)
    except discovery.DiscoveryConfigError as e:
        raise ConfigError(str(e)) from e
    from .httpx import parse_pins  # lazy, like discovery above
    try:
        # SECURITY: a malformed pin or backup pin is a config error, never silently "no pin" (CWE-295).
        parse_pins(cfg["tls"].get("pin_sha256") if isinstance(cfg["tls"], dict) else None)
    except ValueError as e:
        raise ConfigError(str(e)) from e
    if not isinstance(cfg["enroll_token_file"], str):
        raise ConfigError("enroll_token_file must be a string")
    if not isinstance(cfg["platform_file"], str):
        raise ConfigError("platform_file must be a string")
    gd = cfg["gateway_dial"]
    # SECURITY: gateway_dial (Python node, ADR-026 / ADR-028 phase 3) is where the gateway connection's TCP goes, for
    # a local forwarder such as `p2preach dial` that carries it to a gateway behind NAT. Loopback only, so it cannot
    # point the node at the LAN or the internet (CWE-441, CWE-918); https only, and TLS still checks the gateway_url host
    # name, CA and pins end to end, so the forwarder and the relay see no token or prompt (CWE-319, CWE-295).
    if not isinstance(gd, str):
        raise ConfigError("gateway_dial must be a string")
    if gd:
        if not parse_dial(gd):
            raise ConfigError("gateway_dial must be 127.0.0.1:PORT, [::1]:PORT or localhost:PORT")
        if auto:
            raise ConfigError("gateway_dial must be empty when discovery is auto")
        if not cfg["gateway_url"].startswith("https://"):
            raise ConfigError("gateway_dial needs an https:// gateway_url")
    try:
        # SECURITY: relay URLs are allow-listed https URLs to public hosts (CWE-918), only for a relay-name gateway_url
        # (CWE-441); TLS to the relay is verified and the node's own TLS runs end to end inside (reach.py, CWE-295).
        cfg["reach"] = reach.validate(cfg["reach"], cfg["gateway_url"])
    except reach.ReachError as e:
        raise ConfigError(str(e)) from e
    if cfg["reach"]["relays"] or cfg["reach"]["rendezvous"]:
        if auto:
            raise ConfigError("reach.relays must be empty when discovery is auto")
        if gd:
            raise ConfigError("use reach.relays or gateway_dial, not both")
    s = cfg["sandbox_socket"]
    # SECURITY: the p2psandbox runner's Unix socket (docs/features/sandbox-runner.md). Empty (default) refuses every
    # run_job (NIST CM-7). An absolute path of at most 100 bytes (the sun_path limit), normalised, so a relative path
    # cannot resolve against an unexpected working directory (CWE-73).
    if not isinstance(s, str) or (s and (not s.startswith("/") or len(s) > 100 or "\0" in s)):
        raise ConfigError("sandbox_socket must be an absolute path of at most 100 bytes")
    if s:
        cfg["sandbox_socket"] = os.path.normpath(s)
    wr, wmax = cfg["workspace_root"], cfg["workspace_max_bytes"]
    # SECURITY: project copies hold gateway users' files on this computer, so they are off unless the operator names
    # an absolute folder (NIST CM-7; a relative path could resolve somewhere unexpected, CWE-73), and all copies
    # together stay under a whole-number byte cap from 1 MiB to 1 TiB (CWE-400, CWE-770; a string or bool must not
    # silently change it, CWE-1287).
    if not isinstance(wr, str) or "\x00" in wr or len(wr) > 4096 or (wr and not os.path.isabs(wr)):
        raise ConfigError("workspace_root must be empty or an absolute path")
    if isinstance(wmax, float) and wmax.is_integer():
        wmax = cfg["workspace_max_bytes"] = int(wmax)
    if isinstance(wmax, bool) or not isinstance(wmax, int) or not (1 << 20) <= wmax <= (1 << 40):
        raise ConfigError("workspace_max_bytes must be a whole number from 1048576 to 1099511627776")
    if wr:
        cfg["workspace_root"] = os.path.normpath(wr)
    try:
        # SECURITY: the mcp_host block is checked whether or not it is enabled; values outside their range are config
        # errors, never clamped (CWE-1287). The toolkit edits project copies, so it needs workspace_root (NIST CM-7).
        from . import toolhost
        cfg["mcp_host"] = toolhost.validate(cfg.get("mcp_host"))
    except ValueError as e:
        raise ConfigError(str(e)) from e
    if cfg["mcp_host"]["enabled"] and not cfg["workspace_root"]:
        raise ConfigError("mcp_host needs a workspace_root")
    try:
        # SECURITY: the self_training block is checked whether or not it is enabled; a value outside its range is a
        # config error, never clamped, so a typo cannot lift a cap on idle work (CWE-1287, CWE-770).
        cfg["self_training"] = selftrain.validate(cfg["self_training"])
    except ValueError as e:
        raise ConfigError(str(e)) from e
    return cfg


def parse_dial(value):
    """``(host, port)`` for a loopback ``gateway_dial`` value, else None.

    Accepts ``127.0.0.1:PORT``, ``[::1]:PORT`` and ``localhost:PORT`` with PORT 1-65535; nothing else (an allow-list,
    CWE-20). ``localhost`` is mapped to 127.0.0.1 so no name lookup can send the connection elsewhere (CWE-350)."""
    if not isinstance(value, str):
        return None
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdigit() or len(port) > 5 or not 1 <= int(port) <= 65535:
        return None
    if host in ("127.0.0.1", "localhost"):
        return ("127.0.0.1", int(port))
    if host == "[::1]":
        return ("::1", int(port))
    return None


MAX_PLATFORM_BYTES = 16384


def read_platform(path):
    """Read the capability record v1 from ``path`` (config ``platform_file``, NODE-SPEC section 10).

    Returns None when ``path`` is empty, else the decoded JSON object, sent as ``platform`` in
    capabilities. Only the shape is checked here (an object whose ``capabilities_version`` is 1);
    the gateway validates every field, because the record is a routing hint it does not trust.
    Security: the read is bounded to 16384 bytes (CWE-770) and any problem is a config error, so the
    node fails closed at start-up (CWE-20).
    """
    if not path:
        return None
    try:
        with open(path, "rb") as f:
            # SECURITY: read one byte past the limit so an oversized file is detected without
            # reading all of it into memory (CWE-770).
            data = f.read(MAX_PLATFORM_BYTES + 1)
    except OSError as e:
        raise ConfigError("cannot read platform_file") from e
    if len(data) > MAX_PLATFORM_BYTES:
        raise ConfigError("platform_file is larger than 16384 bytes")
    try:
        rec = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ConfigError("platform_file must hold a JSON object") from e
    if not isinstance(rec, dict):
        raise ConfigError("platform_file must hold a JSON object")
    ver = rec.get("capabilities_version")
    # bool is a subclass of int in Python: true must not pass as version 1.
    if isinstance(ver, bool) or not isinstance(ver, (int, float)) or ver != 1:
        raise ConfigError("platform_file capabilities_version must be 1")
    return rec


def read_enroll_token(path):
    """Read the gateway enrollment token from ``path`` (config ``enroll_token_file``).

    Returns "" when ``path`` is empty (gateway does not require one, e.g. a local NodeBridge).
    Security: the token is a secret, so it lives in its own file (for example a Docker secret),
    never in the JSON config (CWE-798). It must be 16-512 visible ASCII characters, which also
    keeps it from injecting into the Authorization header (CWE-113). Fails closed.
    """
    if not path:
        return ""
    try:
        with open(path, "r", encoding="ascii") as f:
            tok = f.read().strip()
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError("cannot read enroll_token_file") from e
    if not 16 <= len(tok) <= 512 or any(not 0x21 <= ord(c) <= 0x7E for c in tok):
        raise ConfigError("enroll_token_file must contain a 16-512 character token")
    return tok


def parse(text):
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as e:
        raise ConfigError(f"invalid json: {e}") from e
    if not isinstance(raw, dict):
        raise ConfigError("config must be an object")
    cfg = json.loads(json.dumps(DEFAULTS))
    for k, v in raw.items():
        if k in ("tls", "hardware") and isinstance(v, dict):
            cfg[k].update(v)
        elif k == "self_training":
            try:
                # Laid over the defaults key by key, so enabling it with only the switch keeps every default cap.
                cfg[k] = selftrain.merge(v)
            except ValueError as e:
                raise ConfigError(str(e)) from e
        elif k in cfg:
            cfg[k] = v
    cfg["gateway_public_key_hex"] = str(cfg["gateway_public_key_hex"]).lower()
    return validate(cfg)


def load(path):
    path = path or os.environ.get("P2P_NODE_CONFIG")
    if not path:
        raise ConfigError("--config or P2P_NODE_CONFIG required")
    try:
        with open(path, "r", encoding="utf-8") as f:
            cfg = parse(f.read())
    except OSError as e:
        raise ConfigError(f"cannot read config: {e}") from e
    base = os.path.dirname(os.path.abspath(path))
    if not os.path.isabs(cfg["identity_key_file"]):
        cfg["identity_key_file"] = os.path.join(base, cfg["identity_key_file"])
    if cfg["enroll_token_file"] and not os.path.isabs(cfg["enroll_token_file"]):
        cfg["enroll_token_file"] = os.path.join(base, cfg["enroll_token_file"])
    if cfg["platform_file"] and not os.path.isabs(cfg["platform_file"]):
        cfg["platform_file"] = os.path.join(base, cfg["platform_file"])
    return cfg
