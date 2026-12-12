"""CLI entry point: python -m p2pnode --config node.json [--once] [--print-capabilities] [--version]"""
import argparse
import json
import logging
import os
import signal
import sys
import threading
import time

from . import logjson
from .config import VERSION, ConfigError, load


def main(argv=None):
    ap = argparse.ArgumentParser(prog="p2pnode", description="P2P-AI node daemon (Python)")
    ap.add_argument("--config")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--print-capabilities", action="store_true")
    ap.add_argument("--version", action="store_true")
    ap.add_argument("--log-json", action="store_true", help="write logs as one JSON object per line on stderr (also P2P_NODE_LOG_JSON=1)")
    ap.add_argument("--discover", action="store_true", help="list gateways found through the discovery directories, ranked by latency, and exit (needs discovery=suggest)")
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    if a.version:
        print("p2pnode-python " + VERSION)
        return 0
    logjson.configure(logjson.wanted(a.log_json))  # SECURITY: JSON mode escapes control chars (CWE-117)
    try:
        cfg = load(a.config)
    except ConfigError as e:
        print("config error:", e, file=sys.stderr)
        return 2
    if a.discover:
        # Suggest mode only: list, never connect (docs/features/node-discovery.md).
        if cfg["discovery"] not in ("suggest", "auto"):
            print('discovery is off: set "discovery": "suggest" and "discovery_directories" in the config', file=sys.stderr)
            return 2
        from . import discovery
        ranked, rejected = discovery.discover(cfg)
        print(json.dumps({"gateways": ranked, "rejected": rejected}, indent=1))
        return 0
    base = cfg  # the config as written (no gateway yet): every re-selection starts from it
    current = ""
    if cfg["discovery"] == "auto":
        cfg, current = _pick_gateway(base)
    from .keyfile import KeyFileError
    from .node import Node
    from .toolhost import ToolHostError
    while True:
        try:
            node = Node(cfg)
        except (KeyFileError, ToolHostError) as e:
            # An unsafe or malformed identity key file, or workspace tools that cannot start (mcp_host), stop the node
            # like a bad config (exit 2, the C++ and Go nodes' rule): tools are never silently missing.
            print("config error:", e, file=sys.stderr)
            return 2
        if a.print_capabilities:
            print(json.dumps(node.capabilities(), indent=1))
            if node.tools is not None:
                node.tools.close()
            return 0
        switched = threading.Event()
        if base["discovery"] == "auto" and not a.once:
            threading.Thread(target=_watch_gateway, args=(base, current, node, switched), daemon=True).start()
        # NODE-SPEC 11: SIGINT and SIGTERM (Windows: Ctrl+C, and Ctrl+Break as SIGBREAK) start a graceful shutdown.
        # The handler only sets an event, so it is safe whatever the main thread is doing.
        for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), lambda *_, n=node: n.shutdown())
        code = node.run(once=a.once)
        if not node.drained:
            # Jobs still blocked in Ollama after the grace period: exit now instead of joining their threads, so shutdown
            # stays bounded (NODE-SPEC 11 step 3). Their connections close with the process.
            logging.shutdown()
            sys.stdout.flush()
            os._exit(code)
        if not switched.is_set():
            return code
        cfg, current = _pick_gateway(base)


RESELECT_EVERY_S = 900.0  # an auto-mode node looks at the discovery directories again every 15 minutes


def _pick_gateway(base):
    """base with the best open gateway filled in; retries with backoff (5 s doubling to 5 min) until one qualifies."""
    from . import discovery
    wait = 5.0
    while True:
        try:
            cfg, pick = discovery.resolve_auto(base)
            logging.info("discovery auto: gateway %s (%.0f ms)", pick["gateway_id"], pick["median_ms"])
            return cfg, pick["gateway_id"]
        except discovery.AutoError as e:
            logging.warning("discovery auto: %s; retrying in %.0f s", e, wait)
            time.sleep(wait)
            wait = min(wait * 2, 300.0)


def _watch_gateway(base, current, node, switched, every=None):
    """Re-checks discovery while the node runs; a clearly better open gateway (or the loss of the current one) stops the node
    cleanly (running jobs are answered unavailable, as on any shutdown) so main joins the better one. A failed discovery
    never switches."""
    from . import discovery
    while not node.stop.wait(RESELECT_EVERY_S if every is None else every):
        try:
            _, pick, changed = discovery.reselect_auto(base, current)
        except discovery.AutoError:
            continue
        if changed:
            logging.info("discovery auto: switching to gateway %s (%.0f ms)", pick["gateway_id"], pick["median_ms"])
            switched.set()
            node.shutdown()
            return


if __name__ == "__main__":
    sys.exit(main())
