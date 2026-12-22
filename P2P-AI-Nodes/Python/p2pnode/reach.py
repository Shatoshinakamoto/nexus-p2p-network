"""reach.py: the Python node's own relay dial (ADR-026 phase 2b, part 1), so no ``p2preach`` binary is needed beside it.

Where it fits: a gateway behind NAT is reached as ``https://<gateway id>.reach.p2p-ai.invalid:PORT`` through one of its
relays (docs/features/nat-traversal-design.md, section 4.6). Until now the Python node pointed ``gateway_dial`` at a
separate ``p2preach dial`` process. With the config block ``reach`` the node runs the same forwarder in-process:
:class:`RelayForwarder` listens on a loopback port, and for each local connection opens a verified TLS connection to a
relay, sends ``DIAL <gateway id> <port>``, waits for ``OK`` and then copies bytes both ways. The node's own TLS (CA,
host name = the relay name, pins) runs end to end inside, exactly as with ``p2preach dial``; the relay sees only
ciphertext and the gateway id. Wire format: P2P-AI-Nodes/Go/internal/reach/relayproto.go (``DIAL`` line, ``OK`` or
``ERR <code>`` answer, lines of at most 256 bytes).

Inputs / trust boundaries: relay URLs come from the operator's config (or a signed discovery advertisement); the relay
is semi-trusted (its certificate is verified, but it may lie or stall); local connections come only from loopback.
Outputs: a loopback ``(host, port)`` for :class:`p2pnode.httpx.Http`'s ``dial``; log lines with outcome, path, byte
counts and duration, never an address or a relay answer beyond a short allow-listed error code (CWE-532, CWE-117).

Security controls:
  - CWE-918: relay URLs are ``https`` with no userinfo, path, query or fragment; a literal address must be public
    unless ``allow_private_relay`` (LAN relays, tests); a relay URL can never be a relay name.
  - CWE-295, NIST SC-8: TLS 1.2 minimum to the relay with full verification (system roots or the operator's
    ``reach.ca_file``); the inner TLS to the gateway is the node's normal one (httpx.Http), never weakened.
  - CWE-441: the listener binds 127.0.0.1 on a random port only, so it cannot act as a relay for the LAN; the gateway
    id and port are fixed at start, so a local caller cannot pick another destination.
  - CWE-400, CWE-770: at most 64 local connections at once; a deadline covers connect, handshake and the relay's
    answer; the answer line is bounded; an idle spliced connection is closed after 5 minutes.
  - Fail closed: a refused or failed relay closes the local connection; nothing falls back to a plain connection.

Dependencies: the Python standard library only (socket, ssl, threading); no new package.
"""
import ipaddress
import logging
import re
import socket
import ssl
import threading
import time
import urllib.parse

log = logging.getLogger("p2pnode.reach")

#: Every relay name ends with this (``.invalid`` never resolves on the internet, RFC 6761); matches the Go agent.
REACH_SUFFIX = ".reach.p2p-ai.invalid"
MAX_RELAYS = 4
MAX_LINE = 256  # first line of a relay answer (relayproto.go maxLine)
MAX_LOCAL_CONNS = 64
DIAL_TIMEOUT_S = 15.0  # per relay: TCP connect, TLS handshake and the answer (Go Dialer default)
IDLE_TIMEOUT_S = 300.0  # a spliced connection silent this long in both directions is closed (Go Splice)

_GATEWAY_ID = re.compile(r"^[0-9a-f]{40}$")
ERR_CODE = re.compile(r"^[a-z_]{1,32}$")  # relay error codes; anything else is shown as "unknown"
_ERR_CODE = ERR_CODE


class ReachError(ValueError):
    """A reach configuration value is not allowed."""


class RelayRefused(OSError):
    """The relay answered ``ERR <code>``; ``code`` is an allow-listed word or ``unknown``."""

    def __init__(self, code):
        super().__init__(f"relay refused the dial: {code}")
        self.code = code


def relay_name(gateway_id):
    """The host name nodes dial for a gateway reached through a relay (also the QUIC server name)."""
    return gateway_id + REACH_SUFFIX


def parse_relay_name(host):
    """The 40-hex gateway id of a relay name (``<id>.reach.p2p-ai.invalid``), or None.

    :param host: a host name (str); case and one trailing dot are ignored, as in the Go agent.
    """
    if not isinstance(host, str):
        return None
    h = host.lower()
    if h.endswith("."):
        h = h[:-1]
    if not h.endswith(REACH_SUFFIX):
        return None
    gid = h[: -len(REACH_SUFFIX)]
    return gid if _GATEWAY_ID.match(gid) else None


def _addr_allowed(ip, allow_private):
    """Public unicast only, unless ``allow_private`` (then private and loopback too); never unspecified, multicast or
    link-local, so the cloud metadata address is never a relay (CWE-918). Mirrors reach.AddrAllowed in Go."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved:
        return False
    cgnat = isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10")
    if ip.is_private or ip.is_loopback or cgnat:
        return allow_private
    return ip.is_global


def parse_relay_url(raw, allow_private=False):
    """Turn a relay URL (``https://relay.example.org/`` or with a port) into ``(host, port)``.

    :param raw: the URL (str).
    :param allow_private: allow a private or loopback literal address (LAN relays, tests).
    :returns: ``(host, port)``; ``host`` is lower-case and is also the TLS server name.
    :raises ReachError: for anything but a plain https URL to an allowed host.

    Security: an allow-list of URL parts (CWE-20, CWE-918); the same rules as reach.ParseRelayURL in Go.
    """
    if not isinstance(raw, str) or len(raw) > 512:
        raise ReachError("bad relay URL")
    try:
        u = urllib.parse.urlsplit(raw)
        port = u.port
    except ValueError as e:
        raise ReachError("bad relay URL") from e
    if (u.scheme != "https" or u.username is not None or u.password is not None or u.query or u.fragment
            or u.path not in ("", "/") or not u.hostname):
        raise ReachError("bad relay URL")
    host = u.hostname.lower()
    if port is None:
        port = 443
    if not 1 <= port <= 65535:
        raise ReachError("bad relay port")
    if host.endswith(REACH_SUFFIX):
        raise ReachError("a relay cannot be a relay name")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and not _addr_allowed(ip, allow_private):
        raise ReachError("relay address not allowed")
    return host, port


#: ``punch``: try a direct QUIC path after the first relayed connection (part 2, reach_quic.py; needs aioquic, else the
#: relay is used and the log says so). ``rendezvous``: HTTPS rendezvous services for the punch signaling (0-4).
#: ``stun``: extra STUN servers ``host:port`` (0-4); the relays are always STUN servers too.
DEFAULTS = {"relays": [], "ca_file": "", "allow_private_relay": False, "punch": True, "rendezvous": [], "stun": []}


def parse_stun(raw):
    """``(host, port)`` for a STUN server ``host:port`` (a name or IPv4 address, port 1-65535). Raises ReachError.

    Security: an allow-list of characters, so no URL or option can hide in it (CWE-20); a literal address must be
    public (CWE-918)."""
    if not isinstance(raw, str) or not re.match(r"^[A-Za-z0-9.-]{1,253}:[0-9]{1,5}$", raw):
        raise ReachError("reach.stun entries must be host:port")
    host, _, port = raw.rpartition(":")
    p = int(port)
    if not 1 <= p <= 65535:
        raise ReachError("bad STUN port")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and not _addr_allowed(ip, False):
        raise ReachError("STUN address not allowed")
    return host.lower(), p


def validate(block, gateway_url):
    """Check the ``reach`` config block against ``gateway_url``.

    :param block: the config dict (keys ``relays``, ``ca_file``, ``allow_private_relay``; others ignored).
    :param gateway_url: the node's ``gateway_url``.
    :returns: the block with ``relays`` normalised, or the defaults when no relay is set.
    :raises ReachError: on a wrong type, a bad URL, more than 4 relays, duplicates, or relays set while gateway_url is
        not ``https://<relay name>:PORT``.

    Security: strict types (a string ``"false"`` must not turn a switch on, CWE-1287); relays only for a relay-name
    gateway URL, so a normal gateway is never dialled through a relay by mistake (CWE-441).
    """
    if not isinstance(block, dict):
        raise ReachError("reach must be an object")
    # SECURITY: the Go node's reach.require_post_quantum (SHP-N3) cannot be kept here: Python's ssl module does not say
    # which key exchange group a session has. Refuse it instead of ignoring it, so that nobody relies on a check that is
    # not made (CWE-636, CWE-757). docs/features/reach-post-quantum.md, "The Python node".
    if block.get("require_post_quantum", False) is not False:
        raise ReachError("reach.require_post_quantum works in the Go node only: this node cannot tell a session's key exchange")
    b = dict(DEFAULTS, **block)
    relays, ca, allow = b["relays"], b["ca_file"], b["allow_private_relay"]
    punch, rvs, stun = b["punch"], b["rendezvous"], b["stun"]
    if not isinstance(punch, bool):
        raise ReachError("reach.punch must be true or false")
    for name, v in (("rendezvous", rvs), ("stun", stun)):
        if not isinstance(v, list) or len(v) > MAX_RELAYS:
            raise ReachError(f"reach.{name} must be a list of at most {MAX_RELAYS} entries")
    if not isinstance(relays, list) or len(relays) > MAX_RELAYS:
        raise ReachError(f"reach.relays must be a list of at most {MAX_RELAYS} https URLs")
    if not isinstance(allow, bool):
        raise ReachError("reach.allow_private_relay must be true or false")
    if not isinstance(ca, str) or "\x00" in ca or len(ca) > 4096:
        raise ReachError("reach.ca_file must be a path")
    seen = []
    for r in relays:
        ep = parse_relay_url(r, allow)
        if ep in seen:
            raise ReachError("reach.relays has a duplicate")
        seen.append(ep)
    rv_seen = []
    for r in rvs:
        ep = parse_relay_url(r, allow)  # the same URL rules as a relay (Go ParseRendezvousURL)
        if ep in rv_seen:
            raise ReachError("reach.rendezvous has a duplicate")
        rv_seen.append(ep)
    for s in stun:
        parse_stun(s)
    if not seen and not rv_seen:
        if stun:
            raise ReachError("reach.stun needs reach.relays or reach.rendezvous")
        return dict(DEFAULTS)
    if not seen and (not punch or not stun):
        # Go's dial rule: without a relay the direct path is the only one, so it needs punching and a STUN server.
        raise ReachError("without reach.relays, reach.punch and at least one reach.stun server are needed")
    gid, port = gateway_target(gateway_url)
    if gid is None:
        raise ReachError("reach.relays needs gateway_url https://<gateway id>.reach.p2p-ai.invalid:PORT")
    b["relays"], b["rendezvous"], b["stun"] = list(relays), list(rvs), list(stun)
    return b


def gateway_target(gateway_url):
    """``(gateway id, port)`` when ``gateway_url`` is ``https://<relay name>[:PORT]``, else ``(None, None)``."""
    try:
        u = urllib.parse.urlsplit(gateway_url)
        port = u.port or 443
    except (ValueError, TypeError, AttributeError):
        return None, None
    gid = parse_relay_name(u.hostname or "") if u.scheme == "https" else None
    return (gid, port) if gid else (None, None)


def relay_context(ca_file=""):
    """TLS client context for relays: verification on, TLS 1.2 minimum, system roots or ``ca_file`` (CWE-295)."""
    ctx = ssl.create_default_context(cafile=ca_file or None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def read_line(sock, maximum=MAX_LINE):
    """Read one ``\\n``-terminated line of at most ``maximum`` bytes, one byte at a time so that no byte after the line
    (the start of the gateway's inner TLS) is consumed. Raises OSError on a long line or an early close (CWE-400)."""
    buf = bytearray()
    while len(buf) <= maximum:
        ch = sock.recv(1)
        if not ch:
            raise OSError("relay closed the connection")
        if ch == b"\n":
            return buf.decode("ascii", "replace")
        buf += ch
    raise OSError("relay answer too long")


_read_line = read_line


def open_tls(relay, ctx, timeout):
    """A verified TLS connection to a relay ``(host, port[, tls name])`` with ``timeout`` set (CWE-295).

    The third element is TEST ONLY (a loopback address with the certificate's name); configs never set it."""
    name = relay[2] if len(relay) > 2 else relay[0]
    raw = socket.create_connection((relay[0], relay[1]), timeout=timeout)
    try:
        s = ctx.wrap_socket(raw, server_hostname=name)
    except BaseException:
        raw.close()
        raise
    s.settimeout(timeout)
    return s


def dial_via(relay, ctx, gateway_id, port, timeout=DIAL_TIMEOUT_S):
    """Open a byte stream to ``port`` on ``gateway_id`` through one relay.

    :param relay: ``(host, port)`` from :func:`parse_relay_url`.
    :param ctx: an ``ssl.SSLContext`` from :func:`relay_context`.
    :returns: the connected ``ssl.SSLSocket`` (blocking, no timeout) carrying raw bytes to the gateway.
    :raises RelayRefused: when the relay answers ``ERR <code>``. :raises OSError: on connect, TLS or protocol errors.

    Security: the relay's certificate and name are verified (CWE-295); the deadline covers everything up to ``OK``
    (CWE-400); the error code is allow-listed before it is logged or shown (CWE-117).
    """
    if not _GATEWAY_ID.match(gateway_id) or not 1 <= port <= 65535:
        raise ValueError("bad gateway id or port")
    s = open_tls(relay, ctx, timeout)
    try:
        s.sendall(f"DIAL {gateway_id} {port}\n".encode("ascii"))
        line = _read_line(s)
        if line != "OK":
            code = line[4:] if line.startswith("ERR ") else ""
            raise RelayRefused(code if _ERR_CODE.match(code) else "unknown")
        s.settimeout(None)
        return s
    except BaseException:
        s.close()
        raise


def _pump(src, dst, counter, idx, last):
    """Copy src to dst until EOF or error, counting bytes; half-closes dst's write side at EOF."""
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
            counter[idx] += len(data)
            last[0] = time.monotonic()
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def splice(local, remote, idle=IDLE_TIMEOUT_S):
    """Copy bytes both ways until both directions end or the pair has been idle for ``idle`` seconds.

    :returns: ``(bytes up, bytes down)``. Security: the idle limit frees a stalled pair (CWE-400).
    """
    counter, last = [0, 0], [time.monotonic()]
    up = threading.Thread(target=_pump, args=(local, remote, counter, 0, last), daemon=True)
    down = threading.Thread(target=_pump, args=(remote, local, counter, 1, last), daemon=True)
    up.start()
    down.start()
    while up.is_alive() or down.is_alive():
        up.join(1.0)
        if time.monotonic() - last[0] > idle:
            break
    for s in (local, remote):
        try:
            s.close()
        except OSError:
            pass
    return counter[0], counter[1]


class RelayForwarder:
    """A loopback forwarder to one gateway through its relays (the in-process ``p2preach dial``).

    :param gateway_id: the 40-hex id from the relay name.
    :param port: the gateway port to reach (1-65535).
    :param relays: a list of ``(host, port)`` from :func:`parse_relay_url`, tried in order (0 to 4; none means
        rendezvous only, so ``punch`` is then required).
    :param ctx: TLS context for the relays (:func:`relay_context`).
    :param punch: None, or a ``reach_quic.PunchDialer`` for the direct QUIC path (part 2). With relays, the first
        relayed connection starts a background punch and later connections use QUIC while it is up; without relays,
        every connection waits for the punch.

    Call :meth:`start` to get the loopback ``(host, port)`` for ``httpx.Http(dial=...)`` and :meth:`stop` on shutdown.
    """

    def __init__(self, gateway_id, port, relays, ctx, timeout=DIAL_TIMEOUT_S, punch=None):
        if not _GATEWAY_ID.match(gateway_id) or not 1 <= port <= 65535 or len(relays) > MAX_RELAYS or \
                (not relays and punch is None):
            raise ValueError("bad gateway id, port or relays")
        self.gateway_id, self.port, self.relays, self.ctx, self.timeout = gateway_id, port, list(relays), ctx, timeout
        self.punch = punch
        self._sem = threading.BoundedSemaphore(MAX_LOCAL_CONNS)
        self._stop = threading.Event()
        self._ln = None
        self.stats = {"ok": 0, "failed": 0}

    @classmethod
    def from_config(cls, gateway_url, block):
        """Build from a validated config, or return None when ``block`` lists no relay and no rendezvous."""
        if not block.get("relays") and not block.get("rendezvous"):
            return None
        gid, port = gateway_target(gateway_url)
        allow = block.get("allow_private_relay", False)
        relays = [parse_relay_url(r, allow) for r in block.get("relays", [])]
        ctx = relay_context(block.get("ca_file", ""))
        punch = None
        if block.get("punch", True):
            from . import reach_quic  # lazy: aioquic is optional
            if reach_quic.available():
                punch = reach_quic.PunchDialer(gid, relays, ctx,
                                               rendezvous=[parse_relay_url(r, allow) for r in block.get("rendezvous", [])],
                                               stun=[parse_stun(s) for s in block.get("stun", [])])
            elif relays:
                log.warning("reach: aioquic is not installed, so no direct path is tried; the relay carries everything")
            else:
                raise ReachError("reach without relays needs the punch, and aioquic is not installed")
        return cls(gid, port, relays, ctx, punch=punch)

    def start(self, port=0):
        """Listen on 127.0.0.1 (``port``, default a random free one) and return ``("127.0.0.1", port)``.

        Security: loopback only, so nothing on the LAN can use this computer as a way into the relay (CWE-441).
        """
        ln = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ln.bind(("127.0.0.1", int(port)))
        ln.listen(16)
        ln.settimeout(0.5)  # so stop() is seen within half a second
        self._ln = ln
        threading.Thread(target=self._accept, name="reach-forwarder", daemon=True).start()
        addr = ln.getsockname()
        log.info("reach dial: gateway %s port %d through %d relay(s), in-process", self.gateway_id, self.port,
                 len(self.relays))
        return addr[0], addr[1]

    def stop(self):
        """Stop accepting; connections already spliced end with their peers or the idle limit."""
        self._stop.set()
        if self.punch is not None:
            self.punch.close()
        if self._ln is not None:
            try:
                self._ln.close()
            except OSError:
                pass

    def _accept(self):
        while not self._stop.is_set():
            try:
                c, _ = self._ln.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            # SECURITY: bounded local connections at once; one over the cap is closed at once (CWE-770).
            if not self._sem.acquire(blocking=False):
                c.close()
                continue
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def dial(self):
        """One stream to the gateway through the first relay that carries it. Raises the last error when none does."""
        last = OSError("no relay configured")
        for r in self.relays:
            if self._stop.is_set():
                break
            try:
                return dial_via(r, self.ctx, self.gateway_id, self.port, self.timeout)
            except (OSError, ssl.SSLError) as e:
                last = e
        raise last

    def _serve(self, c):
        start = time.monotonic()
        try:
            c.settimeout(None)
            p = self.punch
            if p is not None:
                if not self.relays:
                    p.punch_now()  # rendezvous only: the direct path is the only one
                got = p.splice(c, self.port)
                if got is not None:
                    self.stats["ok"] += 1
                    # Phase 5b: gateway= (the validated 40-hex id, never an address) last, like the Go dialer.
                    log.info("p2preach dial outcome=ok path=quic bytes_up=%d bytes_down=%d ms=%d gateway=%s", got[0],
                             got[1], int((time.monotonic() - start) * 1000), self.gateway_id)
                    return
                if not self.relays:
                    self.stats["failed"] += 1
                    log.warning("p2preach dial outcome=failed err=no_direct_path gateway=%s", self.gateway_id)
                    c.close()
                    return
            try:
                rc = self.dial()
            except (OSError, ssl.SSLError) as e:
                self.stats["failed"] += 1
                # SECURITY: the error class and an allow-listed code only, never the relay's address (CWE-532).
                why = e.code if isinstance(e, RelayRefused) else type(e).__name__
                log.warning("p2preach dial outcome=failed err=%s gateway=%s", why, self.gateway_id)
                c.close()
                return
            self.stats["ok"] += 1
            if p is not None:
                p.maybe_punch()  # relay first, upgrade in the background (design 4.4)
            up, down = splice(c, rc)
            log.info("p2preach dial outcome=ok path=relay bytes_up=%d bytes_down=%d ms=%d gateway=%s", up, down,
                     int((time.monotonic() - start) * 1000), self.gateway_id)
        finally:
            self._sem.release()
