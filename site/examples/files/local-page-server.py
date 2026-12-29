#!/usr/bin/env python3
"""Serve one folder of web pages and pass a short, fixed list of calls on to the gateway.

File:     site/examples/files/local-page-server.py
Purpose:  A browser lets a page read an answer only from the address that the page itself came from, unless
          the other address allows more. The gateway allows nothing more. This program gives the example
          pages and the calls one common address on this computer, so that a page can talk to the gateway.
Usage:    python3 local-page-server.py FOLDER [--port 8099] [--gateway-port 8080] [--gateway-ca FILE]
                                       [--operator] [--accounts-port N]
Inputs:   the files below FOLDER; requests of a browser on this computer; answers of the gateway.
Outputs:  the files; the answers of the gateway; one log line per request on standard error.
Exit:     0 stopped with Ctrl+C, 1 the port is in use, 2 wrong arguments.

Trust boundary: everything that arrives at the port is untrusted, also from pages of other websites that are
open in the same browser. The person who starts the program chooses the folder and the ports.

Security controls:
  - Listens on 127.0.0.1 only, and connects to this computer only: there is no option for another address
    (CWE-918 server-side request forgery, NIST SC-7).
  - A gateway that speaks https must show a certificate for "localhost" that the given file vouches for
    (CWE-295).
  - The Host header must name this server, so a foreign name that points to 127.0.0.1 is refused
    (CWE-350, "DNS rebinding"). A foreign Origin header is refused too (CWE-346, CWE-352).
  - Calls: exact method and path from a fixed table, nothing else (NIST AC-3, CWE-441). The routes of an
    operator need --operator.
  - Files: allow-listed names and endings, no hidden files, nothing outside FOLDER, also not through a link
    (CWE-22, CWE-59).
  - Limits for the request body, the answer, the time and the number of requests at once (CWE-400).
  - Every file carries a strict content security policy: no script from elsewhere, no script inside a page
    (CWE-79).
  - Neither headers nor bodies nor query strings are written to the log (CWE-532); a path is cleaned first
    (CWE-117).
Dependencies: Python 3.9 or newer, standard library only.
"""

import argparse
import http.client
import json
import os
import re
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = "127.0.0.1"                    # SECURITY: fixed; there is no option for another address (NIST SC-7)
MAX_REQUEST_BYTES = 1024 * 1024       # largest question that is passed on
MAX_ANSWER_BYTES = 32 * 1024 * 1024   # largest answer that is passed back
MAX_FILE_BYTES = 5 * 1024 * 1024      # largest file that is served
MAX_HEADER_CHARS = 1024               # longest header value that is passed on
MAX_AT_ONCE = 16                      # requests that are worked on at the same time
BROWSER_TIMEOUT_S = 30                # patience with a browser that sends slowly
GATEWAY_TIMEOUT_S = 300               # patience with a gateway that is silent

# The calls that are passed on: (method, path) -> (program, path there). Nothing else leaves this program.
USER_CALLS = {
    ("GET", "/health"): ("gateway", "/health"),
    ("GET", "/v1/models"): ("gateway", "/v1/models"),
    ("GET", "/v1/usage"): ("gateway", "/v1/usage"),
    ("POST", "/v1/chat/completions"): ("gateway", "/v1/chat/completions"),
}
# Only with --operator. They read; none of them changes the gateway. They still need a key of the operator.
OPERATOR_CALLS = {
    ("GET", "/v1/status"): ("gateway", "/v1/status"),
    ("GET", "/v1/admin/fit"): ("gateway", "/v1/admin/fit"),
    ("POST", "/v1/admin/scheduler/explain"): ("gateway", "/v1/admin/scheduler/explain"),
    ("GET", "/v1/admin/federation/hub"): ("gateway", "/v1/admin/federation/hub"),
    ("GET", "/v1/admin/federation/members"): ("gateway", "/v1/admin/federation/members"),
    ("GET", "/v1/admin/federation/clusters"): ("gateway", "/v1/admin/federation/clusters"),
}
# Only with --accounts-port. The account service uses path names that the gateway uses too, hence the prefix.
ACCOUNT_CALLS = {
    ("GET", "/accounts/metadata"): ("accounts", "/.well-known/oauth-authorization-server"),
    ("GET", "/accounts/keys"): ("accounts", "/v1/keys"),
    ("GET", "/accounts/config"): ("accounts", "/v1/config"),
}

# SECURITY: allow-lists for the headers in both directions; cookies and everything else stay behind (CWE-200).
REQUEST_HEADERS = ("Authorization", "Content-Type", "Accept", "X-P2P-Trust")
ANSWER_HEADERS = ("Content-Type", "Content-Length", "Retry-After", "X-Request-Id", "X-P2P-Job-Id")

FILE_TYPES = {
    ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8", ".json": "application/json",
    ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon",
}
# SECURITY: one part of a path. It starts with a letter, a digit or "_", so ".", ".." and hidden files can not
# match (CWE-22).
NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$")
PAGE_POLICY = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
               "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class PageServer(ThreadingHTTPServer):
    """The listening server with its settings. Every request runs in a thread of its own."""

    daemon_threads = True             # Ctrl+C ends the program although an answer is still running
    allow_reuse_address = os.name != "nt"   # on Windows this option would let two programs share one port

    def __init__(self, folder: Path, port: int, ports: dict, calls: dict, tls=None):
        """Open the port. Raises OSError when it is taken.

        folder: the folder to serve. port: the port to listen on. ports: program name -> its port on this
        computer. calls: the allowed calls. tls: an ssl.SSLContext when the gateway speaks https, else None.
        """
        super().__init__((HOST, port), Handler)
        self.folder = folder
        self.ports = ports
        self.calls = calls
        self.tls = tls
        self.names = {f"{HOST}:{port}", f"localhost:{port}"}   # the only accepted Host headers
        self.slots = threading.BoundedSemaphore(MAX_AT_ONCE)

    def handle_error(self, request, client_address):
        """Say only the kind of an unexpected error; a full trace could show a header (CWE-209, CWE-532)."""
        print(f"error: {sys.exc_info()[0].__name__}", file=sys.stderr)


class Handler(BaseHTTPRequestHandler):
    """Answers one request: a file of the folder, or a call from the table."""

    server_version = "local-page-server"
    sys_version = ""                  # do not tell the Python version
    timeout = BROWSER_TIMEOUT_S       # SECURITY: silence does not hold a thread for ever (CWE-400)

    def do_GET(self):
        self.answer()

    def do_HEAD(self):
        self.answer()

    def do_POST(self):
        self.answer()

    def answer(self):
        """Check where the request comes from, then serve a file or pass the call on."""
        if not self.server.slots.acquire(blocking=False):
            return self.refuse(503, "too many requests at once")
        try:
            # SECURITY: a page of another website can reach 127.0.0.1 under its own name; that name shows up
            # here (CWE-350). Two Host headers are refused as well.
            hosts = self.headers.get_all("Host") or []
            if len(hosts) != 1 or hosts[0].lower() not in self.server.names:
                return self.refuse(403, "wrong host name; open the address that the program printed")
            origin = self.headers.get("Origin")
            # SECURITY: a call from the page of another address names that address here (CWE-346, CWE-352).
            if origin is not None and origin.lower() != f"http://{hosts[0].lower()}":
                return self.refuse(403, "this server answers its own pages only")
            if not self.path.startswith("/"):
                return self.refuse(400, "the path must start with /")
            call = self.server.calls.get((self.command, self.path))
            if call is not None:
                return self.pass_on(*call)
            if self.command == "POST":
                return self.refuse(404, "this path is not on the list")
            return self.send_file()
        finally:
            self.server.slots.release()

    def send_file(self):
        """Send one file of the folder. A path that ends with "/" means the index.html there."""
        parts = self.path.split("/")[1:]
        if parts[-1] == "":
            parts[-1] = "index.html"
        path = self.server.folder.joinpath(*parts) if all(NAME_RE.match(p) for p in parts) else None
        kind = FILE_TYPES.get(path.suffix.lower()) if path is not None else None
        try:
            # SECURITY: resolve() follows links; the result must still lie inside the folder (CWE-22, CWE-59).
            if kind is None or not path.resolve(strict=True).is_relative_to(self.server.folder):
                return self.refuse(404, "no such file, and this path is not on the list of calls")
            if not path.is_file():
                return self.refuse(404, "no such file, and this path is not on the list of calls")
            if path.stat().st_size > MAX_FILE_BYTES:
                return self.refuse(413, "the file is too large")
            data = path.read_bytes()
        except OSError:
            return self.refuse(404, "no such file, and this path is not on the list of calls")
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", PAGE_POLICY)   # SECURITY: own scripts only (CWE-79)
        self.safe_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def pass_on(self, program: str, path: str):
        """Send the call to the gateway (or the account service) and hand the answer back piece by piece."""
        body = None
        if self.command == "POST":
            # SECURITY: one clear length, checked before anything is read (CWE-400, CWE-444).
            length = self.headers.get("Content-Length", "")
            if self.headers.get("Transfer-Encoding") is not None or not re.fullmatch(r"[0-9]{1,9}", length):
                return self.refuse(411, "a body needs a Content-Length")
            if int(length) > MAX_REQUEST_BYTES:
                return self.refuse(413, "the body is larger than 1 MiB")
            body = self.rfile.read(int(length))
            if len(body) != int(length):
                return self.refuse(400, "the body is shorter than announced")
        headers = {name: self.headers[name] for name in REQUEST_HEADERS if self.headers.get(name) is not None}
        # SECURITY: short and without control signs, so no second header can hide in a value (CWE-113).
        if any(len(v) > MAX_HEADER_CHARS or not v.isprintable() for v in headers.values()):
            return self.refuse(400, "a header is too long or not plain text")
        port = self.server.ports[program]
        if program == "gateway" and self.server.tls is not None:
            # SECURITY: the context checks the certificate and the name "localhost" in it (CWE-295).
            connection = http.client.HTTPSConnection("localhost", port, context=self.server.tls,
                                                     timeout=GATEWAY_TIMEOUT_S)
        else:
            connection = http.client.HTTPConnection(HOST, port, timeout=GATEWAY_TIMEOUT_S)
        try:
            try:
                connection.request(self.command, path, body=body, headers=headers)
                answer = connection.getresponse()   # redirects are not followed (CWE-601)
            except (OSError, http.client.HTTPException):
                return self.refuse(502, f"the program '{program}' on port {port} does not answer")
            self.send_response(answer.status)
            for name in ANSWER_HEADERS:
                if answer.headers.get(name) is not None:
                    self.send_header(name, answer.headers[name])
            self.safe_headers()
            sent = 0
            while sent < MAX_ANSWER_BYTES:
                piece = answer.read1(65536)   # returns as soon as something is there, so a stream stays one
                if not piece:
                    break
                self.wfile.write(piece)
                sent += len(piece)
        except (OSError, http.client.HTTPException):
            pass   # The browser or the gateway went away in the middle. Nobody is left to tell.
        finally:
            connection.close()   # the gateway sees that and stops the work

    def safe_headers(self):
        """Headers for every answer, then the empty line that ends them."""
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")   # answers and pages are not kept on disk (CWE-525)
        self.end_headers()

    def refuse(self, status: int, message: str):
        """Send an error in the same form as the gateway."""
        data = json.dumps({"error": {"message": message, "type": "local_page_server"}}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.safe_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def log_request(self, code="-", size="-"):
        """One line: method, path, status.

        SECURITY: no query, no header, no body (CWE-532), and no control signs (CWE-117).
        """
        path = re.sub(r"[^A-Za-z0-9._/-]", "?", (getattr(self, "path", "") or "").split("?")[0])[:120]
        method = re.sub(r"[^A-Z]", "?", self.command or "")[:10]
        print(f"{self.log_date_time_string()} {method} {path} {int(code)}", file=sys.stderr, flush=True)

    def log_message(self, format, *args):
        """Silence the other messages of the base class: they repeat text of the request (CWE-532)."""


def port_number(text: str) -> int:
    """Turn an argument into a port from 1024 to 65535, or raise the error that argparse shows (CWE-20)."""
    if not re.fullmatch(r"[0-9]{4,5}", text) or not 1024 <= int(text) <= 65535:
        raise argparse.ArgumentTypeError("must be a number from 1024 to 65535")
    return int(text)


def main() -> int:
    """Read the arguments, start the server and run until Ctrl+C. Returns the exit code."""
    parser = argparse.ArgumentParser(
        description="Serve a folder on 127.0.0.1 and pass a fixed list of calls on to the gateway on this computer.")
    parser.add_argument("folder", help="folder with the page (it needs an index.html)")
    parser.add_argument("--port", type=port_number, default=8099, help="port of this server (default 8099)")
    parser.add_argument("--gateway-port", type=port_number, default=8080,
                        help="port of the gateway (default 8080)")
    parser.add_argument("--gateway-ca", metavar="FILE",
                        help="the gateway speaks https; FILE holds its certificate or CA")
    parser.add_argument("--operator", action="store_true",
                        help="also pass on calls that need a key of the operator")
    parser.add_argument("--accounts-port", type=port_number, help="also pass on calls to an account service")
    args = parser.parse_args()
    folder = Path(args.folder).resolve()
    if not (folder / "index.html").is_file():
        parser.error("the folder has no index.html")   # stops with exit code 2
    try:
        tls = ssl.create_default_context(cafile=args.gateway_ca) if args.gateway_ca else None
    except (OSError, ssl.SSLError):
        parser.error("--gateway-ca is not a certificate file")
    calls, ports = dict(USER_CALLS), {"gateway": args.gateway_port}
    if args.operator:
        calls.update(OPERATOR_CALLS)
    if args.accounts_port:
        calls.update(ACCOUNT_CALLS)
        ports["accounts"] = args.accounts_port
    try:
        server = PageServer(folder, args.port, ports, calls, tls)
    except OSError as error:
        print(f"cannot listen on port {args.port}: {error.strerror}", file=sys.stderr)
        return 1
    print(f"page:    http://{HOST}:{args.port}/")
    print(f"gateway: port {args.gateway_port} ({len(calls)} calls are passed on)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
