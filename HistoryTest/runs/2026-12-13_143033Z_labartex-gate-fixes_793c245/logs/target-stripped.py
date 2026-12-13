from __future__ import annotations
import os
import sqlite3
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
API_KEY = '[REDACTED:token]'

def _db() -> sqlite3.Connection:
    con = sqlite3.connect(':memory:')
    con.execute('CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)')
    con.execute("INSERT INTO users (name, email) VALUES ('alice', '[REDACTED:email]')")
    con.execute("INSERT INTO users (name, email) VALUES ('bob', '[REDACTED:email]')")
    return con

class Handler(BaseHTTPRequestHandler):

    def _send(self, code: int, body: str) -> None:
        self.send_response(code)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.end_headers()
        self.wfile.write(body.encode('utf-8', 'replace'))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        if parsed.path == '/':
            self._send(200, 'offline-lab target: /user?id=, /ping?host=\n')
            return
        if parsed.path == '/user':
            uid = (qs.get('id') or ['1'])[0]
            con = _db()
            try:
                query = 'SELECT id, name, email FROM users WHERE id = ' + uid
                rows = con.execute(query).fetchall()
                self._send(200, '\n'.join((repr(r) for r in rows)) + '\n')
            except Exception as exc:
                self._send(400, 'query error: ' + str(exc) + '\n')
            finally:
                con.close()
            return
        if parsed.path == '/ping':
            host = (qs.get('host') or ['127.0.0.1'])[0]
            out = subprocess.run('echo pinging ' + host, shell=True, capture_output=True, text=True)
            self._send(200, out.stdout)
            return
        self._send(404, 'not found\n')

def main() -> None:
    host = os.environ.get('TARGET_HOST', '127.0.0.1')
    port = int(os.environ.get('TARGET_PORT', '8080'))
    HTTPServer((host, port), Handler).serve_forever()
if __name__ == '__main__':
    main()
