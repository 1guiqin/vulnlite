"""A deliberately vulnerable local target used only by the test suite."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


INDEX = """<!doctype html><html><head><title>VulnLite Test Lab</title></head>
<body><h1>Internal Portal</h1>
<a href="/search?q=hello">Search</a>
<a href="/login.php">Login</a>
<a href="/product?id=1">Product</a>
<a href="/admin">Admin</a>
<a href="/backup">Backup</a>
<a href="/error">Broken</a>
<a href="/old">Old</a>
<form action="/search" method="get"><input name="q" value="test"><button>Go</button></form>
</body></html>"""

SEARCH = """<!doctype html><html><head><title>Search</title></head>
<body><h1>Search results</h1><div class="result">You searched for: {q}</div>
<a href="/">Home</a></body></html>"""

LOGIN = """<!doctype html><html><head><title>Console Login</title>
<style>body{{background:#eef3fa;font-family:Segoe UI}}.box{{width:420px;margin:100px auto;padding:32px;background:white;border:1px solid #d8e3f2}}input{{display:block;width:95%;padding:10px;margin:10px 0}}</style>
</head><body><div class="box"><h1>Sign in to Console</h1>
<form method="post" action="/login.php"><input name="username"><input type="password" name="password"><button>Log in</button></form>
</div></body></html>"""

ERROR = """<!doctype html><html><head><title>Internal Server Error</title></head>
<body><div style="text-align:center;margin-top:160px;color:#b3261e"><h1>500 Internal Server Error</h1>
<p>Exception: database connection failed</p></div></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "VulnLiteLab/1.0"

    def _send(self, status: int, body: str, content_type: str = "text/html; charset=utf-8", headers=None):
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("X-Lab", "vulnlite")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):  # noqa: N802
        parts = urlsplit(self.path)
        path = parts.path
        query = parse_qs(parts.query, keep_blank_values=True)
        if path == "/":
            self._send(200, INDEX)
        elif path == "/search":
            q = query.get("q", [""])[0]
            self._send(200, SEARCH.format(q=q))
        elif path == "/login.php":
            self._send(200, LOGIN)
        elif path == "/product":
            item = query.get("id", [""])[0]
            if "'" in item or '"' in item:
                self._send(
                    200,
                    "<html><body>You have an error in your SQL syntax; check the manual "
                    "that corresponds to your MySQL server version for the right syntax "
                    "to use near '<code>" + item + "</code>' at line 1</body></html>",
                )
            elif "AND 1=2" in item.upper() or "AND '1'='2" in item.upper():
                self._send(200, "<html><body><h1>No products</h1><p>empty result</p></body></html>")
            else:
                self._send(
                    200,
                    "<html><body><h1>Product A</h1><p>Lorem ipsum product details. "
                    "Inventory: 10. This is a stable product page used for boolean checks.</p></body></html>",
                )
        elif path == "/admin":
            self._send(403, "<html><head><title>Forbidden</title></head><body>Access denied</body></html>")
        elif path == "/backup":
            self._send(200, "<html><head><title>Backup Index</title></head><body>backup files</body></html>")
        elif path == "/error":
            self._send(500, ERROR)
        elif path == "/old":
            self._send(301, "", headers={"Location": "/"})
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /admin\n", "text/plain")
        elif path == "/api":
            self._send(200, json.dumps({"ok": True}), "application/json")
        elif path == "/error.log":
            self._send(200, "2026-01-01 ERROR database password=secret\n", "text/plain")
        else:
            self._send(404, "<html><head><title>Not Found</title></head><body>not found</body></html>")

    def log_message(self, format, *args):  # noqa: A002
        pass


class LabServer:
    def __init__(self, port: int = 0):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> "LabServer":
        self.thread.start()
        return self

    def __exit__(self, *args) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


if __name__ == "__main__":
    with LabServer(8767) as lab:
        print(lab.base_url)
        lab.thread.join()
