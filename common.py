"""Shared plumbing: addresses, demo credentials, a tiny HTTP client and server base.

Nothing security-relevant is hidden here. The interesting code is in
auth_server.py, mcp_server.py, docs_api.py and client.py.
"""
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

AS_URL = "http://localhost:9000"            # authorization server (the issuer)
MCP_URL = "http://localhost:8765/mcp"       # MCP server: its canonical resource URI
DOCS_URL = "http://localhost:8800"          # downstream API the MCP server calls
PROTOCOL_VERSION = "2026-07-28"             # MCP spec revision this demo implements

# Demo only. In production these come from a secret store, and confidential
# clients use private_key_jwt or mTLS rather than shared secrets.
SECRETS = {"mcp-server": "demo-secret-mcp", "docs-api": "demo-secret-docs"}

VERBOSE = True


def log(who, msg):
    if VERBOSE:
        print(f"    [{who:<5}] {msg}", flush=True)


# --- HTTP client --------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None                         # we want to see every 302 ourselves


_opener = urllib.request.build_opener(_NoRedirect)


def http(method, url, json_body=None, form=None, headers=None):
    """Returns (status, headers, parsed JSON body or None) for any status code."""
    headers, data = dict(headers or {}), None
    if form is not None:
        data = urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif json_body is not None:
        data = json.dumps(json_body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        resp = _opener.open(req, timeout=10)
    except urllib.error.HTTPError as e:
        resp = e
    with resp:
        raw = resp.read().decode()
        try:
            body = json.loads(raw) if raw else None
        except ValueError:
            body = None
        return resp.status, resp.headers, body


def introspect(token, client_id):
    """RFC 7662. Resource servers ask the AS whether a token is live and what it says.
    (The alternative is self-contained JWTs verified with the AS's public key.)"""
    _, _, body = http("POST", AS_URL + "/introspect", form={
        "token": token, "client_id": client_id, "client_secret": SECRETS[client_id]})
    return body if body and body.get("active") else None


# --- HTTP server base ---------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    @property
    def path_only(self):
        return urlparse(self.path).path

    def send_json(self, status, obj=None, headers=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(status)
        if obj is not None:
            self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def raw_body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()

    def form(self):
        return {k: v[0] for k, v in parse_qs(self.raw_body()).items()}

    def json(self):
        try:
            return json.loads(self.raw_body() or "{}")
        except ValueError:
            return {}

    def bearer(self):
        auth = self.headers.get("Authorization", "")
        return auth[len("Bearer "):] if auth.startswith("Bearer ") else None


def serve(handler, url):
    u = urlparse(url)
    srv = ThreadingHTTPServer((u.hostname, u.port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
