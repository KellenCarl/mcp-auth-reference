"""The MCP server: an OAuth resource server that calls a downstream API as the user.

What it does on every request, in order:
  1. Origin check (blocks DNS-rebinding from browsers).
  2. No token -> 401 + WWW-Authenticate pointing at its Protected Resource Metadata.
  3. Token must be live AND issued for this server (audience = MCP_URL).
  4. MCP envelope checks (2026-07-28: no handshake, so every request states its version).
  5. Per-tool scope check -> 403 insufficient_scope tells the client what to ask for.
  6. Downstream: exchange the user's token for a narrow Docs API token. Never forward
     the user's token, and never call the API as the server itself.
"""
import json
from urllib.parse import quote

from common import AS_URL, DOCS_URL, MCP_URL, PROTOCOL_VERSION, SECRETS, Handler, http, introspect, log

PRM_URL = "http://localhost:8765/.well-known/oauth-protected-resource/mcp"
PRM = {                                         # RFC 9728 Protected Resource Metadata
    "resource": MCP_URL,
    "authorization_servers": [AS_URL],
    "scopes_supported": ["files:read", "files:share"],
    "bearer_methods_supported": ["header"],
}
ALLOWED_ORIGINS = {"http://localhost:8765"}
SERVER_INFO = {"name": "docs-mcp", "version": "1.0.0"}
HEADER_MISMATCH, UNSUPPORTED_VERSION = -32020, -32022    # MCP-reserved JSON-RPC codes


def tool(name, description, scope, props):
    return {"name": name, "description": description, "scope": scope,
            "inputSchema": {"type": "object", "properties": {p: {"type": "string"} for p in props},
                            "required": props, "additionalProperties": False}}


TOOLS = {t["name"]: t for t in [
    tool("list_files", "List the files you can see.", "files:read", []),
    tool("read_file", "Read one file.", "files:read", ["path"]),
    tool("share_file", "Share a file you own with another user.", "files:share", ["path", "with"]),
]}


def challenge(**params):
    """WWW-Authenticate value. Always points at our metadata so clients can (re)discover."""
    extra = "".join(f', {k}="{v}"' for k, v in params.items())
    return f'Bearer resource_metadata="{PRM_URL}"{extra}'


class MCPServer(Handler):
    def do_GET(self):
        if self.path_only in ("/.well-known/oauth-protected-resource/mcp",
                              "/.well-known/oauth-protected-resource"):
            return self.send_json(200, PRM)
        if self.path_only == "/mcp":
            return self.send_json(405, None, {"Allow": "POST"})
        self.send_json(404, {"error": "not_found"})

    def do_POST(self):
        if self.path_only != "/mcp":
            return self.send_json(404, {"error": "not_found"})
        origin = self.headers.get("Origin")
        if origin and origin not in ALLOWED_ORIGINS:
            return self.send_json(403, {"error": "forbidden origin"})

        token = self.bearer()
        if not token:
            log("mcp", "401: no token. Pointing the client at our resource metadata")
            # Ask for the least scope that does anything useful; step-up handles the rest.
            return self.send_json(401, {"error": "unauthorized"},
                                  {"WWW-Authenticate": challenge(scope="files:read")})
        claims = introspect(token, "mcp-server")
        if not claims or claims["aud"] != MCP_URL:
            log("mcp", "401: token expired, revoked, or issued for some other server")
            return self.send_json(401, {"error": "invalid_token"},
                                  {"WWW-Authenticate": challenge(error="invalid_token")})

        msg = self.json()
        method, mid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
        if mid is None:
            return self.send_json(202)                  # notification: no body
        problem = self.check_envelope(method, params)
        if problem:
            return self.rpc_error(mid, *problem)

        if method == "server/discover":                 # replaces initialize
            return self.result(mid, {"supportedVersions": [PROTOCOL_VERSION],
                                     "capabilities": {"tools": {}},
                                     "ttlMs": 3600000, "cacheScope": "public"})
        if method == "tools/list":
            tools = [{k: v for k, v in t.items() if k != "scope"} for t in TOOLS.values()]
            return self.result(mid, {"tools": tools, "cacheScope": "public"})
        if method == "tools/call":
            return self.call_tool(mid, params, claims, token)
        self.rpc_error(mid, 404, -32601, f"method not found: {method}")

    def check_envelope(self, method, params):
        """Every request carries its protocol version, and mirrors method/tool name into
        headers so gateways can route and authorize without parsing JSON. Header and body
        must agree, or a gateway could approve one tool while the server runs another."""
        version = self.headers.get("MCP-Protocol-Version")
        if version != PROTOCOL_VERSION:
            return (400, UNSUPPORTED_VERSION, "unsupported protocol version",
                    {"supported": [PROTOCOL_VERSION], "requested": version})
        if (params.get("_meta") or {}).get("io.modelcontextprotocol/protocolVersion") != version:
            return 400, HEADER_MISMATCH, "MCP-Protocol-Version header doesn't match _meta"
        if self.headers.get("Mcp-Method") != method:
            return 400, HEADER_MISMATCH, "Mcp-Method header doesn't match the body"
        if method == "tools/call" and self.headers.get("Mcp-Name") != params.get("name"):
            return 400, HEADER_MISMATCH, "Mcp-Name header doesn't match params.name"
        return None

    def call_tool(self, mid, params, claims, user_token):
        t, args = TOOLS.get(params.get("name")), params.get("arguments") or {}
        if not t:
            return self.rpc_error(mid, 200, -32602, f"unknown tool {params.get('name')!r}")
        if set(args) != set(t["inputSchema"]["required"]) or not all(isinstance(v, str) for v in args.values()):
            return self.rpc_error(mid, 200, -32602, "invalid arguments")
        if t["scope"] not in claims["scope"].split():
            log("mcp", f"403: {t['name']} needs {t['scope']}; the token has {claims['scope']}")
            return self.send_json(403, {"error": "insufficient_scope"}, {"WWW-Authenticate": challenge(
                error="insufficient_scope", scope=t["scope"],
                error_description=f"{t['name']} requires {t['scope']}")})
        log("mcp", f"{t['name']} {args} for {claims['sub']} (client {claims['client_id']})")

        docs_token = self.exchange(user_token, t["scope"])
        if not docs_token:
            return self.result(mid, {"content": [{"type": "text", "text": "token exchange refused"}],
                                     "isError": True})
        auth = {"Authorization": "Bearer " + docs_token}
        if t["name"] == "list_files":
            status, _, body = http("GET", DOCS_URL + "/files", headers=auth)
        elif t["name"] == "read_file":
            status, _, body = http("GET", f"{DOCS_URL}/files/{quote(args['path'])}", headers=auth)
        else:
            status, _, body = http("POST", f"{DOCS_URL}/files/{quote(args['path'])}/share",
                                   json_body={"with": args["with"]}, headers=auth)
        text = (body or {}).get("text") or json.dumps(body)
        self.result(mid, {"content": [{"type": "text", "text": text}], "isError": status != 200,
                          **({"structuredContent": body} if status == 200 else {})})

    def exchange(self, user_token, scope):
        """RFC 8693. One API, one scope, 60 seconds. The AS records us as the actor."""
        status, _, body = http("POST", AS_URL + "/token", form={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "client_id": "mcp-server", "client_secret": SECRETS["mcp-server"],
            "subject_token": user_token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": DOCS_URL, "scope": scope})
        return body["access_token"] if status == 200 else None

    def result(self, mid, result):
        self.send_json(200, {"jsonrpc": "2.0", "id": mid, "result": {
            "resultType": "complete", **result,
            "_meta": {"io.modelcontextprotocol/serverInfo": SERVER_INFO}}})

    def rpc_error(self, mid, status, code, message, data=None):
        log("mcp", f"error {code}: {message}")
        self.send_json(status, {"jsonrpc": "2.0", "id": mid, "error": {
            "code": code, "message": message, **({"data": data} if data else {})}})
