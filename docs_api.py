"""The downstream API the MCP server calls on the user's behalf (think Google Drive).

It knows nothing about MCP. It checks the token was issued for IT, checks the scope,
and then applies its own access control to the USER (`sub`). That last step only works
because token exchange kept the user's identity all the way through.

  GET  /files                 list files the user can see       (files:read)
  GET  /files/<path>          read one file                     (files:read)
  POST /files/<path>/share    share a file you own: {"with": u} (files:share)
"""
from urllib.parse import unquote

from common import DOCS_URL, Handler, introspect, log

FILES = {
    "alice/q3-plan.md": {"owner": "alice", "shared": [], "text": "Q3 plan: ship the MCP integration."},
    "bob/salaries.csv": {"owner": "bob", "shared": [], "text": "name,salary\nbob,..."},
}


def can_see(user, f):
    return user == f["owner"] or user in f["shared"]


def describe(claims):
    """alice via mcp-server via demo-agent: the full delegation chain from `act`."""
    chain, act = [claims["sub"]], claims.get("act")
    while act:
        chain.append(act["sub"])
        act = act.get("act")
    return " via ".join(chain)


class DocsAPI(Handler):
    def authorize(self, scope):
        token = self.bearer()
        claims = introspect(token, "docs-api") if token else None
        # Audience check: a token minted for the MCP server is NOT valid here.
        # This is what makes token passthrough fail.
        if not claims or claims["aud"] != DOCS_URL:
            log("docs", "DENY 401: token missing, expired, or not issued for this API")
            self.send_json(401, {"error": "invalid_token"}, {"WWW-Authenticate": 'Bearer error="invalid_token"'})
            return None
        if scope not in claims["scope"].split():
            log("docs", f"DENY 403: needs {scope}")
            self.send_json(403, {"error": "insufficient_scope"})
            return None
        return claims

    def do_GET(self):
        claims = self.authorize("files:read")
        if not claims:
            return
        user, path = claims["sub"], unquote(self.path_only.removeprefix("/files").lstrip("/"))
        if not path:
            names = [n for n, f in FILES.items() if can_see(user, f)]
            log("docs", f"list for {describe(claims)} -> {names}")
            return self.send_json(200, {"files": names})
        f = FILES.get(path)
        if not f or not can_see(user, f):
            log("docs", f"DENY read {path}: {user} has no access")
            return self.send_json(404, {"error": "not_found"})   # don't confirm it exists
        log("docs", f"read {path} for {describe(claims)}")
        self.send_json(200, {"path": path, "text": f["text"]})

    def do_POST(self):
        claims = self.authorize("files:share")
        if not claims:
            return
        path = unquote(self.path_only.removeprefix("/files/").removesuffix("/share"))
        target, f = self.json().get("with"), FILES.get(path)
        if not f or f["owner"] != claims["sub"]:
            log("docs", f"DENY share {path}: {claims['sub']} isn't the owner")
            return self.send_json(404, {"error": "not_found"})
        if target not in f["shared"]:
            f["shared"].append(target)
        log("docs", f"shared {path} with {target} for {describe(claims)}")
        self.send_json(200, {"path": path, "shared_with": f["shared"]})
