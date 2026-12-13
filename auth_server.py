"""Authorization server: logs users in, issues tokens, and does token exchange.

Endpoints:
  GET  /.well-known/oauth-authorization-server   RFC 8414 metadata
  GET  /authorize                                 authorization code + PKCE + resource
  POST /token                                     code redemption, token exchange (RFC 8693)
  POST /introspect                                RFC 7662, for resource servers
"""
import base64
import hashlib
import secrets
import time
from urllib.parse import parse_qs, urlencode, urlparse

from common import AS_URL, DOCS_URL, MCP_URL, SECRETS, Handler, log

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
SCOPES = ["files:read", "files:share"]
USERS = {"alice", "bob"}

# Pre-registered clients: the spec's first choice. (Dynamic Client Registration is
# deprecated as of 2026-07-28 in favor of Client ID Metadata Documents.)
CLIENTS = {
    # The MCP client (the agent). Public: it can't keep a secret, so PKCE protects the code.
    "demo-agent": {"redirect_uris": ["http://localhost:7777/callback"],
                   "resources": [MCP_URL]},
    # The MCP server. Confidential. It may trade tokens issued TO it for tokens to
    # the Docs API, and nothing else.
    "mcp-server": {"exchange": {"subject_aud": MCP_URL, "targets": [DOCS_URL]}},
    # The Docs API only introspects.
    "docs-api": {},
}

METADATA = {
    "issuer": AS_URL,
    "authorization_endpoint": AS_URL + "/authorize",
    "token_endpoint": AS_URL + "/token",
    "introspection_endpoint": AS_URL + "/introspect",
    "response_types_supported": ["code"],
    "grant_types_supported": ["authorization_code", TOKEN_EXCHANGE],
    "code_challenge_methods_supported": ["S256"],
    "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
    "scopes_supported": SCOPES,
    # RFC 9207: `iss` is on every authorization response, so a client talking to
    # several authorization servers can tell which one actually answered (mix-up defense).
    "authorization_response_iss_parameter_supported": True,
}

CODES, TOKENS = {}, {}


def s256(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def issue(claims, ttl):
    """Opaque token; its meaning lives here and is read back via introspection."""
    token = secrets.token_urlsafe(32)
    TOKENS[token] = {**claims, "iss": AS_URL, "exp": int(time.time()) + ttl}
    return token


def authenticate(f):
    """client_secret_post for confidential clients. Returns the client id or None."""
    cid = f.get("client_id", "")
    ok = cid in SECRETS and secrets.compare_digest(SECRETS[cid], f.get("client_secret", ""))
    return cid if ok else None


class AuthServer(Handler):
    def do_GET(self):
        if self.path_only == "/.well-known/oauth-authorization-server":
            return self.send_json(200, METADATA)
        if self.path_only == "/authorize":
            return self.authorize({k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()})
        self.send_json(404, {"error": "not_found"})

    def redirect(self, uri, params):
        self.send_response(302)
        self.send_header("Location", uri + "?" + urlencode({**params, "iss": AS_URL}))
        self.send_header("Content-Length", "0")
        self.end_headers()

    def authorize(self, q):
        client = CLIENTS.get(q.get("client_id"))
        # Until the redirect URI is verified, errors are shown here and never redirected.
        if not client or q.get("redirect_uri") not in client.get("redirect_uris", []):
            log("auth", "DENY authorize: unknown client or unregistered redirect_uri")
            return self.send_json(400, {"error": "invalid_request"})

        def fail(error, why):
            log("auth", f"DENY authorize: {why}")
            self.redirect(q["redirect_uri"], {"error": error, "error_description": why,
                                              "state": q.get("state", "")})

        scopes = q.get("scope", "").split()
        if q.get("response_type") != "code":
            return fail("unsupported_response_type", "only the code flow is supported")
        if q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
            return fail("invalid_request", "PKCE with S256 is required")
        if q.get("resource") not in client["resources"]:
            return fail("invalid_target", "resource (RFC 8707) missing or not allowed")
        if not scopes or not set(scopes) <= set(SCOPES):
            return fail("invalid_scope", f"unknown scope in {scopes}")
        # `login_as` stands in for the browser login page and consent screen.
        user = q.get("login_as")
        if user not in USERS:
            return fail("access_denied", "login failed")

        code = secrets.token_urlsafe(16)
        CODES[code] = {"user": user, "client_id": q["client_id"], "redirect_uri": q["redirect_uri"],
                       "challenge": q["code_challenge"], "resource": q["resource"],
                       "scope": scopes, "exp": time.time() + 60}
        log("auth", f"{user} consents: {q['client_id']} may use {scopes} at {q['resource']}")
        self.redirect(q["redirect_uri"], {"code": code, "state": q.get("state", "")})

    def do_POST(self):
        f = self.form()
        if self.path_only == "/introspect":
            return self.introspect(f)
        if self.path_only != "/token":
            return self.send_json(404, {"error": "not_found"})
        grant = f.get("grant_type")
        if grant == "authorization_code":
            return self.redeem_code(f)
        if grant == TOKEN_EXCHANGE:
            return self.exchange(f)
        self.error("unsupported_grant_type", f"grant {grant!r}")

    def error(self, error, why, status=400):
        log("auth", f"DENY token: {why}")
        self.send_json(status, {"error": error, "error_description": why})

    def redeem_code(self, f):
        c = CODES.pop(f.get("code", ""), None)              # single use
        if not c or c["exp"] < time.time():
            return self.error("invalid_grant", "unknown or expired code")
        if (f.get("client_id"), f.get("redirect_uri")) != (c["client_id"], c["redirect_uri"]):
            return self.error("invalid_grant", "client_id or redirect_uri differs from /authorize")
        if s256(f.get("code_verifier", "")) != c["challenge"]:
            return self.error("invalid_grant", "PKCE code_verifier doesn't match")
        if f.get("resource") != c["resource"]:
            return self.error("invalid_target", "resource differs from /authorize")
        token = issue({"sub": c["user"], "client_id": c["client_id"],
                       "aud": c["resource"], "scope": " ".join(c["scope"])}, ttl=300)
        log("auth", f"access token: sub={c['user']} aud={c['resource']} scope={c['scope']}")
        self.send_json(200, {"access_token": token, "token_type": "Bearer",
                             "expires_in": 300, "scope": " ".join(c["scope"])})

    def exchange(self, f):
        """RFC 8693: the MCP server trades the user's token for a Docs API token.
        The user stays the subject, the MCP server is recorded as the actor, and
        the scope can only shrink."""
        actor = authenticate(f)
        if not actor:
            return self.error("invalid_client", "client authentication failed", 401)
        rule = CLIENTS[actor].get("exchange")
        if not rule:
            return self.error("unauthorized_client", f"{actor} may not exchange tokens")
        if f.get("subject_token_type") != ACCESS_TOKEN_TYPE:
            return self.error("invalid_request", "unsupported subject_token_type")
        subject = self.active(f.get("subject_token", ""))
        if not subject or subject["aud"] != rule["subject_aud"]:
            return self.error("invalid_grant", f"subject token isn't a live token issued to {actor}")
        if f.get("resource") not in rule["targets"]:
            return self.error("invalid_target", f"{actor} may not get tokens for {f.get('resource')}")
        wanted = f.get("scope", "").split()
        if not wanted or not set(wanted) <= set(subject["scope"].split()):
            return self.error("invalid_scope", f"{wanted} exceeds what the user granted")

        token = issue({"sub": subject["sub"], "client_id": actor, "aud": f["resource"],
                       "scope": " ".join(wanted),
                       "act": {"sub": actor, "act": {"sub": subject["client_id"]}}}, ttl=60)
        log("auth", f"exchanged: sub={subject['sub']} act={actor} aud={f['resource']} scope={wanted}")
        self.send_json(200, {"access_token": token, "issued_token_type": ACCESS_TOKEN_TYPE,
                             "token_type": "Bearer", "expires_in": 60, "scope": " ".join(wanted)})

    def introspect(self, f):
        if not authenticate(f):
            return self.error("invalid_client", "introspection requires client authentication", 401)
        claims = self.active(f.get("token", ""))
        self.send_json(200, {"active": True, **claims} if claims else {"active": False})

    @staticmethod
    def active(token):
        claims = TOKENS.get(token)
        return claims if claims and claims["exp"] > time.time() else None
