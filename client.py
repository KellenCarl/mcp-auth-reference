"""The MCP client (the agent). Starts knowing only the MCP server's URL.

Discovery -> authorization (PKCE, resource, state, iss) -> MCP calls -> scope step-up.
"""
import base64
import hashlib
import re
import secrets
from urllib.parse import parse_qs, urlencode, urlparse

from common import PROTOCOL_VERSION, http

CLIENT_ID = "demo-agent"                       # pre-registered with the AS
REDIRECT_URI = "http://localhost:7777/callback"
CLIENT_INFO = {"name": "demo-agent", "version": "1.0.0"}


class AuthError(Exception):
    pass


def parse_challenge(header):
    """WWW-Authenticate: Bearer k="v", ...  ->  {k: v}"""
    return dict(re.findall(r'(\w+)="([^"]*)"', header or ""))


# --- discovery ----------------------------------------------------------------

def fetch_resource_metadata(mcp_url, hint):
    """RFC 9728. Use the URL from the 401 if given, else the well-known locations."""
    u = urlparse(mcp_url)
    origin = f"{u.scheme}://{u.netloc}"
    candidates = [hint] if hint else [origin + "/.well-known/oauth-protected-resource" + u.path,
                                      origin + "/.well-known/oauth-protected-resource"]
    for url in candidates:
        status, _, prm = http("GET", url)
        if status == 200 and prm:
            # The document must be about the server we're talking to; otherwise a
            # malicious server could send us to someone else's authorization server.
            if prm.get("resource") != mcp_url:
                raise AuthError(f"metadata is for {prm.get('resource')!r}, not {mcp_url}")
            if not prm.get("authorization_servers"):
                raise AuthError("metadata lists no authorization server")
            return prm
    raise AuthError("no protected resource metadata found")


def fetch_as_metadata(issuer):
    """RFC 8414 / OIDC discovery in the order the MCP spec prescribes."""
    u = urlparse(issuer)
    origin, path = f"{u.scheme}://{u.netloc}", u.path.rstrip("/")
    if path:
        candidates = [f"{origin}/.well-known/oauth-authorization-server{path}",
                      f"{origin}/.well-known/openid-configuration{path}",
                      f"{origin}{path}/.well-known/openid-configuration"]
    else:
        candidates = [f"{origin}/.well-known/oauth-authorization-server",
                      f"{origin}/.well-known/openid-configuration"]
    for url in candidates:
        status, _, meta = http("GET", url)
        if status == 200 and meta:
            if meta.get("issuer") != issuer:      # exact string match, no normalizing
                raise AuthError(f"metadata issuer {meta.get('issuer')!r} != {issuer!r}")
            if "S256" not in meta.get("code_challenge_methods_supported", []):
                raise AuthError("authorization server doesn't advertise PKCE S256; refusing")
            return meta
    raise AuthError(f"no authorization server metadata for {issuer}")


# --- authorization --------------------------------------------------------------

def check_iss(as_meta, returned_iss):
    """RFC 9207 decision table, as the MCP spec states it."""
    if returned_iss is not None:
        if returned_iss != as_meta["issuer"]:
            raise AuthError("iss mismatch: the response came from a different authorization server")
    elif as_meta.get("authorization_response_iss_parameter_supported"):
        raise AuthError("iss missing, but the authorization server says it always sends it")


def authorize(as_meta, resource, scopes, user):
    """Authorization code + PKCE (S256) + resource indicator (RFC 8707) + state + iss."""
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)
    query = {"response_type": "code", "client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI,
             "scope": " ".join(sorted(scopes)), "resource": resource, "state": state,
             "code_challenge": challenge, "code_challenge_method": "S256",
             "login_as": user}     # stands in for the browser login + consent screen
    status, headers, _ = http("GET", as_meta["authorization_endpoint"] + "?" + urlencode(query))
    if status != 302:
        raise AuthError(f"authorization request rejected (HTTP {status})")

    # This is what the browser would deliver to REDIRECT_URI.
    cb = {k: v[0] for k, v in parse_qs(urlparse(headers["Location"]).query).items()}
    check_iss(as_meta, cb.get("iss"))           # before trusting anything else in it
    if cb.get("state") != state:
        raise AuthError("state mismatch")
    if "error" in cb:
        raise AuthError(f"authorization failed: {cb['error']}: {cb.get('error_description')}")

    status, _, body = http("POST", as_meta["token_endpoint"], form={
        "grant_type": "authorization_code", "code": cb["code"], "code_verifier": verifier,
        "client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI, "resource": resource})
    if status != 200:
        raise AuthError(f"token request failed: {body}")
    return body["access_token"]


# --- MCP ------------------------------------------------------------------------

class MCPClient:
    """Stateless 2026-07-28 MCP over HTTP, with OAuth discovery and scope step-up."""

    def __init__(self, url, user, log=print):
        self.url, self.user, self.log = url, user, log
        self.token, self.scopes, self.as_meta, self.prm = None, set(), None, None
        self.next_id = 0

    def send(self, method, params=None):
        self.next_id += 1
        params = {**(params or {}), "_meta": {
            "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": CLIENT_INFO}}
        headers = {"Accept": "application/json, text/event-stream",
                   "MCP-Protocol-Version": PROTOCOL_VERSION, "Mcp-Method": method}
        if method == "tools/call":
            headers["Mcp-Name"] = params["name"]
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        return http("POST", self.url, json_body={"jsonrpc": "2.0", "id": self.next_id,
                                                 "method": method, "params": params}, headers=headers)

    def request(self, method, params=None):
        """Send; on 401 (re)authorize, on 403 insufficient_scope step up. Bounded retries."""
        for attempt in range(3):
            status, headers, body = self.send(method, params)
            if status not in (401, 403) or attempt == 2:
                break
            ch = parse_challenge(headers.get("WWW-Authenticate"))
            if status == 403 and ch.get("error") != "insufficient_scope":
                break
            # Step-up asks for the union, so the new token doesn't lose what we had.
            wanted = self.scopes | set(ch.get("scope", "").split())
            self.log(f"HTTP {status} {ch.get('error', 'no token')}: authorizing for {sorted(wanted)}")
            self.login(ch.get("resource_metadata"), wanted)
        if body and "error" in body and "jsonrpc" in body:
            raise RuntimeError(f"{method}: {body['error']}")
        if status != 200:
            raise AuthError(f"{method}: HTTP {status}")
        return body["result"]

    def login(self, prm_hint, scopes):
        if not self.prm:
            self.prm = fetch_resource_metadata(self.url, prm_hint)
            self.log(f"resource metadata: resource={self.prm['resource']} "
                     f"authorization_servers={self.prm['authorization_servers']}")
            self.as_meta = fetch_as_metadata(self.prm["authorization_servers"][0])
            self.log(f"authorization server: {self.as_meta['issuer']} (PKCE S256, iss supported)")
        self.token = authorize(self.as_meta, self.prm["resource"], scopes, self.user)
        self.scopes = set(scopes)
        self.log(f"got token for {self.prm['resource']} with scope {sorted(scopes)}")

    def call_tool(self, name, **args):
        result = self.request("tools/call", {"name": name, "arguments": args})
        text = result["content"][0]["text"]
        return ("ERROR: " + text) if result.get("isError") else text
