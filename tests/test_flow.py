"""End-to-end over real HTTP (ports 9000, 8765, 8800). Each test is one rule from the spec."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import client  # noqa: E402
import common  # noqa: E402
from auth_server import AuthServer  # noqa: E402
from common import AS_URL, DOCS_URL, MCP_URL, PROTOCOL_VERSION, SECRETS, http  # noqa: E402
from docs_api import DocsAPI  # noqa: E402
from mcp_server import MCPServer  # noqa: E402

EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS = "urn:ietf:params:oauth:token-type:access_token"


class Flow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        common.VERBOSE = False
        cls.servers = [common.serve(AuthServer, AS_URL), common.serve(DocsAPI, DOCS_URL),
                       common.serve(MCPServer, MCP_URL)]
        cls.as_meta = client.fetch_as_metadata(AS_URL)

    @classmethod
    def tearDownClass(cls):
        for s in cls.servers:
            s.shutdown()
            s.server_close()

    def agent(self, user="alice"):
        return client.MCPClient(MCP_URL, user, log=lambda m: None)

    def user_token(self, scopes=("files:read",)):
        return client.authorize(self.as_meta, MCP_URL, set(scopes), "alice")

    def exchange(self, subject, client_id="mcp-server", scope="files:read", resource=DOCS_URL):
        return http("POST", AS_URL + "/token", form={
            "grant_type": EXCHANGE, "client_id": client_id, "client_secret": SECRETS[client_id],
            "subject_token": subject, "subject_token_type": ACCESS, "resource": resource, "scope": scope})

    # --- the happy path -------------------------------------------------------
    def test_full_flow(self):
        a = self.agent()
        self.assertEqual(a.request("server/discover")["supportedVersions"], [PROTOCOL_VERSION])
        self.assertIn("Q3 plan", a.call_tool("read_file", path="alice/q3-plan.md"))

    def test_user_identity_reaches_the_api(self):
        self.assertTrue(self.agent().call_tool("read_file", path="bob/salaries.csv").startswith("ERROR"))

    def test_step_up_asks_for_the_union_of_scopes(self):
        a = self.agent()
        a.call_tool("list_files")
        self.assertEqual(a.scopes, {"files:read"})
        self.assertIn("shared_with", a.call_tool("share_file", path="alice/q3-plan.md", **{"with": "bob"}))
        self.assertEqual(a.scopes, {"files:read", "files:share"})

    # --- discovery ---------------------------------------------------------------
    def test_401_points_to_metadata_and_scope(self):
        status, headers, _ = client.MCPClient(MCP_URL, "alice").send("server/discover")
        ch = client.parse_challenge(headers["WWW-Authenticate"])
        self.assertEqual(status, 401)
        self.assertTrue(ch["resource_metadata"].startswith("http://localhost:8765/.well-known/"))
        self.assertEqual(ch["scope"], "files:read")

    def test_client_rejects_metadata_for_another_resource(self):
        with self.assertRaises(client.AuthError):
            client.fetch_resource_metadata("http://localhost:8765/other", None)

    # --- authorization request ---------------------------------------------------
    def test_iss_mismatch_is_rejected(self):
        with self.assertRaises(client.AuthError):
            client.check_iss(self.as_meta, "https://evil.example")

    def test_missing_iss_is_rejected_when_advertised(self):
        with self.assertRaises(client.AuthError):
            client.check_iss(self.as_meta, None)

    def test_wrong_pkce_verifier_fails(self):
        from urllib.parse import parse_qs, urlencode, urlparse
        q = {"response_type": "code", "client_id": "demo-agent", "redirect_uri": client.REDIRECT_URI,
             "scope": "files:read", "resource": MCP_URL, "state": "s", "login_as": "alice",
             "code_challenge": "x" * 43, "code_challenge_method": "S256"}
        _, h, _ = http("GET", self.as_meta["authorization_endpoint"] + "?" + urlencode(q))
        code = parse_qs(urlparse(h["Location"]).query)["code"][0]
        status, _, body = http("POST", self.as_meta["token_endpoint"], form={
            "grant_type": "authorization_code", "code": code, "code_verifier": "wrong",
            "client_id": "demo-agent", "redirect_uri": client.REDIRECT_URI, "resource": MCP_URL})
        self.assertEqual((status, body["error"]), (400, "invalid_grant"))

    def test_resource_is_required(self):
        with self.assertRaises(client.AuthError):
            client.authorize(self.as_meta, "", {"files:read"}, "alice")

    # --- token audience ------------------------------------------------------------
    def test_passthrough_is_rejected_by_the_api(self):
        status, _, _ = http("GET", DOCS_URL + "/files", headers={"Authorization": "Bearer " + self.user_token()})
        self.assertEqual(status, 401)

    def test_api_token_is_rejected_by_the_mcp_server(self):
        _, _, body = self.exchange(self.user_token())
        a = self.agent()
        a.token = body["access_token"]
        status, _, _ = a.send("tools/list")
        self.assertEqual(status, 401)

    # --- token exchange policy -------------------------------------------------------
    def test_exchange_cannot_widen_scope(self):
        status, _, body = self.exchange(self.user_token(), scope="files:share")
        self.assertEqual((status, body["error"]), (400, "invalid_scope"))

    def test_only_the_mcp_server_may_exchange(self):
        status, _, body = self.exchange(self.user_token(), client_id="docs-api")
        self.assertEqual((status, body["error"]), (400, "unauthorized_client"))

    def test_exchange_only_to_allowed_apis(self):
        status, _, body = self.exchange(self.user_token(), resource="http://localhost:9999")
        self.assertEqual((status, body["error"]), (400, "invalid_target"))

    def test_exchanged_token_carries_the_actor(self):
        _, _, body = self.exchange(self.user_token())
        _, _, info = http("POST", AS_URL + "/introspect", form={
            "token": body["access_token"], "client_id": "docs-api", "client_secret": SECRETS["docs-api"]})
        self.assertEqual((info["sub"], info["act"]["sub"], info["aud"]), ("alice", "mcp-server", DOCS_URL))

    # --- MCP transport rules -----------------------------------------------------------
    def raw(self, method, params, **header_overrides):
        a = self.agent()
        a.token = self.user_token()
        orig = client.http

        def patched(m, url, json_body=None, form=None, headers=None):
            return orig(m, url, json_body=json_body, form=form, headers={**headers, **header_overrides})
        client.http = patched
        try:
            return a.send(method, params)
        finally:
            client.http = orig

    def test_unsupported_version(self):
        status, _, body = self.raw("tools/list", None, **{"MCP-Protocol-Version": "2025-11-25"})
        self.assertEqual((status, body["error"]["code"]), (400, -32022))
        self.assertEqual(body["error"]["data"]["supported"], [PROTOCOL_VERSION])

    def test_tool_name_header_must_match_body(self):
        status, _, body = self.raw("tools/call", {"name": "read_file", "arguments": {"path": "x"}},
                                   **{"Mcp-Name": "list_files"})
        self.assertEqual((status, body["error"]["code"]), (400, -32020))

    def test_foreign_origin_is_refused(self):
        status, _, _ = self.raw("tools/list", None, Origin="https://evil.example")
        self.assertEqual(status, 403)

    def test_unknown_method(self):
        status, _, body = self.raw("initialize", None)
        self.assertEqual((status, body["error"]["code"]), (404, -32601))


if __name__ == "__main__":
    unittest.main()
