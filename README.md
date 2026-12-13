# MCP authorization, done right

A small, runnable reference for securing a remote MCP server that calls another API
**on the user's behalf**. It targets the MCP spec revision
[**2026-07-28**](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).
It uses the Python 3.11+ standard library and nothing else, so every protocol message is
in plain sight.

```
python3 demo.py                          # run the whole flow, with a narrated log
python3 -m unittest discover -s tests    # 19 tests, one per rule
```

## The picture

```
alice ──consents──▶ demo-agent ──token (aud=MCP server)──▶ MCP server ──token (aud=Docs API)──▶ Docs API
                    MCP client                             exchanges it at the AS              sees sub=alice,
                                                           (RFC 8693)                          act=mcp-server
```

| File | Role | What it enforces |
|---|---|---|
| `auth_server.py` | Authorization server | PKCE S256, exact redirect URIs, `resource` required, `iss` on every response, scope can only shrink on exchange, only the MCP server may exchange |
| `mcp_server.py` | MCP server = OAuth resource server | Origin check, 401 + discovery pointer, token audience = itself, MCP version and header checks, per-tool scope (403 for step-up), token exchange downstream |
| `docs_api.py` | Downstream API | Token audience = itself, scope, **its own ACL applied to the user** |
| `client.py` | MCP client (the agent) | Metadata discovery and validation, PKCE, `state`, `iss` check, `resource`, scope step-up |
| `demo.py` | Runs all of the above in one process | |

## The rules, and where they live

**Discovery.** The client starts with only the MCP URL.
1. With no token, the server answers `401` with `WWW-Authenticate: Bearer resource_metadata="…", scope="files:read"`. The scope is the least that does anything useful.
2. The client fetches the [Protected Resource Metadata (RFC 9728)](https://www.rfc-editor.org/rfc/rfc9728) and **checks that its `resource` is the server it is talking to**.
3. The client fetches the authorization server's metadata in the order the spec gives. It **rejects the metadata unless `issuer` matches exactly** and **refuses to continue if PKCE S256 isn't advertised**.

**Getting a token.**
- Authorization code + **PKCE S256** + `state` + **`resource=<MCP URL>`** ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)) on both the authorize and token requests. The token is then bound to this one MCP server.
- **`iss` in the authorization response** ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)). The client checks it against the issuer it recorded *before* trusting the code. New in 2026-07-28. It stops authorization-server mix-up attacks.
- The client is **pre-registered**. If you can't pre-register, use Client ID Metadata Documents. 2026-07-28 deprecates Dynamic Client Registration, and client credentials are bound to the issuer that minted them.

**Using it.**
- The MCP server accepts **only tokens whose audience is itself**. A token for anything else gets `401`.
- Each tool declares a scope. If the token lacks it, the server returns `403` with `error="insufficient_scope", scope="files:share"`. The client re-authorizes for the **union** of its current and needed scopes and retries, with a retry limit.

**Calling the downstream API: the part most implementations get wrong.**
- ❌ **Passthrough:** forwarding the user's token. The spec forbids it, and the Docs API rejects it here because the audience is wrong.
- ❌ **Service account:** calling the API as the server itself. Every user then gets the server's access, and a prompt injection reads anyone's files.
- ✅ **Token exchange ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)):** the MCP server trades the user's token for a new one with `aud=Docs API`, the **one scope** the tool needs, and a 60-second lifetime. The user stays `sub`, and the server is recorded in `act`. The API applies its own ACL to the user. That is why step 4 of the demo (an injected "read bob's salaries") fails, even though the agent asked nicely.

**MCP 2026-07-28 transport.**
- No `initialize` handshake and no sessions. Every request carries `MCP-Protocol-Version` and `_meta["io.modelcontextprotocol/protocolVersion"]`, and the server checks that they match. `server/discover` replaces the handshake.
- The `Mcp-Method` and `Mcp-Name` headers mirror the body so gateways can route and authorize without parsing JSON. The server **rejects a mismatch** (`-32020`); otherwise a gateway could approve one tool while the server runs another.
- An unsupported version gets `400`, `-32022`, with `data.supported`.
- The server validates `Origin` to block DNS rebinding.

## What's simplified (don't copy these parts)

- **Login and consent:** the `login_as` parameter stands in for the browser login page and consent screen.
- **Tokens:** they're opaque and checked through introspection ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)), with tokens stored in memory. JWTs signed with the authorization server's private key work too; just never share a signing key with resource servers.
- **Client secrets:** they're in `common.py`. Use a secret store, and prefer `private_key_jwt` or mTLS.
- **Transport:** plain HTTP on localhost. Use HTTPS everywhere else.
- **Refresh tokens and SSE responses:** not covered.

## Next steps

- **Build it with the SDK:** the official [Understanding Authorization in MCP](https://modelcontextprotocol.io/docs/tutorials/security/authorization) tutorial covers the client-to-MCP-server half using the official SDKs, on spec 2026-07-28. It doesn't cover the downstream token exchange.
- **The same flow on a real identity provider:** [MCP on-behalf-of](https://dev.to/cr0hn/mcp-on-behalf-of-how-an-mcp-server-calls-your-api-as-the-user-without-forwarding-their-token-527b) runs this exchange on Keycloak. It also measures where a real IdP differs from the ideal shown here: Keycloak adds no `act` claim; asking for a scope the user lacks returns a token with an *empty* scope instead of an error; and the exchanged token keeps the original's expiry. Test your own IdP for each of these.

## Going further

- **Sender-constrained tokens ([DPoP, RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)).** PKCE protects the authorization code; DPoP binds the *access token* to a key the client holds, so a leaked token is useless on its own.
- **Plan for post-quantum signatures.** [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547) deprecates RSA and ECC after 2030 and disallows them after 2035. That covers what usually signs JWTs, DPoP proofs, `private_key_jwt` and mTLS certificates. PKCE S256 and HMAC are hash-based and unaffected. Build in algorithm agility now: never hard-code `alg`, and publish keys through JWKS. Track ML-DSA for JOSE ([RFC 9964](https://datatracker.ietf.org/doc/rfc9964/)).
