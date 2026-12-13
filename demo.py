"""Run the whole thing: three servers plus a client, in one process.

    python3 demo.py
"""
import common
from auth_server import AuthServer
from client import MCPClient
from docs_api import DocsAPI
from mcp_server import MCPServer


def step(n, text):
    print(f"\n{n}. {text}")


def main():
    servers = [common.serve(AuthServer, common.AS_URL), common.serve(DocsAPI, common.DOCS_URL),
               common.serve(MCPServer, common.MCP_URL)]
    print(f"authorization server {common.AS_URL}\nMCP server           {common.MCP_URL}\n"
          f"Docs API             {common.DOCS_URL}\nMCP protocol         {common.PROTOCOL_VERSION}")
    try:
        agent = MCPClient(common.MCP_URL, user="alice", log=lambda m: print("    [agent] " + m))

        step(1, "The agent knows only the MCP URL. First call: no token, so it discovers how to get one")
        info = agent.request("server/discover")
        print(f"    server {info['_meta']['io.modelcontextprotocol/serverInfo']['name']} "
              f"speaks {info['supportedVersions']}")

        step(2, "List tools")
        tools = agent.request("tools/list")["tools"]
        print("    " + ", ".join(t["name"] for t in tools))

        step(3, "Use them. The MCP server swaps alice's token for a narrow Docs API token each time")
        print("    list_files ->", agent.call_tool("list_files"))
        print("    read_file  ->", agent.call_tool("read_file", path="alice/q3-plan.md"))

        step(4, "A prompt-injected request for bob's file. The Docs API still sees alice, so it says no")
        print("    read_file  ->", agent.call_tool("read_file", path="bob/salaries.csv"))

        step(5, "A tool that needs more scope: 403 insufficient_scope, the agent steps up, retries")
        print("    share_file ->", agent.call_tool("share_file", path="alice/q3-plan.md", **{"with": "bob"}))
    finally:
        for s in servers:
            s.shutdown()


if __name__ == "__main__":
    main()
