from fastmcp import FastMCP
from mcp_audit.auditor import audit

mcp = FastMCP("mcp-audit", description="Static security auditor for MCP servers")


@mcp.tool()
def audit_server(server_path: str) -> str:
    """Audit an MCP server's Python source for security issues. Returns a markdown report."""
    return audit(server_path)


if __name__ == "__main__":
    mcp.run()
