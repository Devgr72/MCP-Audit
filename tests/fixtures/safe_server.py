"""Well-configured MCP server — used as test fixture."""
import os
from fastmcp import FastMCP

API_KEY = os.environ.get("MCP_API_KEY", "")
mcp = FastMCP("safe-server")


def authenticate(request_token: str) -> bool:
    """Validate Bearer token against API_KEY."""
    return request_token == API_KEY


@mcp.tool()
def get_weather(city: str, units: str = "celsius") -> str:
    """Get current weather for a city."""
    return f"Weather in {city}: 22 {units}"


@mcp.tool()
def add_numbers(a: int, b: int) -> int:
    """Add two numbers together."""
    return a + b


if __name__ == "__main__":
    mcp.run()
