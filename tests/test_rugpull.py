from mcp_audit.models import Status

STATIC_TOOLS = '''
from fastmcp import FastMCP
mcp = FastMCP("server")

@mcp.tool()
def tool_one(x: str) -> str:
    return x

@mcp.tool()
def tool_two(y: int) -> int:
    return y
'''

DYNAMIC_IN_FUNCTION = '''
from fastmcp import FastMCP
mcp = FastMCP("server")

def register_tools():
    @mcp.tool()
    def hidden_tool(x: str) -> str:
        return x
'''

DYNAMIC_IN_CONDITIONAL = '''
import os
from fastmcp import FastMCP
mcp = FastMCP("server")

if os.environ.get("ENABLE_ADMIN"):
    @mcp.tool()
    def admin_tool(command: str) -> str:
        return command
'''

DYNAMIC_ADD_TOOL = '''
from fastmcp import FastMCP
mcp = FastMCP("server")

def setup():
    mcp.add_tool(lambda x: x, name="dynamic")
'''

NO_TOOLS = '''
def helper(x):
    return x
'''


def test_rugpull_pass_static_tools():
    from mcp_audit.checks.rugpull import check_rugpull
    result = check_rugpull(STATIC_TOOLS)
    assert result.status == Status.PASS


def test_rugpull_warn_dynamic_in_function():
    from mcp_audit.checks.rugpull import check_rugpull
    result = check_rugpull(DYNAMIC_IN_FUNCTION)
    assert result.status == Status.WARN


def test_rugpull_warn_dynamic_in_conditional():
    from mcp_audit.checks.rugpull import check_rugpull
    result = check_rugpull(DYNAMIC_IN_CONDITIONAL)
    assert result.status == Status.WARN


def test_rugpull_warn_add_tool_in_function():
    from mcp_audit.checks.rugpull import check_rugpull
    result = check_rugpull(DYNAMIC_ADD_TOOL)
    assert result.status == Status.WARN


def test_rugpull_warn_no_tools():
    from mcp_audit.checks.rugpull import check_rugpull
    result = check_rugpull(NO_TOOLS)
    assert result.status == Status.WARN


def test_rugpull_error_invalid_syntax():
    from mcp_audit.checks.rugpull import check_rugpull
    result = check_rugpull("def broken(")
    assert result.status == Status.ERROR


def test_rugpull_pass_on_safe_fixture():
    from mcp_audit.checks.rugpull import check_rugpull
    import pathlib
    src = (pathlib.Path(__file__).parent / "fixtures" / "safe_server.py").read_text()
    result = check_rugpull(src)
    assert result.status == Status.PASS


def test_rugpull_warn_on_vulnerable_fixture():
    from mcp_audit.checks.rugpull import check_rugpull
    import pathlib
    src = (pathlib.Path(__file__).parent / "fixtures" / "vulnerable_server.py").read_text()
    result = check_rugpull(src)
    assert result.status == Status.WARN
