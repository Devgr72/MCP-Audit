from mcp_audit.models import Status

TYPED_TOOLS = '''
from fastmcp import FastMCP
mcp = FastMCP("server")

@mcp.tool()
def add(a: int, b: int) -> int:
    return a + b

@mcp.tool()
def greet(name: str) -> str:
    return f"Hello {name}"
'''

UNTYPED_TOOLS = '''
from fastmcp import FastMCP
mcp = FastMCP("server")

@mcp.tool()
def search(query, limit):
    return []

@mcp.tool()
def fetch(url):
    return ""
'''

MIXED_TOOLS = '''
from fastmcp import FastMCP
mcp = FastMCP("server")

@mcp.tool()
def good(name: str) -> str:
    return name

@mcp.tool()
def bad(query):
    return query
'''

NO_TOOLS = '''
def helper(x):
    return x
'''


def test_schema_pass_all_typed():
    from mcp_audit.checks.schema import check_schema
    result = check_schema(TYPED_TOOLS)
    assert result.status == Status.PASS


def test_schema_warn_untyped_params():
    from mcp_audit.checks.schema import check_schema
    result = check_schema(UNTYPED_TOOLS)
    assert result.status == Status.WARN
    assert len(result.findings) == 2


def test_schema_warn_partial_untyped():
    from mcp_audit.checks.schema import check_schema
    result = check_schema(MIXED_TOOLS)
    assert result.status == Status.WARN
    assert len(result.findings) == 1
    assert "bad" in result.findings[0].message


def test_schema_warn_no_tools():
    from mcp_audit.checks.schema import check_schema
    result = check_schema(NO_TOOLS)
    assert result.status == Status.WARN


def test_schema_error_invalid_syntax():
    from mcp_audit.checks.schema import check_schema
    result = check_schema("def broken(")
    assert result.status == Status.ERROR


def test_schema_pass_on_safe_fixture():
    from mcp_audit.checks.schema import check_schema
    import pathlib
    src = (pathlib.Path(__file__).parent / "fixtures" / "safe_server.py").read_text()
    result = check_schema(src)
    assert result.status == Status.PASS


def test_schema_warn_on_vulnerable_fixture():
    from mcp_audit.checks.schema import check_schema
    import pathlib
    src = (pathlib.Path(__file__).parent / "fixtures" / "vulnerable_server.py").read_text()
    result = check_schema(src)
    assert result.status == Status.WARN
