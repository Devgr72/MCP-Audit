from mcp_audit.models import Status


SAFE_SOURCE = '''
import os
API_KEY = os.environ.get("MCP_API_KEY", "")

def authenticate(request_token: str) -> bool:
    return request_token == API_KEY
'''

VULNERABLE_SOURCE = '''
from fastmcp import FastMCP
mcp = FastMCP("server")

def greet(name: str) -> str:
    return f"Hello {name}"
'''

BEARER_SOURCE = 'headers = {"Authorization": "Bearer " + token}'


def test_auth_pass_on_identifier():
    from mcp_audit.checks.auth import check_auth
    result = check_auth(SAFE_SOURCE)
    assert result.status == Status.PASS


def test_auth_warn_when_no_auth():
    from mcp_audit.checks.auth import check_auth
    result = check_auth(VULNERABLE_SOURCE)
    assert result.status == Status.WARN


def test_auth_pass_on_bearer_string():
    from mcp_audit.checks.auth import check_auth
    result = check_auth(BEARER_SOURCE)
    assert result.status == Status.PASS


def test_auth_error_on_invalid_syntax():
    from mcp_audit.checks.auth import check_auth
    result = check_auth("def broken(")
    assert result.status == Status.ERROR


def test_auth_pass_on_safe_fixture():
    from mcp_audit.checks.auth import check_auth
    import pathlib
    src = (pathlib.Path(__file__).parent / "fixtures" / "safe_server.py").read_text()
    result = check_auth(src)
    assert result.status == Status.PASS


def test_auth_warn_on_vulnerable_fixture():
    from mcp_audit.checks.auth import check_auth
    import pathlib
    src = (pathlib.Path(__file__).parent / "fixtures" / "vulnerable_server.py").read_text()
    result = check_auth(src)
    assert result.status == Status.WARN
