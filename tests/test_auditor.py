import pathlib
from mcp_audit.auditor import audit


def test_audit_nonexistent_path():
    result = audit("/nonexistent/path/server.py")
    assert "Error" in result
    assert "does not exist" in result


def test_audit_returns_markdown_string(tmp_path):
    server = tmp_path / "server.py"
    server.write_text("""
from fastmcp import FastMCP
import os
API_KEY = os.environ.get("KEY", "")
mcp = FastMCP("test")

@mcp.tool()
def hello(name: str) -> str:
    \"\"\"Greet a user by name.\"\"\"
    return f"Hello {name}"
""")
    result = audit(str(server))
    assert "# MCP Security Audit Report" in result
    assert "Auth Check" in result
    assert "Schema Validation" in result
    assert "Tool Description Scan" in result
    assert "Rug-Pull Risk" in result
    assert "Summary" in result


def test_audit_directory_scans_all_py_files(tmp_path):
    (tmp_path / "a.py").write_text("API_KEY = 'secret'\n")
    (tmp_path / "b.py").write_text("x = 1\n")
    result = audit(str(tmp_path))
    assert "# MCP Security Audit Report" in result


def test_audit_empty_directory(tmp_path):
    result = audit(str(tmp_path))
    assert "No Python files" in result


def test_audit_risk_level_appears_in_report(tmp_path):
    server = tmp_path / "server.py"
    server.write_text("x = 1\n")
    result = audit(str(server))
    assert any(level in result for level in ("LOW", "MEDIUM", "HIGH"))


def test_audit_syntax_error_file(tmp_path):
    server = tmp_path / "server.py"
    server.write_text("def broken(")
    result = audit(str(server))
    assert "# MCP Security Audit Report" in result


def test_audit_safe_fixture():
    result = audit(str(pathlib.Path(__file__).parent / "fixtures" / "safe_server.py"))
    assert "PASS" in result


def test_audit_vulnerable_fixture():
    result = audit(str(pathlib.Path(__file__).parent / "fixtures" / "vulnerable_server.py"))
    assert "WARN" in result
