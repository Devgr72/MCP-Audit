import ast
import re
from mcp_audit.models import CheckResult, Finding, Status

_AUTH_RE = re.compile(
    r'\b(Authorization|Bearer|api[_-]?key|OAuth|authenticate|password|token|verify)\b',
    re.IGNORECASE,
)


def check_auth(source: str) -> CheckResult:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return CheckResult(
            name="Auth Check",
            status=Status.ERROR,
            summary=f"Could not parse source: {exc}",
        )

    findings: list[Finding] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if _AUTH_RE.search(node.value):
                findings.append(Finding(
                    line=node.lineno,
                    message=f"Auth pattern in string literal: {node.value[:60]!r}",
                    pattern="string_literal",
                ))
        elif isinstance(node, ast.Name) and _AUTH_RE.search(node.id):
            findings.append(Finding(
                line=node.lineno,
                message=f"Auth pattern in identifier: {node.id!r}",
                pattern="identifier",
            ))
        elif isinstance(node, ast.Attribute) and _AUTH_RE.search(node.attr):
            findings.append(Finding(
                line=node.lineno,
                message=f"Auth pattern in attribute: {node.attr!r}",
                pattern="attribute",
            ))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if _AUTH_RE.search(node.name):
                findings.append(Finding(
                    line=node.lineno,
                    message=f"Auth pattern in function name: {node.name!r}",
                    pattern="function_name",
                ))
        elif isinstance(node, ast.arg) and _AUTH_RE.search(node.arg):
            findings.append(Finding(
                line=node.lineno,
                message=f"Auth pattern in parameter name: {node.arg!r}",
                pattern="parameter_name",
            ))

    if findings:
        return CheckResult(
            name="Auth Check",
            status=Status.PASS,
            summary=f"Authentication patterns detected ({len(findings)} occurrence(s)).",
            findings=findings,
        )
    return CheckResult(
        name="Auth Check",
        status=Status.WARN,
        summary="No authentication patterns detected. This server may accept all connections without verification.",
    )
