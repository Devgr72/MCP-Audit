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
    except SyntaxError:
        return CheckResult(
            name="Auth Check",
            status=Status.ERROR,
            summary="Could not parse source file.",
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
