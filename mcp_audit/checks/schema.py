import ast
from mcp_audit.models import CheckResult, Finding, Status


def _is_tool_decorator(decorator: ast.expr) -> bool:
    if isinstance(decorator, ast.Call):
        func = decorator.func
        if isinstance(func, ast.Attribute) and func.attr == "tool":
            return True
        if isinstance(func, ast.Name) and func.id == "tool":
            return True
    if isinstance(decorator, ast.Attribute) and decorator.attr == "tool":
        return True
    if isinstance(decorator, ast.Name) and decorator.id == "tool":
        return True
    return False


def check_schema(source: str) -> CheckResult:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return CheckResult(
            name="Schema Validation",
            status=Status.ERROR,
            summary=f"Could not parse source: {exc}",
        )

    findings: list[Finding] = []
    tool_count = 0

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not any(_is_tool_decorator(d) for d in node.decorator_list):
            continue

        tool_count += 1
        untyped = [
            arg.arg
            for arg in node.args.args
            if arg.arg != "self" and arg.annotation is None
        ]

        if untyped:
            findings.append(Finding(
                line=node.lineno,
                message=f"Tool `{node.name}` has untyped parameters: {', '.join(untyped)}",
                pattern="untyped_parameter",
            ))

    if tool_count == 0:
        return CheckResult(
            name="Schema Validation",
            status=Status.WARN,
            summary="No @*.tool() definitions found. Cannot validate input schemas.",
        )

    if findings:
        return CheckResult(
            name="Schema Validation",
            status=Status.WARN,
            summary=f"{len(findings)} tool(s) have untyped parameters — inputs are not validated.",
            findings=findings,
        )

    return CheckResult(
        name="Schema Validation",
        status=Status.PASS,
        summary=f"All {tool_count} tool(s) have typed parameters.",
    )
