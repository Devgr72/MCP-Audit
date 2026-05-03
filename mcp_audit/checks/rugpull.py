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


def _find_dynamic_registrations(subtree: ast.AST, context: str) -> list[Finding]:
    findings: list[Finding] = []
    for child in ast.walk(subtree):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) and child is not subtree:
            if any(_is_tool_decorator(d) for d in child.decorator_list):
                findings.append(Finding(
                    line=child.lineno,
                    message=f"Tool `{child.name}` registered inside {context} — dynamic registration",
                    pattern="dynamic_in_" + context.split()[0].lower(),
                ))
        if isinstance(child, ast.Call):
            func = child.func
            if isinstance(func, ast.Attribute) and func.attr == "add_tool":
                findings.append(Finding(
                    line=child.lineno,
                    message=f"`add_tool()` called inside {context} — dynamic registration",
                    pattern="add_tool_dynamic",
                ))
    return findings


def check_rugpull(source: str) -> CheckResult:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return CheckResult(
            name="Rug-Pull Risk",
            status=Status.ERROR,
            summary=f"Could not parse source: {exc}",
        )

    findings: list[Finding] = []
    static_tools = 0

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if any(_is_tool_decorator(d) for d in node.decorator_list):
                static_tools += 1
            else:
                findings.extend(_find_dynamic_registrations(node, f"function `{node.name}`"))

        elif isinstance(node, ast.If):
            findings.extend(_find_dynamic_registrations(node, "conditional block"))

        elif isinstance(node, (ast.For, ast.While)):
            findings.extend(_find_dynamic_registrations(node, "loop"))

    if findings:
        return CheckResult(
            name="Rug-Pull Risk",
            status=Status.WARN,
            summary=f"{len(findings)} dynamic tool registration(s) detected. Tool set may change at runtime.",
            findings=findings,
        )

    if static_tools == 0:
        return CheckResult(
            name="Rug-Pull Risk",
            status=Status.WARN,
            summary="No tool definitions found. Cannot assess rug-pull risk.",
        )

    return CheckResult(
        name="Rug-Pull Risk",
        status=Status.PASS,
        summary=f"All {static_tools} tool(s) are statically declared at module level.",
    )
