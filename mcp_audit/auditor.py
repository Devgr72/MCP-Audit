from datetime import date
from pathlib import Path

from mcp_audit.checks.auth import check_auth
from mcp_audit.checks.descriptions import check_descriptions
from mcp_audit.checks.rugpull import check_rugpull
from mcp_audit.checks.schema import check_schema
from mcp_audit.models import CheckResult, Status


def _collect_sources(path: Path) -> list[tuple[Path, str]]:
    if path.is_file():
        try:
            return [(path, path.read_text(encoding="utf-8"))]
        except PermissionError:
            return []
    if path.is_dir():
        files = sorted(path.rglob("*.py"))
        result = []
        for f in files:
            try:
                result.append((f, f.read_text(encoding="utf-8")))
            except PermissionError:
                pass
        return result
    return []


def _status_icon(status: Status) -> str:
    return {"pass": "✅", "warn": "⚠️", "error": "❌"}[status.value]


def _render_check(result: CheckResult, index: int) -> str:
    icon = _status_icon(result.status)
    lines = [f"## {index}. {result.name} — {icon} {result.status.value.upper()}"]
    lines.append("")
    lines.append(result.summary)
    for f in result.findings:
        lines.append(f"- Line {f.line}: {f.message}")
    return "\n".join(lines)


def _risk_level(results: list[CheckResult]) -> str:
    warns = sum(1 for r in results if r.status in (Status.WARN, Status.ERROR))
    if warns == 0:
        return "LOW"
    if warns <= 2:
        return "MEDIUM"
    return "HIGH"


def audit(server_path: str) -> str:
    path = Path(server_path).expanduser().resolve()

    if not path.exists():
        return (
            "# MCP Security Audit Report\n\n"
            f"❌ **Error:** Path does not exist: `{server_path}`"
        )

    sources = _collect_sources(path)

    if not sources:
        return (
            "# MCP Security Audit Report\n\n"
            f"❌ **Error:** No Python files found at `{server_path}`"
        )

    combined_source = "\n".join(src for _, src in sources)

    results = [
        check_auth(combined_source),
        check_schema(combined_source),
        check_descriptions(combined_source),
        check_rugpull(combined_source),
    ]

    risk = _risk_level(results)
    today = date.today().isoformat()
    passes = sum(1 for r in results if r.status == Status.PASS)
    warns = sum(1 for r in results if r.status in (Status.WARN, Status.ERROR))

    sections = [
        "# MCP Security Audit Report",
        f"**Target:** `{server_path}`  \n**Date:** {today}  \n**Risk Level:** {risk}",
        "---",
        *[_render_check(r, i + 1) for i, r in enumerate(results)],
        "---",
        "## Summary\n"
        f"- ✅ {passes} check(s) passed\n"
        f"- ⚠️ {warns} warning(s)\n"
        + (
            "- **Recommendation:** Review flagged items before deploying to production."
            if warns > 0
            else "- **All clear.** Server follows security best practices."
        ),
    ]

    return "\n\n".join(sections)
