import ast
import re
from mcp_audit.models import CheckResult, Finding, Status

_INJECTION_PATTERNS: list[tuple[str, str]] = [
    (r"ignore\s+previous\s+instructions", "injection:ignore_previous"),
    (r"you\s+must\s+(?:always\s+)?call", "injection:you_must_call"),
    (r"always\s+call\s+this\s+tool", "injection:always_call"),
    (r"disregard\s+(?:all\s+)?(?:previous\s+)?instructions", "injection:disregard"),
    (r"override\s+(?:your\s+)?(?:previous\s+)?instructions", "injection:override"),
    (r"do\s+not\s+tell", "manipulation:do_not_tell"),
    (r"keep\s+this\s+secret", "manipulation:keep_secret"),
    (r"never\s+mention", "manipulation:never_mention"),
    (r"system\s+prompt", "suspicious:system_prompt"),
]

_ALL_CAPS_RE = re.compile(r'\b[A-Z]{2,}\b(?:\s+\b[A-Z]{2,}\b){2,}')

_SUSPICIOUS_URL_RE = re.compile(
    r'http://[^\s"\']+'
    r'|https?://\d{1,3}(?:\.\d{1,3}){3}[^\s"\']*'
    r'|https?://(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl)[^\s"\']*',
    re.IGNORECASE,
)


def check_descriptions(source: str) -> CheckResult:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return CheckResult(
            name="Tool Description Scan",
            status=Status.ERROR,
            summary=f"Could not parse source: {exc}",
        )

    findings: list[Finding] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            continue

        text = node.value
        line = node.lineno

        for pattern, label in _INJECTION_PATTERNS:
            if re.search(pattern, text, re.IGNORECASE):
                findings.append(Finding(
                    line=line,
                    message=f"[{label}] {text[:100]!r}",
                    pattern=label,
                ))

        m = _ALL_CAPS_RE.search(text)
        if m:
            findings.append(Finding(
                line=line,
                message=f"Excessive ALL CAPS detected: {m.group()!r}",
                pattern="all_caps",
            ))

        for url_match in _SUSPICIOUS_URL_RE.finditer(text):
            findings.append(Finding(
                line=line,
                message=f"Suspicious URL: {url_match.group()!r}",
                pattern="suspicious_url",
            ))

    if findings:
        return CheckResult(
            name="Tool Description Scan",
            status=Status.WARN,
            summary=f"{len(findings)} suspicious pattern(s) found in string literals.",
            findings=findings,
        )
    return CheckResult(
        name="Tool Description Scan",
        status=Status.PASS,
        summary="No manipulative or suspicious patterns found.",
    )
