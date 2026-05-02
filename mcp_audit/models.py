from dataclasses import dataclass, field
from enum import Enum


class Status(Enum):
    PASS = "pass"
    WARN = "warn"
    ERROR = "error"


@dataclass
class Finding:
    line: int
    message: str
    pattern: str


@dataclass
class CheckResult:
    name: str
    status: Status
    summary: str
    findings: list[Finding] = field(default_factory=list)
