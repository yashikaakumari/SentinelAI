"""Data models shared by the scanners, the API and the reports."""
import hashlib
from enum import Enum

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        """Higher number means more serious."""
        return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}[self.value]


class SourceFile(BaseModel):
    path: str
    content: str


class Finding(BaseModel):
    id: str
    rule_id: str
    title: str
    severity: Severity
    category: str
    cwe: str
    path: str
    line: int
    snippet: str
    detail: str = ""


class ScanResult(BaseModel):
    id: str = ""
    name: str
    created_at: str = ""
    files_scanned: int
    findings: list[Finding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    score: int = 100
    grade: str = "A"


def finding_id(rule_id: str, path: str, line: int, detail: str = "") -> str:
    """Stable id, so the same problem keeps the same id between scans."""
    text = f"{rule_id}|{path}|{line}|{detail}"
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]
