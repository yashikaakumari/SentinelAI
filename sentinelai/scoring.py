"""Turn a list of findings into a simple score and grade."""
from sentinelai.models import Finding, Severity

PENALTY = {Severity.CRITICAL: 30, Severity.HIGH: 15, Severity.MEDIUM: 7, Severity.LOW: 2}
GRADES = [(90, "A"), (75, "B"), (60, "C"), (40, "D")]


def score_findings(findings: list[Finding]) -> tuple[int, str]:
    """Return (score from 0 to 100, grade from A to F)."""
    score = max(0, 100 - sum(PENALTY[f.severity] for f in findings))
    grade = next((letter for limit, letter in GRADES if score >= limit), "F")
    # A project with a serious problem should never look healthy.
    if grade in ("A", "B") and any(f.severity.rank >= Severity.HIGH.rank for f in findings):
        grade = "C"
    return score, grade


def priority_order(findings: list[Finding]) -> list[Finding]:
    """Most serious first, then by location."""
    return sorted(findings, key=lambda f: (-f.severity.rank, f.path, f.line, f.rule_id))
