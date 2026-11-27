"""Create Markdown, SARIF and JSON reports."""
import json
import re
from urllib.parse import quote

from sentinelai import __version__
from sentinelai.copilot.assistant import summary_text
from sentinelai.models import ScanResult, Severity
from sentinelai.rules import RULES

SARIF_LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}
SECURITY_SCORES = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "2.0",
}


def escape_markdown(text: str) -> str:
    """Stop file names and advisory text from adding links, HTML or headings."""
    text = text.replace("\r", " ").replace("\n", " ")
    return re.sub(r"([\\`*_{}\[\]<>()#|!])", r"\\\1", text)


def fenced(code: str) -> str:
    """Wrap code in a fence that is longer than any run of backticks inside it."""
    longest = max((len(run) for run in re.findall(r"`+", code)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}\n{code}\n{fence}"


def to_markdown(result: ScanResult) -> str:
    lines = [
        f"# SentinelAI report: {escape_markdown(result.name)}",
        "",
        f"Created: {result.created_at}",
        "",
        summary_text(result),
        "",
    ]
    for number, finding in enumerate(result.findings, start=1):
        rule = RULES[finding.rule_id]
        lines += [
            f"## {number}. {finding.title} ({finding.severity.value})",
            "",
            f"* Location: {escape_markdown(finding.path)}, line {finding.line}",
            f"* Rule: {finding.rule_id}, {finding.cwe}, {finding.category}",
        ]
        if finding.detail:
            lines.append(f"* Details: {escape_markdown(finding.detail)}")
        lines += [
            "",
            fenced(finding.snippet),
            "",
            f"**Why it matters:** {rule.why}",
            "",
            f"**Fix:** {rule.fix}",
            "",
        ]
        if rule.example:
            lines += [fenced(rule.example), ""]
    if result.warnings:
        lines += ["## Warnings", ""]
        lines += [f"* {escape_markdown(warning)}" for warning in result.warnings]
        lines.append("")
    return "\n".join(lines)


def to_sarif(result: ScanResult) -> str:
    """SARIF 2.1.0, which GitHub code scanning can display."""
    # GitHub reads the score from the rule, so use the worst severity seen for each rule.
    worst: dict[str, Severity] = {}
    for finding in result.findings:
        current = worst.get(finding.rule_id)
        if current is None or finding.severity.rank > current.rank:
            worst[finding.rule_id] = finding.severity

    rules = [
        {
            "id": rule_id,
            "shortDescription": {"text": RULES[rule_id].title},
            "fullDescription": {"text": RULES[rule_id].why},
            "help": {"text": RULES[rule_id].fix},
            "properties": {
                "security-severity": SECURITY_SCORES[severity],
                "tags": ["security", RULES[rule_id].cwe],
            },
        }
        for rule_id, severity in sorted(worst.items())
    ]
    results = [
        {
            "ruleId": finding.rule_id,
            "level": SARIF_LEVELS[finding.severity],
            "message": {"text": finding.detail or finding.title},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": quote(finding.path)},
                        "region": {"startLine": finding.line},
                    }
                }
            ],
            "partialFingerprints": {"sentinelai/v1": finding.id},
        }
        for finding in result.findings
    ]
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {"name": "SentinelAI", "version": __version__, "rules": rules}
                },
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2)


def to_json(result: ScanResult) -> str:
    return result.model_dump_json(indent=2)


# format name -> (builder, file extension, content type)
FORMATS = {
    "md": (to_markdown, "md", "text/markdown; charset=utf-8"),
    "sarif": (to_sarif, "sarif", "application/sarif+json"),
    "json": (to_json, "json", "application/json"),
}
