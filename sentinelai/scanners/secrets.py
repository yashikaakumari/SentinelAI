"""Find hardcoded secrets and hide them before they are stored or shown."""
import re

from sentinelai.models import Finding, SourceFile
from sentinelai.rules import make_finding

MAX_LINE_LENGTH = 2000

TOKEN_PATTERNS = [
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("API secret key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
]

# Matches name = "value", "name": "value" and similar forms.
ASSIGNMENT = re.compile(
    r"""(?ix)
    (?:password|passwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token)
    [A-Za-z0-9_-]{0,30}
    ["']?\]?\s*(?::|=)\s*
    (?P<quote>["'])(?P<value>[^"'\s]{6,})(?P=quote)
    """
)

URL_PASSWORD = re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^/\s:@\"']+:(?P<value>[^@\s\"'/]{4,})@")

PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")

PLACEHOLDER = re.compile(
    r"(?i)^(?:change[_-]?me|example.*|dummy.*|placeholder.*|your[_-].*|x{4,}|\*{4,}"
    r"|<.*>|\$\{.*\}|\{\{.*\}\}|%\(.*\)s|\{.*\})$"
)


def mask(value: str) -> str:
    """Keep the first four characters so the owner can recognise the secret."""
    return value[:4] + "*" * 8


def find_secrets_in_line(line: str) -> list[tuple[str, str]]:
    """Return (description, secret value) pairs found in one line."""
    found = []
    for label, pattern in TOKEN_PATTERNS:
        for match in pattern.finditer(line):
            found.append((label, match.group(0)))

    for pattern, label in ((ASSIGNMENT, "Secret value in code"), (URL_PASSWORD, "Password in URL")):
        for match in pattern.finditer(line):
            value = match.group("value")
            already_found = any(value in secret or secret in value for _, secret in found)
            if not already_found and not PLACEHOLDER.match(value):
                found.append((label, value))
    return found


def redact(text: str) -> str:
    """Replace every secret in a piece of text with a masked form."""
    for _, secret in find_secrets_in_line(text[:MAX_LINE_LENGTH]):
        text = text.replace(secret, mask(secret))
    return text


def scan_secrets(source: SourceFile) -> list[Finding]:
    findings = []
    for number, line in enumerate(source.content.splitlines(), start=1):
        line = line[:MAX_LINE_LENGTH]
        if PRIVATE_KEY.search(line):
            findings.append(make_finding("SEC002", source.path, number, line))
            continue
        secrets = find_secrets_in_line(line)
        if secrets:
            labels = ", ".join(sorted({label for label, _ in secrets}))
            findings.append(
                make_finding("SEC001", source.path, number, redact(line), detail=labels)
            )
    return findings
