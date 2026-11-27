"""Line based checks for JavaScript and TypeScript files."""
import re

from sentinelai.models import Finding, SourceFile
from sentinelai.rules import make_finding
from sentinelai.scanners.secrets import MAX_LINE_LENGTH, redact

# A template literal with ${...}, or a quoted string joined to something with +.
BUILT_STRING = r"""(?:`[^`]*\$\{|(?:"[^"]*"|'[^']*')\s*\+\s*[A-Za-z_$(])"""

# A fixed string literal with nothing joined to it.
FIXED = r"""\s*(?:"[^"]*"|'[^']*'|`[^`$]*`)\s*"""

PATTERNS = [
    ("JS001", re.compile(r"(?<![\w.$])eval\s*\((?!" + FIXED + r"\))")),
    ("JS001", re.compile(r"\bnew\s+Function\s*\(")),
    ("JS002", re.compile(r"\.(?:inner|outer)HTML\s*\+?=(?!=)(?!" + FIXED + r";?\s*$)")),
    ("JS002", re.compile(r"\bdocument\.write(?:ln)?\s*\((?!" + FIXED + r"\))")),
    ("JS002", re.compile(r"\bdangerouslySetInnerHTML\b")),
    (
        "JS003",
        re.compile(
            r"(?:(?<![\w.$])|\bchild_process\.|\bcp\.)exec(?:Sync)?\s*\(\s*[^,)]*?" + BUILT_STRING
        ),
    ),
    (
        "JS004",
        re.compile(
            r"(?i)\.(?:query|execute|raw)\s*\(\s*(?=[\"'`]\s*(?:select|insert|update|delete)\b)"
            + BUILT_STRING
        ),
    ),
    ("JS005", re.compile(r"\brejectUnauthorized\s*:\s*false\b")),
    ("JS005", re.compile(r"NODE_TLS_REJECT_UNAUTHORIZED[\"'\]]*\s*=\s*[\"']?0")),
]

# SQL strings often contain the other kind of quote, for example "name = '" + name.
SQL_CONCAT = re.compile(
    r"""(?i)\.(?:query|execute|raw)\s*\(\s*
    (?:"\s*(?:select|insert|update|delete)\b[^"]*"|'\s*(?:select|insert|update|delete)\b[^']*')
    \s*\+\s*[A-Za-z_$(]""",
    re.VERBOSE,
)


def scan_javascript(source: SourceFile) -> list[Finding]:
    findings = []
    in_block_comment = False
    for number, line in enumerate(source.content.splitlines(), start=1):
        line = line[:MAX_LINE_LENGTH]
        stripped = line.strip()

        if in_block_comment:
            in_block_comment = "*/" not in stripped
            continue
        if stripped.startswith("/*"):
            in_block_comment = "*/" not in stripped
            continue
        if stripped.startswith("//"):
            continue

        matched = {rule_id for rule_id, pattern in PATTERNS if pattern.search(line)}
        if SQL_CONCAT.search(line):
            matched.add("JS004")
        for rule_id in sorted(matched):
            findings.append(make_finding(rule_id, source.path, number, redact(line)))
    return findings
