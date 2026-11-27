"""Run every scanner over a set of files."""
from datetime import datetime, timezone
from pathlib import PurePosixPath
from uuid import uuid4

from sentinelai.models import ScanResult, SourceFile
from sentinelai.scanners.dependencies import OsvClient, collect_packages
from sentinelai.scanners.javascript import scan_javascript
from sentinelai.scanners.python_ast import scan_python
from sentinelai.scanners.secrets import scan_secrets
from sentinelai.scoring import priority_order, score_findings

JAVASCRIPT_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}


def scan_files(
    files: list[SourceFile],
    name: str,
    warnings: list[str] | None = None,
    osv_client: OsvClient | None = None,
) -> ScanResult:
    """Scan the files. Dependencies are checked only when an OSV client is given."""
    findings = []
    all_warnings = list(warnings or [])

    for source in files:
        suffix = PurePosixPath(source.path).suffix.lower()
        findings.extend(scan_secrets(source))
        if suffix == ".py":
            python_findings, python_warnings = scan_python(source)
            findings.extend(python_findings)
            all_warnings.extend(python_warnings)
        elif suffix in JAVASCRIPT_SUFFIXES:
            findings.extend(scan_javascript(source))

    if osv_client is not None:
        packages, package_warnings = collect_packages(files)
        dependency_findings, osv_warnings = osv_client.check(packages)
        findings.extend(dependency_findings)
        all_warnings.extend(package_warnings + osv_warnings)

    unique = list({finding.id: finding for finding in findings}.values())
    score, grade = score_findings(unique)
    return ScanResult(
        id=uuid4().hex,
        name=name,
        created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        files_scanned=len(files),
        findings=priority_order(unique),
        warnings=all_warnings,
        score=score,
        grade=grade,
    )
