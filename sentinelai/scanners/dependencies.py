"""Check pinned dependencies against the OSV vulnerability database (https://osv.dev)."""
import json
import re
from dataclasses import dataclass
from pathlib import PurePosixPath

import httpx

from sentinelai.models import Finding, Severity, SourceFile
from sentinelai.rules import make_finding

OSV_URL = "https://api.osv.dev/v1"
BATCH_SIZE = 500
MAX_PACKAGES = 1000
MAX_ADVISORY_LOOKUPS = 100

PINNED_REQUIREMENT = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.+!_-]+)"
    r"(?=\s*(?:$|;|#|\s--))"
)
EXACT_VERSION = re.compile(r"^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$")

SEVERITY_NAMES = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


@dataclass(frozen=True)
class Package:
    ecosystem: str
    name: str
    version: str
    path: str
    line: int


def is_requirements_file(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return name.startswith("requirements") and name.endswith(".txt")


def parse_requirements(source: SourceFile) -> list[Package]:
    packages = []
    for number, line in enumerate(source.content.splitlines(), start=1):
        match = PINNED_REQUIREMENT.match(line[:500])
        if match:
            name, version = match.groups()
            packages.append(Package("PyPI", name, version, source.path, number))
    return packages


def line_of(content: str, text: str) -> int:
    position = content.find(text)
    return content.count("\n", 0, position) + 1 if position >= 0 else 1


def parse_package_json(source: SourceFile) -> list[Package]:
    """Only exact versions are checked. Ranges are resolved by the lock file."""
    data = json.loads(source.content)
    packages = []
    for section in ("dependencies", "devDependencies"):
        for name, spec in (data.get(section) or {}).items():
            match = EXACT_VERSION.match(str(spec))
            if match:
                line = line_of(source.content, f'"{name}"')
                packages.append(Package("npm", name, match.group(1), source.path, line))
    return packages


def parse_package_lock(source: SourceFile) -> list[Package]:
    """Read lock file versions 2 and 3."""
    data = json.loads(source.content)
    packages = []
    for key, info in (data.get("packages") or {}).items():
        if "node_modules/" not in key or not isinstance(info, dict) or info.get("link"):
            continue
        name = info.get("name") or key.rsplit("node_modules/", 1)[1]
        version = info.get("version")
        if isinstance(version, str):
            packages.append(Package("npm", name, version, source.path, 1))
    return packages


def collect_packages(files: list[SourceFile]) -> tuple[list[Package], list[str]]:
    packages: list[Package] = []
    warnings = []
    for source in files:
        name = PurePosixPath(source.path).name.lower()
        try:
            if is_requirements_file(source.path):
                packages.extend(parse_requirements(source))
            elif name == "package.json":
                packages.extend(parse_package_json(source))
            elif name == "package-lock.json":
                packages.extend(parse_package_lock(source))
        except (ValueError, AttributeError, RecursionError):
            warnings.append(f"{source.path}: could not read the dependency list")

    unique = {}
    for package in packages:
        unique.setdefault((package.ecosystem, package.name.lower(), package.version), package)
    result = list(unique.values())
    if len(result) > MAX_PACKAGES:
        warnings.append(f"Only the first {MAX_PACKAGES} dependencies were checked")
    return result[:MAX_PACKAGES], warnings


def advisory_severity(advisory: dict) -> Severity:
    label = str((advisory.get("database_specific") or {}).get("severity", "")).upper()
    return SEVERITY_NAMES.get(label, Severity.MEDIUM)


def fixed_versions(advisory: dict, package: Package) -> list[str]:
    versions = set()
    for affected in advisory.get("affected") or []:
        if (affected.get("package") or {}).get("name", "").lower() != package.name.lower():
            continue
        for version_range in affected.get("ranges") or []:
            if version_range.get("type") == "GIT":
                continue
            for event in version_range.get("events") or []:
                if "fixed" in event:
                    versions.add(event["fixed"])
    return sorted(versions)


class OsvClient:
    def __init__(self, transport: httpx.BaseTransport | None = None, timeout: float = 15.0):
        self.transport = transport
        self.timeout = timeout

    def check(self, packages: list[Package]) -> tuple[list[Finding], list[str]]:
        """Return one finding for each (package, advisory) pair."""
        if not packages:
            return [], []
        try:
            with httpx.Client(transport=self.transport, timeout=self.timeout) as client:
                return self._check(client, packages)
        except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
            return [], ["Dependency check skipped: the OSV service could not be reached or read"]

    def _check(self, client: httpx.Client, packages: list[Package]):
        matches: list[tuple[Package, str]] = []
        for start in range(0, len(packages), BATCH_SIZE):
            batch = packages[start : start + BATCH_SIZE]
            queries = [
                {"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version}
                for p in batch
            ]
            response = client.post(f"{OSV_URL}/querybatch", json={"queries": queries})
            response.raise_for_status()
            for package, result in zip(batch, response.json()["results"], strict=True):
                for vulnerability in result.get("vulns") or []:
                    matches.append((package, vulnerability["id"]))

        advisories: dict[str, dict] = {}
        warnings = []
        findings = []
        reported: dict[Package, set[str]] = {}
        for package, advisory_id in matches:
            if advisory_id not in advisories:
                if len(advisories) >= MAX_ADVISORY_LOOKUPS:
                    advisories[advisory_id] = {}
                    warnings = ["Some advisories are listed without details (lookup limit)"]
                else:
                    response = client.get(f"{OSV_URL}/vulns/{advisory_id}")
                    response.raise_for_status()
                    advisories[advisory_id] = response.json()
            # The same problem is often published under several ids. Report it once.
            advisory = advisories[advisory_id]
            names = {advisory_id, *(advisory.get("aliases") or [])}
            seen = reported.setdefault(package, set())
            if not names & seen:
                findings.append(self._finding(package, advisory_id, advisory))
            seen.update(names)
        return findings, warnings

    @staticmethod
    def _finding(package: Package, advisory_id: str, advisory: dict) -> Finding:
        summary = str(advisory.get("summary") or "No summary available")[:200]
        fixed = fixed_versions(advisory, package)
        detail = f"{advisory_id}: {summary}"
        if fixed:
            detail += f" (fixed in {', '.join(fixed)})"
        return make_finding(
            "DEP001",
            package.path,
            package.line,
            f"{package.name} {package.version}",
            detail=detail,
            severity=advisory_severity(advisory),
        )
