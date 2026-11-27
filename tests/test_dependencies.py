import json

import httpx

from sentinelai.models import SourceFile
from sentinelai.scanners.dependencies import OsvClient, collect_packages

ADVISORY = {
    "id": "TEST-0001",
    "summary": "Example advisory used in tests",
    "database_specific": {"severity": "CRITICAL"},
    "affected": [
        {
            "package": {"name": "demo-lib", "ecosystem": "PyPI"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}],
        }
    ],
}


def fake_osv(request):
    if request.url.path.endswith("/querybatch"):
        queries = json.loads(request.content)["queries"]
        results = [
            {"vulns": [{"id": "TEST-0001"}]} if q["package"]["name"] == "demo-lib" else {}
            for q in queries
        ]
        return httpx.Response(200, json={"results": results})
    return httpx.Response(200, json=ADVISORY)


def test_reads_all_supported_files():
    files = [
        SourceFile(
            path="requirements.txt",
            content="demo-lib==1.0\nflask>=2\nother[extra]==3.1 ; python_version>'3'\nx==1.*\n",
        ),
        SourceFile(path="web/package.json", content='{"dependencies": {"a": "1.2.3", "b": "^2"}}'),
        SourceFile(
            path="package-lock.json",
            content='{"packages": {"": {}, "node_modules/@scope/c": {"version": "4.0.0"}}}',
        ),
    ]
    packages, warnings = collect_packages(files)
    assert warnings == []
    assert [(p.name, p.version) for p in packages] == [
        ("demo-lib", "1.0"),
        ("other", "3.1"),
        ("a", "1.2.3"),
        ("@scope/c", "4.0.0"),
    ]


def test_bad_json_becomes_a_warning():
    packages, warnings = collect_packages([SourceFile(path="package.json", content="[1]")])
    assert packages == []
    assert warnings


def test_reports_vulnerable_package():
    packages, _ = collect_packages(
        [SourceFile(path="requirements.txt", content="safe==1.0\ndemo-lib==1.0\n")]
    )
    findings, warnings = OsvClient(httpx.MockTransport(fake_osv)).check(packages)
    assert warnings == []
    assert len(findings) == 1
    assert findings[0].line == 2
    assert findings[0].severity.value == "CRITICAL"
    assert "fixed in 2.0" in findings[0].detail


def test_network_failure_is_reported_not_raised():
    def broken(request):
        raise httpx.ConnectError("offline")

    packages, _ = collect_packages([SourceFile(path="requirements.txt", content="a==1\n")])
    findings, warnings = OsvClient(httpx.MockTransport(broken)).check(packages)
    assert findings == []
    assert "skipped" in warnings[0]


def test_same_problem_with_two_ids_is_reported_once():
    def two_ids(request):
        if request.url.path.endswith("/querybatch"):
            both = [{"id": "A-1"}, {"id": "B-1"}]
            return httpx.Response(200, json={"results": [{"vulns": both}]})
        advisory_id = request.url.path.rsplit("/", 1)[1]
        other = "B-1" if advisory_id == "A-1" else "A-1"
        return httpx.Response(200, json={"id": advisory_id, "aliases": [other]})

    packages, _ = collect_packages([SourceFile(path="requirements.txt", content="a==1\n")])
    findings, _ = OsvClient(httpx.MockTransport(two_ids)).check(packages)
    assert len(findings) == 1
