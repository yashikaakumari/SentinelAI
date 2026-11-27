import json

from sentinelai.engine import scan_files
from sentinelai.models import SourceFile
from sentinelai.reports import fenced, to_markdown, to_sarif


def sample():
    return scan_files([SourceFile(path="my app/<x>.py", content="eval(data)")], "[demo](x)")


def test_markdown_escapes_names():
    report = to_markdown(sample())
    assert "\\[demo\\]\\(x\\)" in report
    assert "\\<x\\>.py" in report


def test_fence_is_longer_than_content():
    assert fenced("a ``` b").startswith("````\n")


def test_sarif_structure():
    document = json.loads(to_sarif(sample()))
    run = document["runs"][0]
    assert document["version"] == "2.1.0"
    assert run["results"][0]["ruleId"] == "PY001"
    assert run["tool"]["driver"]["rules"][0]["id"] == "PY001"
    location = run["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "my%20app/%3Cx%3E.py"
