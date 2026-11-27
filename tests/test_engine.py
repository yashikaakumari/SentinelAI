from sentinelai.engine import scan_files
from sentinelai.models import SourceFile


def test_scan_orders_by_severity_and_scores():
    source = SourceFile(
        path="app.py", content="import hashlib\nhashlib.md5(b'x')\neval(data)\n"
    )
    result = scan_files([source], "demo")
    assert [f.rule_id for f in result.findings] == ["PY001", "PY005"]
    assert result.score == 78
    assert result.grade == "C"
    assert result.files_scanned == 1


def test_clean_code_gets_top_grade():
    result = scan_files([SourceFile(path="ok.py", content="print('hi')")], "clean")
    assert (result.score, result.grade, result.findings) == (100, "A", [])
