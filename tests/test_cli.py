import json

from sentinelai.cli import main


def test_scan_writes_report_and_fails_the_build(tmp_path, capsys):
    (tmp_path / "app.py").write_text("eval(data)\n")
    report = tmp_path / "out" / "report.json"
    code = main(
        ["scan", str(tmp_path), "--no-deps", "--format", "json", "--output", str(report),
         "--fail-on", "high"]
    )
    assert code == 1
    assert json.loads(report.read_text())["findings"][0]["rule_id"] == "PY001"
    assert "1 finding" in capsys.readouterr().out


def test_clean_project_passes(tmp_path):
    (tmp_path / "app.py").write_text("print('ok')\n")
    assert main(["scan", str(tmp_path), "--no-deps", "--fail-on", "low"]) == 0


def test_missing_path_is_an_error(tmp_path):
    assert main(["scan", str(tmp_path / "none"), "--no-deps"]) == 2


def test_server_needs_a_key_on_the_network(monkeypatch):
    monkeypatch.delenv("SENTINEL_API_KEY", raising=False)
    assert main(["serve", "--host", "0.0.0.0"]) == 2
