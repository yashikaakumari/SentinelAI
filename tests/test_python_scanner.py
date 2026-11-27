import pytest

from sentinelai.models import SourceFile
from sentinelai.scanners.python_ast import scan_python


def rule_ids(code):
    findings, _ = scan_python(SourceFile(path="app.py", content=code))
    return [f.rule_id for f in findings]


@pytest.mark.parametrize(
    "code, expected",
    [
        ("eval(user_input)", "PY001"),
        ("import os\nos.system('ping ' + host)", "PY002"),
        ("from os import system\nsystem(command)", "PY002"),
        ("import subprocess as sp\nsp.run(command, shell=True)", "PY002"),
        ("cur.execute(f'SELECT * FROM t WHERE id = {i}')", "PY003"),
        ("q = 'SELECT * FROM t WHERE n = ' + name\ncur.execute(q)", "PY003"),
        ("q = 'SELECT * FROM t'\nq += where\ncur.execute(q)", "PY003"),
        ("import pickle\npickle.loads(blob)", "PY004"),
        ("import yaml\nyaml.load(text)", "PY004"),
        ("import yaml\nyaml.load(text, Loader=yaml.Loader)", "PY004"),
        ("import hashlib\nhashlib.md5(data)", "PY005"),
        ("import requests\nrequests.get(url, verify=False)", "PY006"),
        ("app.run(debug=True)", "PY007"),
        ("from flask import render_template_string as r\nr(page)", "PY008"),
        ("import tempfile\ntempfile.mktemp()", "PY009"),
    ],
)
def test_detects_unsafe_code(code, expected):
    assert rule_ids(code) == [expected]


@pytest.mark.parametrize(
    "code",
    [
        "eval('1 + 1')",
        "import os\nos.system('clear')",
        "import subprocess\nsubprocess.run(['ls', path])",
        "cur.execute('SELECT * FROM t WHERE id = ?', (i,))",
        "q = 'a' + b\nq = 'SELECT 1'\ncur.execute(q)",
        "import yaml\nyaml.load(text, Loader=yaml.SafeLoader)",
        "import hashlib\nhashlib.md5(data, usedforsecurity=False)",
        "app.run(debug=False)",
    ],
)
def test_ignores_safe_code(code):
    assert rule_ids(code) == []


def test_variables_do_not_leak_between_functions():
    code = (
        "def a(x):\n    q = 'SELECT ' + x\n    return q\n"
        "def b(cur, q):\n    cur.execute(q)\n"
    )
    assert rule_ids(code) == []


def test_each_call_is_reported_once():
    code = "class A:\n    def f(self, x):\n        eval(x)\n"
    assert rule_ids(code) == ["PY001"]


def test_syntax_error_becomes_a_warning():
    findings, warnings = scan_python(SourceFile(path="bad.py", content="def ("))
    assert findings == []
    assert "bad.py" in warnings[0]


def test_very_long_expression_does_not_crash():
    code = "eval(" + " + ".join(["'a'"] * 5000) + " + name)"
    findings, warnings = scan_python(SourceFile(path="long.py", content=code))
    assert [f.rule_id for f in findings] == ["PY001"] or warnings
