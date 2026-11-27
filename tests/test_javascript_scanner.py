import pytest

from sentinelai.models import SourceFile
from sentinelai.scanners.javascript import scan_javascript


def rule_ids(code):
    return [f.rule_id for f in scan_javascript(SourceFile(path="app.js", content=code))]


@pytest.mark.parametrize(
    "code, expected",
    [
        ("eval(input);", "JS001"),
        ("const f = new Function(body);", "JS001"),
        ("box.innerHTML = name;", "JS002"),
        ("box.innerHTML = `<b>${name}</b>`;", "JS002"),
        ("<div dangerouslySetInnerHTML={{ __html: bio }} />", "JS002"),
        ("exec(`ping ${host}`);", "JS003"),
        ("child_process.execSync('ls ' + dir);", "JS003"),
        ('db.query("SELECT * FROM u WHERE id = " + id);', "JS004"),
        ("db.query(\"SELECT * FROM u WHERE n = '\" + name + \"'\");", "JS004"),
        ("db.query(`SELECT * FROM u WHERE id = ${id}`);", "JS004"),
        ("const a = { rejectUnauthorized: false };", "JS005"),
    ],
)
def test_detects_unsafe_code(code, expected):
    assert rule_ids(code) == [expected]


@pytest.mark.parametrize(
    "code",
    [
        'box.innerHTML = "";',
        "box.textContent = name;",
        "if (box.innerHTML === name) {}",
        "const m = pattern.exec('a' + b);",
        'db.query("SELECT * FROM u WHERE id = ?", [id]);',
        "// eval(input);",
        "/*\n eval(input);\n*/",
        "retrieval(input);",
    ],
)
def test_ignores_safe_code(code):
    assert rule_ids(code) == []


@pytest.mark.parametrize(
    "code", ["eval( '1' );", "box.innerHTML = '<br>';", 'document.write( "ok" );']
)
def test_ignores_fixed_strings(code):
    assert rule_ids(code) == []
