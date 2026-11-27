from sentinelai.models import SourceFile
from sentinelai.scanners.secrets import redact, scan_secrets

# Fake values are joined at run time so that no real looking secret sits in the repository.
FAKE_AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
FAKE_GITHUB_TOKEN = "ghp_" + "a1B2" * 9


def scan(text):
    return scan_secrets(SourceFile(path="config.py", content=text))


def test_finds_cloud_key_and_masks_it():
    findings = scan(f'key = "{FAKE_AWS_KEY}"')
    assert [f.rule_id for f in findings] == ["SEC001"]
    assert FAKE_AWS_KEY not in findings[0].snippet
    assert "AKIA********" in findings[0].snippet


def test_finds_token_without_assignment():
    assert scan(f"# {FAKE_GITHUB_TOKEN}")


def test_finds_dictionary_and_url_secrets():
    assert scan('settings = {"db_password": "S3cretValue99"}')
    assert scan('config["api_key"] = "abc123def456"')
    assert scan('DB = "postgres://admin:hunter2pass@db.internal/app"')


def test_ignores_placeholders_and_environment_lookups():
    assert scan('password = "changeme"') == []
    assert scan('api_key = "<your key>"') == []
    assert scan('password = os.environ["DB_PASSWORD"]') == []
    assert scan('url = f"postgres://app:{password}@localhost/app"') == []


def test_private_key_is_critical():
    findings = scan("-----BEGIN RSA " + "PRIVATE KEY-----")
    assert findings[0].rule_id == "SEC002"
    assert findings[0].severity.value == "CRITICAL"


def test_redact_leaves_normal_text_alone():
    assert redact("total = price * 2") == "total = price * 2"
