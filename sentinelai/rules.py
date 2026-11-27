"""The rule catalogue. Each rule also carries the offline guidance used by the copilot."""
from dataclasses import dataclass

from sentinelai.models import Finding, Severity, finding_id

INJECTION = "A05:2025 Injection"
CRYPTO = "A04:2025 Cryptographic Failures"
MISCONFIG = "A02:2025 Security Misconfiguration"
INTEGRITY = "A08:2025 Software or Data Integrity Failures"
AUTH = "A07:2025 Authentication Failures"
SUPPLY_CHAIN = "A03:2025 Software Supply Chain Failures"


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: Severity
    category: str
    cwe: str
    why: str
    fix: str
    example: str = ""


_RULES = [
    Rule(
        "PY001", "Dynamic code execution with eval or exec", Severity.HIGH, INJECTION, "CWE-95",
        "If any part of the string comes from a user, they can run any Python code on the server.",
        "Parse the data instead of executing it. Use ast.literal_eval for Python literals, "
        "json.loads for JSON, or a dictionary that maps allowed names to functions.",
        "value = ast.literal_eval(user_text)",
    ),
    Rule(
        "PY002", "OS command run through a shell", Severity.HIGH, INJECTION, "CWE-78",
        "A shell treats characters such as ; | and && as new commands, so user input can add "
        "its own commands.",
        "Pass the command as a list and leave shell=False. Validate any value that comes from "
        "a user.",
        'subprocess.run(["ping", "-c", "1", host], check=True)',
    ),
    Rule(
        "PY003", "SQL query built from strings", Severity.HIGH, INJECTION, "CWE-89",
        "User input placed inside the query text can change what the query does, which can leak "
        "or delete data.",
        "Use a parameterised query and pass the values separately.",
        'cursor.execute("SELECT * FROM users WHERE name = ?", (name,))',
    ),
    Rule(
        "PY004", "Unsafe deserialization", Severity.HIGH, INTEGRITY, "CWE-502",
        "Loading untrusted pickle or YAML data can create objects that run code while loading.",
        "Use JSON for untrusted data. For YAML, use yaml.safe_load.",
        "config = yaml.safe_load(text)",
    ),
    Rule(
        "PY005", "Weak hash function", Severity.MEDIUM, CRYPTO, "CWE-327",
        "MD5 and SHA-1 have practical collision attacks and are far too fast for passwords.",
        "Use SHA-256 for integrity checks. For passwords use scrypt, bcrypt or Argon2 with a "
        "random salt.",
        "key = hashlib.scrypt(password, salt=salt, n=2**14, r=8, p=1)",
    ),
    Rule(
        "PY006", "TLS certificate check disabled", Severity.HIGH, CRYPTO, "CWE-295",
        "Without certificate checks, someone on the network can pretend to be the server and "
        "read or change the traffic.",
        "Remove verify=False. For a private certificate authority, pass its certificate file.",
        'requests.get(url, verify="/etc/ssl/internal-ca.pem", timeout=10)',
    ),
    Rule(
        "PY007", "Debug mode enabled", Severity.MEDIUM, MISCONFIG, "CWE-489",
        "Debug pages show source code and settings, and some allow code to be run from the "
        "browser.",
        "Turn debug off by default and enable it only through a local environment variable.",
        'app.run(debug=os.getenv("APP_DEBUG") == "1")',
    ),
    Rule(
        "PY008", "Template built from a variable", Severity.HIGH, INJECTION, "CWE-1336",
        "If a user controls the template text, they can run expressions on the server "
        "(server-side template injection).",
        "Keep the template fixed and pass user values as template variables.",
        'render_template_string("Hello {{ name }}", name=name)',
    ),
    Rule(
        "PY009", "Insecure temporary file", Severity.LOW, MISCONFIG, "CWE-377",
        "tempfile.mktemp only returns a name, so another process can create that file first.",
        "Use tempfile.NamedTemporaryFile or tempfile.mkstemp, which create the file safely.",
        "with tempfile.NamedTemporaryFile() as handle:\n    handle.write(data)",
    ),
    Rule(
        "JS001", "Dynamic code execution in JavaScript", Severity.HIGH, INJECTION, "CWE-95",
        "eval and the Function constructor run strings as code, including anything a user "
        "managed to put there.",
        "Use JSON.parse for data, or look functions up in an object of allowed actions.",
        "const data = JSON.parse(text);",
    ),
    Rule(
        "JS002", "Unsafe HTML written to the page", Severity.HIGH, INJECTION, "CWE-79",
        "Writing a variable as HTML lets an attacker inject script that runs in other users' "
        "browsers (XSS).",
        "Use textContent for text. If HTML is required, clean it with a library such as "
        "DOMPurify first.",
        "element.textContent = userName;",
    ),
    Rule(
        "JS003", "Shell command built from a variable", Severity.HIGH, INJECTION, "CWE-78",
        "exec runs its argument in a shell, so user input can add extra commands.",
        "Use execFile or spawn with an argument array.",
        'execFile("ping", ["-c", "1", host], callback);',
    ),
    Rule(
        "JS004", "SQL query built from strings", Severity.HIGH, INJECTION, "CWE-89",
        "User input placed inside the query text can change what the query does.",
        "Use placeholders and pass the values as a separate array.",
        'db.query("SELECT * FROM users WHERE id = ?", [userId]);',
    ),
    Rule(
        "JS005", "TLS certificate check disabled", Severity.HIGH, CRYPTO, "CWE-295",
        "Turning off certificate checks allows man-in-the-middle attacks.",
        "Remove rejectUnauthorized: false and supply the correct CA certificate if needed.",
        "const agent = new https.Agent({ ca: internalCa });",
    ),
    Rule(
        "SEC001", "Hardcoded secret", Severity.HIGH, AUTH, "CWE-798",
        "Anyone who can read the code or its history can use the secret.",
        "Rotate the secret now, remove it from the code and load it from an environment "
        "variable or a secret manager.",
        'api_key = os.environ["PAYMENT_API_KEY"]',
    ),
    Rule(
        "SEC002", "Private key committed to code", Severity.CRITICAL, AUTH, "CWE-321",
        "A private key lets an attacker impersonate the server or sign data as you.",
        "Revoke and replace the key, delete it from the repository history and store it in a "
        "secret manager.",
    ),
    Rule(
        "DEP001", "Dependency with a known vulnerability", Severity.MEDIUM, SUPPLY_CHAIN,
        "CWE-1395",
        "A published advisory describes a weakness in this exact version of the package.",
        "Upgrade to a fixed version listed in the advisory, then run your tests.",
    ),
]

RULES = {rule.rule_id: rule for rule in _RULES}


def make_finding(
    rule_id: str,
    path: str,
    line: int,
    snippet: str,
    detail: str = "",
    severity: Severity | None = None,
) -> Finding:
    """Build a finding for a rule."""
    rule = RULES[rule_id]
    return Finding(
        id=finding_id(rule_id, path, line, detail),
        rule_id=rule_id,
        title=rule.title,
        severity=severity or rule.severity,
        category=rule.category,
        cwe=rule.cwe,
        path=path,
        line=line,
        snippet=snippet.strip()[:200],
        detail=detail,
    )
