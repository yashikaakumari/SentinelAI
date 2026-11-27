"""Static analysis for Python files using the syntax tree. Code is never executed."""
import ast

from sentinelai.models import Finding, SourceFile
from sentinelai.rules import make_finding
from sentinelai.scanners.secrets import redact

SHELL_FUNCTIONS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
PICKLE_FUNCTIONS = {"pickle.load", "pickle.loads", "dill.load", "dill.loads", "marshal.loads"}
HTTP_PREFIXES = ("requests.", "httpx.")
SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}


def collect_imports(tree: ast.AST) -> dict[str, str]:
    """Map local names to full names, for example {'run': 'subprocess.run'}."""
    imports = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    imports[alias.asname] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for alias in node.names:
                imports[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return imports


def dotted_name(node: ast.AST, imports: dict[str, str]) -> str:
    """Return the full dotted name of a called object."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(imports.get(node.id, node.id))
    return ".".join(reversed(parts))


def is_constant(node: ast.AST) -> bool:
    """True when an expression uses only literal values. Written as a loop, not recursion,
    so that a very long expression cannot crash the scan."""
    pending = [node]
    while pending:
        current = pending.pop()
        if isinstance(current, ast.BinOp):
            pending += [current.left, current.right]
        elif isinstance(current, (ast.List, ast.Tuple)):
            pending += current.elts
        elif not isinstance(current, ast.Constant):
            return False
    return True


def is_built_string(node: ast.AST) -> bool:
    """True for f-strings, concatenation, % formatting and .format() with variables."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(part, ast.FormattedValue) for part in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not is_constant(node)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return node.func.attr == "format" and isinstance(node.func.value, ast.Constant)
    return False


def keyword_value(node: ast.Call, name: str):
    for keyword in node.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def keyword_is(node: ast.Call, name: str, expected: bool) -> bool:
    value = keyword_value(node, name)
    return isinstance(value, ast.Constant) and value.value is expected


def is_unsafe_yaml_load(node: ast.Call, imports: dict[str, str]) -> bool:
    loader = keyword_value(node, "Loader")
    if loader is None and len(node.args) > 1:
        loader = node.args[1]
    if loader is None:
        return True
    return dotted_name(loader, imports).split(".")[-1] not in SAFE_YAML_LOADERS


def walk_scope(scope: ast.AST):
    """Yield the nodes of one scope in source order, without entering nested functions."""
    stack = list(reversed(list(ast.iter_child_nodes(scope))))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            stack.extend(reversed(list(ast.iter_child_nodes(node))))


def track_assignment(node: ast.AST, built_names: set[str]) -> None:
    """Remember which variables currently hold a string built from other values."""
    if isinstance(node, ast.Assign):
        targets, value = node.targets, node.value
    elif isinstance(node, ast.AnnAssign) and node.value is not None:
        targets, value = [node.target], node.value
    elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
        if isinstance(node.op, ast.Add) and not is_constant(node.value):
            built_names.add(node.target.id)
        return
    else:
        return

    for target in targets:
        if isinstance(target, ast.Name):
            if is_built_string(value):
                built_names.add(target.id)
            else:
                built_names.discard(target.id)


def check_call(node: ast.Call, imports: dict[str, str], built_names: set[str]) -> list[str]:
    """Return the rule ids that match one function call."""
    name = dotted_name(node.func, imports)
    method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
    first = node.args[0] if node.args else None
    matches = []

    if name in ("eval", "exec") and first is not None and not is_constant(first):
        matches.append("PY001")
    if name in SHELL_FUNCTIONS and first is not None and not is_constant(first):
        matches.append("PY002")
    if name.startswith("subprocess.") and keyword_is(node, "shell", True):
        if first is None or not is_constant(first):
            matches.append("PY002")
    if method in ("execute", "executemany", "executescript") and first is not None:
        uses_built_name = isinstance(first, ast.Name) and first.id in built_names
        if uses_built_name or is_built_string(first):
            matches.append("PY003")
    if name in PICKLE_FUNCTIONS or name == "yaml.unsafe_load":
        matches.append("PY004")
    if name in ("yaml.load", "yaml.load_all") and is_unsafe_yaml_load(node, imports):
        matches.append("PY004")
    if name in ("hashlib.md5", "hashlib.sha1") and not keyword_is(node, "usedforsecurity", False):
        matches.append("PY005")
    if name.startswith(HTTP_PREFIXES) and keyword_is(node, "verify", False):
        matches.append("PY006")
    if method == "run" and keyword_is(node, "debug", True):
        matches.append("PY007")
    if name.endswith("render_template_string") and first is not None and not is_constant(first):
        matches.append("PY008")
    if name == "tempfile.mktemp":
        matches.append("PY009")
    return matches


def scan_python(source: SourceFile) -> tuple[list[Finding], list[str]]:
    """Return (findings, warnings) for one Python file."""
    try:
        tree = ast.parse(source.content)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return [], [f"{source.path}: could not be parsed as Python"]

    imports = collect_imports(tree)
    lines = source.content.split("\n")
    scopes = [tree] + [
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda))
    ]

    findings = []
    for scope in scopes:
        built_names: set[str] = set()
        for node in walk_scope(scope):
            track_assignment(node, built_names)
            if not isinstance(node, ast.Call):
                continue
            for rule_id in check_call(node, imports, built_names):
                snippet = lines[node.lineno - 1] if node.lineno <= len(lines) else ""
                findings.append(
                    make_finding(rule_id, source.path, node.lineno, redact(snippet))
                )
    return findings, []
