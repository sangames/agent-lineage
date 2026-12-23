"""A doc that names code which is no longer there is stale. This checks backticked
identifiers only, and only the shapes that clearly mean "a name in this repository":
a `.py` or `.java` file, a `CONSTANT_NAME`, a `_private_name`, a `snake_case_name`, or a call
such as `name()` or `snake_case(...)`. Anything else in backticks is ignored.

It is deliberately lenient: a name counts as existing if it appears anywhere as an identifier
or a one-word string in `src/` or `tools/`, or is a test, a test module or a vector."""
import ast
import builtins
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Names that are correct in a doc but not defined here, each with the reason.
ALLOWED = {
    # belongs to MCP, gRPC, protobuf or PyJWT
    "_meta", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "unknown_field",
    "_validate_iss", "_validate_sub", "_validate_jti",
    # vectors proposed in docs/threat-coverage.md but not built
    "iat_at_skew_limit_ok", "iat_just_past_skew_limit", "agent_id_homoglyph_with_allow_list",
    "audience_case_differs", "audience_trailing_space", "args_non_ascii_digest",
    "args_float_one_point_zero", "args_key_order_does_not_matter", "scope_is_an_empty_list",
    "unknown_claim_is_ignored", "revoked_link_is_refused",
}
_FILE = re.compile(r"(?:[\w.-]+/)*([\w-]+\.(?:py|java))")
_NAME = re.compile(r"(?:[A-Za-z_]\w*\.)*([A-Za-z_]\w*)(\(.*\))?")


def _known_names():
    names = set()
    for folder in ("src", "tools", "tests"):
        for path in (ROOT / folder).rglob("*.py"):
            names.add(path.stem)
            names.add(path.parent.name)
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    names.add(node.name)
                if folder == "tests":
                    continue  # only test and helper names count from tests/
                if isinstance(node, ast.arg):
                    names.add(node.arg)
                elif isinstance(node, ast.Name):
                    names.add(node.id)
                elif isinstance(node, ast.Attribute):
                    names.add(node.attr)
                elif isinstance(node, ast.keyword) and node.arg:
                    names.add(node.arg)
                elif isinstance(node, ast.alias):
                    names.add(node.asname or node.name.split(".")[-1])
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    names.add(node.value)

    def keys(value):
        if isinstance(value, dict):
            for key, inner in value.items():
                names.add(key)
                keys(inner)
        elif isinstance(value, list):
            for inner in value:
                keys(inner)

    for path in (ROOT / "vectors").glob("*.json"):
        names.add(path.stem)
        keys(json.loads(path.read_text()))
    return names


def _stale(token, known, files):
    file = _FILE.fullmatch(token)
    if file:
        if token.split("/")[0] in ("src", "tools", "tests", "examples") and "/" in token:
            return token not in files
        return file.group(1) not in {f.rsplit("/", 1)[-1] for f in files}
    match = _NAME.fullmatch(token)
    if not match or token in known:
        return False
    name, call = match.groups()
    snake = bool(re.fullmatch(r"[a-z][a-z0-9]*(_[a-z0-9]+)+", name))
    constant = bool(re.fullmatch(r"_?[A-Z][A-Z0-9]*(_[A-Z0-9]+)+", name))
    private = len(name) > 2 and name.startswith("_") and not name.startswith("__")
    called = call is not None and (call == "()" or "_" in name)
    if not (snake or constant or private or called) or hasattr(builtins, name):
        return False
    return name not in known and name not in ALLOWED


def test_docs_name_only_code_that_exists():
    tracked = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"],
                             cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
    files = {f for f in tracked if (ROOT / f).exists()}
    known = _known_names()
    stale = []
    for doc in sorted(f for f in files if f.endswith(".md") and not f.startswith("CLAUDE")):
        text = re.sub(r"```.*?```", "", (ROOT / doc).read_text(), flags=re.S)
        stale += [f"{doc}: `{t}`" for t in re.findall(r"`([^`\n]+)`", text)
                  if _stale(t, known, files)]
    assert not stale, f"docs name code that does not exist: {sorted(set(stale))}"


def test_the_check_catches_a_name_that_is_gone():
    known, files = {"verify_invocation", "SKEW"}, {"src/agent_lineage/verify.py"}
    for gone in ("removed_function", "removed_function()", "REMOVED_LIMIT", "_removed",
                 "gone.py", "src/agent_lineage/gone.py", "verify.removed_function(x)"):
        assert _stale(gone, known, files), gone
    for fine in ("verify_invocation", "verify.py", "malformed", "alg: none", "json.dumps(x)"):
        assert not _stale(fine, known, files), fine
