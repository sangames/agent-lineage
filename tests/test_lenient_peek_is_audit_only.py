"""DFMEA row M2: `_lenient_peek` (mcp_binding.py and grpc_binding.py) reads a token's payload
with no signature check and no strictness at all -- by design, so a refused call's audit
record can still show a little detail even when the chain itself is garbage. That is safe
ONLY as long as nothing feeds its result into a security decision. This is a structural
check, not a behavioural one: it parses each module's source and confirms every call to
`_lenient_peek`, anywhere in the file, is textually inside `_refusal_record` (which only
builds a log dict) and nowhere near `ProvenanceGuard.check` / `wrapped_behavior` / any other
function that decides whether to run the tool call.
"""
import ast
from pathlib import Path

import agent_lineage.grpc_binding
import agent_lineage.mcp_binding

MODULES = [agent_lineage.mcp_binding, agent_lineage.grpc_binding]


def _call_sites_and_container(path: Path):
    """Return [(enclosing function name or None, line)] for every `_lenient_peek(...)` call."""
    tree = ast.parse(path.read_text())
    sites = []

    class Visitor(ast.NodeVisitor):
        def __init__(self):
            self.stack = []

        def visit_FunctionDef(self, node):
            self.stack.append(node.name)
            self.generic_visit(node)
            self.stack.pop()

        def visit_Call(self, node):
            if isinstance(node.func, ast.Name) and node.func.id == "_lenient_peek":
                sites.append((self.stack[-1] if self.stack else None, node.lineno))
            self.generic_visit(node)

    Visitor().visit(tree)
    return sites


def test_lenient_peek_is_called_only_from_refusal_record_in_each_binding():
    for module in MODULES:
        path = Path(module.__file__)
        sites = _call_sites_and_container(path)
        assert sites, f"{path.name}: _lenient_peek is never called -- test target is stale"
        for container, lineno in sites:
            assert container == "_refusal_record", (
                f"{path.name}:{lineno} calls _lenient_peek from {container!r}, not "
                "_refusal_record -- its unchecked, unsigned result may be feeding a "
                "security decision instead of just an audit log line")


def test_lenient_peek_result_is_never_used_outside_the_log_dict_it_builds():
    """A second, independent check: _refusal_record's only use of the peeked payload is to
    pull `iss`/`sub` strings into the returned audit dict -- it never calls back into
    verify_invocation, never raises, never changes which VerificationError is reported."""
    import inspect
    for module in MODULES:
        src = inspect.getsource(module._refusal_record)
        assert "verify_invocation" not in src
        assert "raise" not in src
        assert "VerificationError(" not in src
