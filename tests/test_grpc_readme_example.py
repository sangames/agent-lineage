"""The gRPC examples in docs/usage.md's "Using the checker" section cannot be run character for
character: a real call needs a compiled `.proto` service, which that page deliberately does
not inline. Instead, this checks the main example's block cannot drift silently: every name
it imports from agent_lineage.grpc_binding must still exist, and every keyword argument in a
call to one of those names (or to grpc.server) must be a real parameter of that name's actual
signature. The second block, in "What your server gets back", shows catching a refused call
client-side; it is checked the same way, against grpc.Call's real members.
"""
import ast
import inspect
import re
from pathlib import Path

import grpc

from agent_lineage import grpc_binding

ROOT = Path(__file__).resolve().parent.parent
USAGE = (ROOT / "docs" / "usage.md").read_text()

START = "<!-- readme-example-grpc:start -->"
END = "<!-- readme-example-grpc:end -->"


def _grpc_example_code() -> str:
    m = re.search(rf"{re.escape(START)}\n```python\n(.*?)```\n{re.escape(END)}", USAGE, re.S)
    assert m, "docs/usage.md's <!-- readme-example-grpc:start/end --> block is missing or malformed"
    return m.group(1)


def test_grpc_example_imports_exist_and_kwargs_match_real_signatures():
    tree = ast.parse(_grpc_example_code())

    resolvable = {"grpc.server": grpc.server}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "agent_lineage.grpc_binding":
            for alias in node.names:
                assert hasattr(grpc_binding, alias.name), (
                    f"docs/usage.md's gRPC example imports agent_lineage.grpc_binding.{alias.name}, "
                    "which no longer exists")
                resolvable[alias.name] = getattr(grpc_binding, alias.name)

    assert set(resolvable) >= {
        "ProvenanceInterceptor", "RECOMMENDED_SERVER_OPTIONS", "issue_grpc_proof",
        "provenance_metadata",
    }, f"docs/usage.md's gRPC example no longer imports the names this test expects: {resolvable}"

    checked = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name):
            fname = node.func.id
        elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            fname = f"{node.func.value.id}.{node.func.attr}"
        else:
            continue
        target = resolvable.get(fname)
        if target is None:  # a placeholder, e.g. stub.SomeMethod -- nothing real to check
            continue
        params = inspect.signature(target).parameters
        has_var_kwargs = any(p.kind is p.VAR_KEYWORD for p in params.values())
        for kw in node.keywords:
            if kw.arg is None:  # **something
                continue
            assert has_var_kwargs or kw.arg in params, (
                f"docs/usage.md's gRPC example calls {fname}(..., {kw.arg}=...), but {kw.arg!r} "
                f"is not a parameter of the real {fname}")
        checked.append(fname)

    assert checked == [
        "ProvenanceInterceptor", "grpc.server", "issue_grpc_proof", "provenance_metadata",
    ], f"expected to check exactly these 4 calls, got: {checked}"


REFUSAL_START = "<!-- readme-example-grpc-refusal:start -->"
REFUSAL_END = "<!-- readme-example-grpc-refusal:end -->"


def _grpc_refusal_example_code() -> str:
    m = re.search(rf"{re.escape(REFUSAL_START)}\n```python\n(.*?)```\n{re.escape(REFUSAL_END)}",
                  USAGE, re.S)
    assert m, "docs/usage.md's <!-- readme-example-grpc-refusal:start/end --> block is missing or malformed"
    return m.group(1)


def test_grpc_refusal_example_parses_and_uses_real_rpcerror_members():
    """A real refused call raises a class that is both grpc.RpcError and grpc.Call (e.g.
    grpc._channel._InactiveRpcError); .code()/.details() live on the grpc.Call side."""
    tree = ast.parse(_grpc_refusal_example_code())
    called = {n.attr for n in ast.walk(tree)
              if isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Load)}
    for member in ("code", "details"):
        assert member in called, f"docs/usage.md's gRPC refusal example no longer calls .{member}()"
        assert hasattr(grpc.Call, member), (
            f"grpc.Call no longer has {member!r}; docs/usage.md's gRPC refusal example would break")
    assert any(isinstance(n, ast.ExceptHandler) and isinstance(n.type, ast.Attribute)
               and n.type.attr == "RpcError" for n in ast.walk(tree)), (
        "docs/usage.md's gRPC refusal example no longer catches grpc.RpcError")
