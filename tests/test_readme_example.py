"""Runs the code blocks that claim to be real, runnable examples -- the quickstart in
README.md, the slip-anatomy one in docs/anatomy.md, and the MCP, MCP return-value and
trust-anchors ones in docs/usage.md -- so none of them can silently rot if the public API
changes. The gRPC examples in docs/usage.md are checked differently; see
test_grpc_readme_example.py for why.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text()
ANATOMY = (ROOT / "docs" / "anatomy.md").read_text()
USAGE = (ROOT / "docs" / "usage.md").read_text()


def _block(start: str, end: str, doc: str = README) -> str:
    m = re.search(rf"{re.escape(start)}\n```python\n(.*?)```\n{re.escape(end)}", doc, re.S)
    assert m, f"the {start} / {end} block is missing or malformed"
    return m.group(1)


def test_readme_quickstart_example_runs_and_prints_ok(capsys):
    code = _block("<!-- readme-example:start -->", "<!-- readme-example:end -->")
    exec(compile(code, "README.md readme-example block", "exec"), {})
    out = capsys.readouterr().out
    assert "ok:" in out, f"README.md's example did not print its 'ok:' line; got: {out!r}"


def test_readme_mcp_example_runs_ok_call_and_refused_call(capsys):
    code = _block("<!-- readme-example-mcp:start -->", "<!-- readme-example-mcp:end -->", USAGE)
    exec(compile(code, "README.md readme-example-mcp block", "exec"), {})
    out = capsys.readouterr().out
    assert "ok: issue 7" in out, f"README.md's MCP example did not accept the call; got: {out!r}"
    assert "refused: True" in out and "tool_not_in_scope" in out, (
        f"README.md's MCP example did not refuse the out-of-scope call; got: {out!r}")


def test_readme_slip_anatomy_example_prints_an_86_character_signature(capsys):
    code = _block("<!-- readme-example-slip-anatomy:start -->",
                  "<!-- readme-example-slip-anatomy:end -->", ANATOMY)
    exec(compile(code, "README.md readme-example-slip-anatomy block", "exec"), {})
    out = capsys.readouterr().out
    assert "signature length: 86 characters" in out, (
        f"README.md's slip-anatomy example did not print an 86-character signature; got: {out!r}")


def test_readme_mcp_return_value_example_runs_and_shows_the_caller(capsys):
    code = _block("<!-- readme-example-mcp-return-value:start -->",
                  "<!-- readme-example-mcp-return-value:end -->", USAGE)
    exec(compile(code, "README.md readme-example-mcp-return-value block", "exec"), {})
    out = capsys.readouterr().out
    assert "got: issue 7 for agent" in out, (
        f"README.md's return-value example did not show the verified caller; got: {out!r}")


def test_readme_trust_anchors_example_loads_one_root(capsys):
    code = _block("<!-- readme-example-trust-anchors:start -->",
                  "<!-- readme-example-trust-anchors:end -->", USAGE)
    exec(compile(code, "README.md readme-example-trust-anchors block", "exec"), {})
    out = capsys.readouterr().out
    assert "root names: ['user']" in out, (
        f"README.md's trust-anchors example did not load the 'user' root; got: {out!r}")
