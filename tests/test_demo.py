"""Runs the one-command demo (src/agent_lineage/demo/) as a real subprocess and asserts it
exits 0 -- the demo checks its own expected accepts and refusals; this just confirms nothing
regresses that self-check silently."""
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

from agent_lineage.demo import RESULTS, check, summary

DEMO_DOC = Path(__file__).resolve().parent.parent / "docs" / "demo.md"


def test_demo_exits_zero():
    result = subprocess.run([sys.executable, "-m", "agent_lineage.demo"],
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, (
        f"demo exited {result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}")
    assert "checks passed." in result.stdout
    assert "FAIL" not in result.stdout


def test_demo_scene_f_runs_for_real_or_is_cleanly_skipped():
    """Scene (f) wraps an optional third-party package (mcp-server-git, the 'demo' extra).
    Where it's installed, --require-all must make the demo actually run it, not skip it.
    Where it's not, the default (no flag) run must still exit 0, with the skip message
    printed -- a strange reader's plain `python -m agent_lineage.demo` is never broken by
    scene (f) being optional."""
    if importlib.util.find_spec("mcp_server_git") is not None:
        result = subprocess.run([sys.executable, "-m", "agent_lineage.demo", "--require-all"],
                                capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, (
            f"demo --require-all exited {result.returncode}\nstdout:\n{result.stdout}"
            f"\nstderr:\n{result.stderr}")
        assert "FAIL" not in result.stdout
        assert "skipped" not in result.stdout
        assert "(f.1) proxied call to the real git server accepted" in result.stdout
    else:
        result = subprocess.run([sys.executable, "-m", "agent_lineage.demo"],
                                capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, (
            f"demo exited {result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}")
        assert "skipped: mcp-server-git is not installed here" in result.stdout


def test_readme_demo_sample_matches_real_output():
    """docs/demo.md quotes the first lines of a real `python -m agent_lineage.demo` run, between
    <!-- demo-sample:start/end --> markers. Confirms those lines are still an exact prefix of
    the real thing, so the quoted sample can't silently go stale."""
    text = DEMO_DOC.read_text()
    match = re.search(r"<!-- demo-sample:start -->\s*```\n(.*?)```", text, re.S)
    assert match, "docs/demo.md is missing its <!-- demo-sample:start/end --> block"
    sample_lines = match.group(1).splitlines()

    result = subprocess.run([sys.executable, "-m", "agent_lineage.demo"],
                            capture_output=True, text=True, timeout=60)
    real_lines = result.stdout.splitlines()
    assert real_lines[:len(sample_lines)] == sample_lines, (
        "docs/demo.md's demo sample no longer matches the real demo output")


def test_summary_exit_code_reflects_results(monkeypatch):
    """summary() is what main() returns as the process exit code. A single failing check in
    RESULTS must make it return 1, mirroring what a real regression would do -- checked
    directly against RESULTS/summary(), not via a full subprocess run, since this is about
    __init__.py's own logic, not the scenes."""
    monkeypatch.setattr("agent_lineage.demo.RESULTS", [])
    check("a passing check", True)
    assert summary() == 0
    check("a deliberately failing check", False)
    assert summary() == 1
