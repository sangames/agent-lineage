"""tools/run_external.py: the language-neutral harness, tested against small stand-in programs.

Safety properties checked: a crashing, timing-out, or over-output program fails only the vector
it was running for, never the harness itself; `--cmd` is split and run as an argument list, with
no shell, so shell metacharacters in a vector or in --cmd are inert.
"""
import importlib.util
import json
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("run_external", ROOT / "tools" / "run_external.py")
run_external = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run_external)

PY = sys.executable


@pytest.fixture
def vectors_dir(tmp_path):
    """Two tiny vector files, standing in for the real vectors/ directory."""
    d = tmp_path / "vectors"
    d.mkdir()
    (d / "one_ok_call.json").write_text(json.dumps({
        "description": "x", "trust_anchors": {"user": "k"}, "audience": "a", "now": 0,
        "calls": [{"chain": ["x"], "proof": "x", "tool": "t", "args": {}, "expect": "ok"}],
    }))
    (d / "one_malformed_call.json").write_text(json.dumps({
        "description": "x", "trust_anchors": {"user": "k"}, "audience": "a", "now": 0,
        "calls": [{"chain": ["x"], "proof": "x", "tool": "t", "args": {}, "expect": "malformed"}],
    }))
    return d


def write_prog(tmp_path, name, body):
    path = tmp_path / name
    path.write_text(textwrap.dedent(body))
    return f"{PY} {path}"


def test_a_correct_program_passes_every_vector(vectors_dir, tmp_path):
    cmd = write_prog(tmp_path, "correct.py", """
        import json, sys
        doc = json.load(sys.stdin)
        for call in doc["calls"]:
            print(call["expect"])
    """)
    out = tmp_path / "results.json"
    rc = _run(cmd, vectors_dir, out)
    results = json.loads(out.read_text())
    assert rc == 0
    assert results["one_ok_call"]["status"] == "pass"
    assert results["one_malformed_call"]["status"] == "pass"


def test_a_wrong_answer_fails_only_that_vector(vectors_dir, tmp_path):
    cmd = write_prog(tmp_path, "always_ok.py", """
        import sys
        sys.stdin.read()
        print("ok")
    """)
    out = tmp_path / "results.json"
    rc = _run(cmd, vectors_dir, out)
    results = json.loads(out.read_text())
    assert rc == 1
    assert results["one_ok_call"]["status"] == "pass"
    assert results["one_malformed_call"]["status"] == "fail"


def test_a_generic_refusal_passes_an_exact_code_vector_but_is_flagged_unconfirmed(vectors_dir, tmp_path):
    cmd = write_prog(tmp_path, "generic.py", """
        import json, sys
        doc = json.load(sys.stdin)
        for call in doc["calls"]:
            print("ok" if call["expect"] == "ok" else "refused")
    """)
    out = tmp_path / "results.json"
    rc = _run(cmd, vectors_dir, out)
    results = json.loads(out.read_text())
    assert rc == 0
    assert results["one_malformed_call"] == {"status": "pass", "exact": False}


def test_a_crashing_program_fails_that_vector_without_crashing_the_harness(vectors_dir, tmp_path):
    cmd = write_prog(tmp_path, "crash.py", """
        raise SystemExit(1)
    """)
    out = tmp_path / "results.json"
    rc = _run(cmd, vectors_dir, out)
    results = json.loads(out.read_text())
    assert rc == 1
    assert all(r["status"] == "fail" for r in results.values())
    assert len(results) == 2  # the harness still finished both vectors


def test_a_timing_out_program_fails_that_vector_without_hanging_the_harness(vectors_dir, tmp_path):
    cmd = write_prog(tmp_path, "hang.py", """
        import time
        time.sleep(30)
    """)
    out = tmp_path / "results.json"
    rc = _run(cmd, vectors_dir, out, timeout=0.5)
    results = json.loads(out.read_text())
    assert rc == 1
    assert "timed out" in results["one_ok_call"]["reason"]


def test_oversized_output_fails_that_vector(vectors_dir, tmp_path):
    cmd = write_prog(tmp_path, "spam.py", """
        print("x" * 1000)
    """)
    out = tmp_path / "results.json"
    rc = _run(cmd, vectors_dir, out, max_output=100)
    results = json.loads(out.read_text())
    assert rc == 1
    assert "cap" in results["one_ok_call"]["reason"]


def test_expectations_file_overrides_the_computed_result(vectors_dir, tmp_path):
    cmd = write_prog(tmp_path, "always_ok.py", """
        import sys
        sys.stdin.read()
        print("ok")
    """)
    expectations = tmp_path / "expectations.json"
    expectations.write_text(json.dumps({
        "one_malformed_call": {"status": "not_expressible", "reason": "no raw verify entry point"},
    }))
    out = tmp_path / "results.json"
    rc = _run(cmd, vectors_dir, out, expectations=expectations)
    results = json.loads(out.read_text())
    assert rc == 0  # the override is not a failure, so the overall run is clean
    assert results["one_malformed_call"] == {
        "status": "not_expressible", "reason": "no raw verify entry point"}


def test_shell_metacharacters_in_the_vector_do_not_reach_a_shell(vectors_dir, tmp_path):
    """--cmd is split with shlex and run WITHOUT a shell: a vector (or an attacker-controlled
    --cmd) cannot use `;`, `$(...)`, backticks or similar to run a second command."""
    marker = tmp_path / "should-not-exist"
    (vectors_dir / "one_ok_call.json").write_text(json.dumps({
        "description": "$(touch should-not-exist); echo pwned", "trust_anchors": {"user": "k"},
        "audience": "a", "now": 0,
        "calls": [{"chain": ["x"], "proof": "x", "tool": "t", "args": {}, "expect": "ok"}],
    }))
    cmd = write_prog(tmp_path, "correct.py", """
        import json, sys
        doc = json.load(sys.stdin)
        for call in doc["calls"]:
            print(call["expect"])
    """)
    out = tmp_path / "results.json"
    _run(cmd, vectors_dir, out)
    assert not marker.exists()


def _run(cmd, vectors_dir, out, timeout=5.0, max_output=64 * 1024, expectations=None):
    argv = ["--cmd", cmd, "--vectors", str(vectors_dir), "--out", str(out),
            "--timeout", str(timeout), "--max-output", str(max_output)]
    if expectations:
        argv += ["--expectations", str(expectations)]
    old_argv = sys.argv
    sys.argv = ["run_external.py", *argv]
    try:
        return run_external.main()
    finally:
        sys.argv = old_argv
