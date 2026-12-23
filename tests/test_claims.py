"""Keeps README.md and docs/claims.md honest.

Two kinds of check:
(1) every piece of evidence docs/claims.md cites -- a test node id, a vector id, or a file --
    still exists, so a claim can never quietly point at something that was renamed or removed;
(2) every hand-typed count in README.md and docs/claims.md is recomputed here from the actual
    repository and asserted to match, so a number can never quietly drift from what is true.

Evidence in docs/claims.md is written as one of: a backticked pytest node id (contains
"::"), `` `vector:<id>` ``, or `` `file:<path>` ``.
"""
import glob
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from agent_lineage.errors import ErrorCode

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text()
OVERVIEW = (ROOT / "docs" / "overview.md").read_text()
ERRORS = (ROOT / "docs" / "errors-and-transports.md").read_text()
HOW = (ROOT / "docs" / "how-we-know.md").read_text()
DEMO_DOC = (ROOT / "docs" / "demo.md").read_text()
CLAIMS = (ROOT / "docs" / "claims.md").read_text()
THREAT_COVERAGE = (ROOT / "docs" / "threat-coverage.md").read_text()


def _vector_ids():
    ids = []
    for f in sorted(glob.glob(str(ROOT / "vectors" / "*.json"))):
        if f.endswith("schema.json"):
            continue
        ids.append(json.load(open(f))["id"])
    return ids


def _collected_test_node_ids():
    result = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q"],
                            cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    return {line.strip() for line in result.stdout.splitlines() if "::" in line}


def _dfmea_row_count():
    """Row ids are letters followed by a number (V1, CLK2, AU1...); this excludes header
    rows like "| ID |" or "| S |" that share the leading-pipe shape but have no digit."""
    text = (ROOT / "docs" / "dfmea.md").read_text()
    return len(re.findall(r"^\| [A-Z]+[0-9]+ \|", text, re.M))


NODE_ID_RE = re.compile(r"`([^`]+::test_[a-zA-Z0-9_]+)`")
VECTOR_RE = re.compile(r"`vector:([a-zA-Z0-9_]+)`")
FILE_RE = re.compile(r"`file:([a-zA-Z0-9_./-]+)`")


def test_no_tracked_doc_points_a_stranger_at_claude_md():
    """CLAUDE.md is a tool-config file for Claude Code, not something a reader of our public
    docs should need to open. Design content that used to live there now lives in
    docs/design-notes.md; every doc should point there instead. The one exception:
    design-notes.md's own sentence explaining it was moved out of CLAUDE.md."""
    allowed = {
        ("docs/design-notes.md", "Moved out of `CLAUDE.md`"),
    }
    tracked = subprocess.run(["git", "ls-files", "*.md"], cwd=ROOT, capture_output=True,
                             text=True, check=True).stdout.splitlines()
    violations = []
    for rel_path in tracked:
        if rel_path == "CLAUDE.md" or rel_path == "CLAUDE.local.md":
            continue
        text = (ROOT / rel_path).read_text()
        for m in re.finditer(r".{0,40}CLAUDE\.md.{0,40}", text):
            if not any(rel_path == f and snippet in m.group(0) for f, snippet in allowed):
                violations.append(f"{rel_path}: ...{m.group(0)}...")
    assert not violations, (
        "a tracked public doc still points a stranger at CLAUDE.md -- point at "
        f"docs/design-notes.md instead: {violations}")


def test_every_claims_evidence_reference_exists():
    node_ids = _collected_test_node_ids()
    vector_ids = set(_vector_ids())
    missing = []
    for m in NODE_ID_RE.finditer(CLAIMS):
        if m.group(1) not in node_ids:
            missing.append(m.group(1))
    for m in VECTOR_RE.finditer(CLAIMS):
        if m.group(1) not in vector_ids:
            missing.append(f"vector:{m.group(1)}")
    for m in FILE_RE.finditer(CLAIMS):
        if not (ROOT / m.group(1)).exists():
            missing.append(f"file:{m.group(1)}")
    assert not missing, f"docs/claims.md cites evidence that no longer exists: {missing}"


def test_every_vector_id_is_mapped_or_listed_as_unmapped():
    """docs/threat-coverage.md maps the 0.1.0 vectors by name, under "Vector names
    by group", and lists the rest under "Vectors not yet mapped to public threat lists
    (planned)". Every vector id in vectors/ must appear in one list or the other, so that file
    cannot drift out of date again as more vectors are added without updating it."""
    mapped = set(re.findall(r"`([a-zA-Z0-9_]+)`", THREAT_COVERAGE.split("## STRIDE")[0]))
    missing = [v for v in _vector_ids() if v not in mapped]
    assert not missing, (
        f"vectors not in docs/threat-coverage.md's mapping or its unmapped list: {missing}")


def test_threat_coverage_group_counts_match_the_vectors():
    """Each group's "(N): id1, id2, ..." line in docs/threat-coverage.md's "Vector names by
    group" must list exactly N ids, and the groups together must total the real count of
    0.1.0-era vectors -- so a count typed by hand there can never quietly drift from the
    vectors it claims to describe."""
    details = THREAT_COVERAGE.split("<details><summary>Vector names by group</summary>")[1] \
        .split("</details>")[0]
    groups = re.findall(r"\*\*([A-Z])\. [^*]+\*\* \((\d+)\): (.+)", details)
    assert groups, "could not find any '**X. ...** (N): id1, id2, ...' group lines"
    total = 0
    for letter, count, ids_text in groups:
        ids = re.findall(r"`([a-zA-Z0-9_]+)`", ids_text)
        assert len(ids) == int(count), (
            f"group {letter} claims ({count}) but lists {len(ids)} vector ids")
        total += len(ids)
    original_vectors = len([v for v in _vector_ids()
                           if json.load(open(ROOT / "vectors" / f"{v}.json")).get("added_in")
                           == "0.1.0"])
    assert total == original_vectors, (
        f"group counts sum to {total}, but {original_vectors} vectors are from 0.1.0")
    assert f"Total: {total} vectors." in THREAT_COVERAGE, (
        f"docs/threat-coverage.md does not say 'Total: {total} vectors.'")


def test_counts_in_readme_and_claims_match_reality():
    test_count = len(_collected_test_node_ids())
    vector_count = len(_vector_ids())
    code_count = len(list(ErrorCode))
    dfmea_rows = _dfmea_row_count()

    assert f"{test_count} tests" in README, (
        f"README.md does not say '{test_count} tests' (recomputed from pytest --collect-only)")
    assert f"{test_count} tests" in CLAIMS, (
        f"docs/claims.md does not say '{test_count} tests' (recomputed from pytest --collect-only)")
    assert f"{vector_count} attack vectors" in README or f"{vector_count} vectors" in README, (
        f"README.md does not cite the real vector count ({vector_count})")
    assert f"{code_count} error codes" in README or f"{code_count} fixed error codes" in README, (
        f"README.md does not cite the real error-code count ({code_count})")
    assert str(code_count) in README

    real_codes = {c.value for c in ErrorCode}
    table_codes = set(re.findall(r"\| `([a-z_]+)` \|", ERRORS))
    assert table_codes == real_codes, (
        f"the error-code table in docs/errors-and-transports.md doesn't match ErrorCode exactly -- "
        f"missing: {real_codes - table_codes}, extra: {table_codes - real_codes}")
    assert f"{dfmea_rows} rows" in CLAIMS or f"{dfmea_rows} DFMEA rows" in CLAIMS, (
        f"docs/claims.md does not cite the real DFMEA row count ({dfmea_rows})")
    assert f"{dfmea_rows} rows" in HOW, (
        f"docs/how-we-know.md does not cite the real DFMEA row count ({dfmea_rows})")

    fuzz_src = (ROOT / "tests" / "test_fuzz.py").read_text()
    m = re.search(r"max_examples=(\d+)", fuzz_src)
    assert m, "could not find max_examples in tests/test_fuzz.py"
    examples = int(m.group(1))
    assert f"{examples:,}-example" in OVERVIEW, (
        f"docs/overview.md does not cite the real fuzz example count ({examples})")

    original_vectors = len([v for v in _vector_ids()
                           if json.load(open(ROOT / "vectors" / f"{v}.json")).get("added_in")
                           == "0.1.0"])
    newer_vectors = vector_count - original_vectors
    assert f"{original_vectors} vectors" in OVERVIEW, (
        f"docs/overview.md does not cite the real original-vector count ({original_vectors})")
    assert f"{newer_vectors} added" in OVERVIEW, (
        f"docs/overview.md does not cite the real count of vectors added since ({newer_vectors})")


def _run_harness(cmd):
    return subprocess.run([sys.executable, str(ROOT / "tools" / "run_external.py"),
                           "--cmd", cmd, "--vectors", str(ROOT / "vectors")],
                          cwd=ROOT, capture_output=True, text=True, timeout=120)


def test_reference_runner_passes_every_vector():
    """The claim 'every vector passes against our own reference implementation' (README),
    re-derived here rather than taken on faith."""
    result = _run_harness(f"{sys.executable} tools/reference_runner.py")
    summary = result.stdout.strip().splitlines()[0]
    vector_count = len(_vector_ids())
    assert summary == (
        f"{vector_count} vectors: {vector_count} pass (0 via a generic refusal, not an exact "
        f"code), 0 fail, 0 differ by design, 0 not expressible"), summary


def _java_runner_claimed_numbers():
    """Parses the pass/generic/fail/not-expressible counts out of
    examples/java-runner/README.md's own words. Needs no JDK: it only reads a file."""
    readme = (ROOT / "examples" / "java-runner" / "README.md").read_text()
    m = re.search(r"\*\*(\d+) pass\*\* \((\d+) of them via a generic `refused` answer.*?"
                 r"\*\*(\d+) fail\*\*.*?\*\*(\d+) not\s+expressible", readme, re.S)
    assert m, "could not find the claimed numbers in examples/java-runner/README.md"
    return tuple(int(g) for g in m.groups())


@pytest.mark.skipif(not (shutil.which("javac") and shutil.which("java")),
                    reason="the java-runner numbers need a JDK, not available here")
def test_java_runner_numbers_match_its_own_readme():
    """Not run in CI (no JDK there, see .github/workflows/ci.yml): where a JDK is available,
    actually builds and runs examples/java-runner and checks the real result against the
    number examples/java-runner/README.md claims, so that number cannot drift unnoticed on a
    machine that CAN check it, even though CI itself cannot."""
    java_dir = ROOT / "examples" / "java-runner"
    compiled = subprocess.run(["javac", "Runner.java"], cwd=java_dir,
                              capture_output=True, text=True, timeout=60)
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr
    result = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "run_external.py"), "--cmd", "java -cp . Runner",
         "--vectors", str(ROOT / "vectors"), "--expectations", "expectations.json"],
        cwd=java_dir, capture_output=True, text=True, timeout=120)
    summary = result.stdout.strip().splitlines()[0]
    claimed_pass, claimed_generic, claimed_fail, claimed_not_expr = _java_runner_claimed_numbers()
    vector_count = len(_vector_ids())
    assert summary == (
        f"{vector_count} vectors: {claimed_pass} pass ({claimed_generic} via a generic refusal, "
        f"not an exact code), {claimed_fail} fail, 0 differ by design, "
        f"{claimed_not_expr} not expressible"), summary


def test_java_runner_numbers_are_quoted_correctly_in_readme_and_claims():
    """The figures README.md and docs/claims.md quote for the Java runner must match
    examples/java-runner/README.md's own claimed numbers -- checked here without needing a
    JDK, since this only compares text to text, not a real run (the real run is checked,
    where a JDK is available, by test_java_runner_numbers_match_its_own_readme above)."""
    claimed_pass, claimed_generic, claimed_fail, claimed_not_expr = _java_runner_claimed_numbers()
    assert claimed_fail == 0, (
        "a nonzero fail count would need new wording in README.md/claims.md, not just new numbers")

    assert f"{claimed_pass} pass" in DEMO_DOC, (
        f"docs/demo.md does not say '{claimed_pass} pass' for the Java runner")
    assert f"{claimed_generic} of them via a generic refusal" in DEMO_DOC, (
        f"docs/demo.md does not say '{claimed_generic} of them via a generic refusal'")
    assert f"{claimed_not_expr} not expressible" in DEMO_DOC, (
        f"docs/demo.md does not say '{claimed_not_expr} not expressible'")

    assert f"{claimed_pass} pass" in CLAIMS, (
        f"docs/claims.md does not say '{claimed_pass} pass' for the Java runner")
    assert f"{claimed_generic} of them only via a generic refusal" in CLAIMS, (
        f"docs/claims.md does not say '{claimed_generic} of them only via a generic refusal'")
    assert f"{claimed_not_expr} documented as not expressible" in CLAIMS, (
        f"docs/claims.md does not say '{claimed_not_expr} documented as not expressible'")


def test_reference_runner_137_137_quoted_correctly_everywhere():
    """The "<pass>/<total>" figure README.md and docs/write-your-own-checker.md quote for the
    Python reference runner must both read exactly '<vector_count>/<vector_count>', the same
    pattern as the Java-runner numbers check above -- so it cannot silently drift. (That the
    reference runner actually passes every vector is checked separately, by a real run, in
    test_reference_runner_passes_every_vector.)"""
    vector_count = len(_vector_ids())
    write_your_own_checker = (ROOT / "docs" / "write-your-own-checker.md").read_text()
    for name, text in [("docs/overview.md", OVERVIEW),
                       ("docs/write-your-own-checker.md", write_your_own_checker)]:
        matches = re.findall(r"(\d+)/(\d+)", text)
        assert matches, f"{name} does not quote a '<pass>/<total>' figure for the reference runner"
        assert matches == [(str(vector_count), str(vector_count))], (
            f"{name} quotes {matches} for the reference runner; expected "
            f"[('{vector_count}', '{vector_count}')]")


_NUMBER_WORDS = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven",
                 8: "eight", 9: "nine", 10: "ten"}


def test_scene_count_in_readme_matches_demo_source():
    """README says the demo runs N "scripted scenes"; N is derived here from the demo's own
    scene headers in scenes.py/transports.py (each prints "=== (x) ... ==="), not typed in
    twice."""
    src = ((ROOT / "src" / "agent_lineage" / "demo" / "scenes.py").read_text() +
          (ROOT / "src" / "agent_lineage" / "demo" / "transports.py").read_text())
    letters = sorted(set(re.findall(r"=== \(([a-z])\)", src)))
    n = len(letters)
    assert letters == [chr(ord("a") + i) for i in range(n)], (
        f"demo scene letters are not a contiguous run from 'a': {letters}")
    word = _NUMBER_WORDS[n]
    assert f"{word} scripted scenes" in DEMO_DOC, (
        f"docs/demo.md does not say '{word} scripted scenes' (derived from {n} scene headers: {letters})")
    assert f"{word}-scene" in README, (
        f"README.md does not say '{word}-scene' (derived from {n} scene headers: {letters})")
