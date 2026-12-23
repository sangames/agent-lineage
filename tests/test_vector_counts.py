"""Every place a vector count is written down, checked against the vectors themselves.

Each entry is (file, pattern). A named group in a pattern is a count: it must equal the value
computed here. The pattern must match at least once, so a reworded sentence cannot silently
drop out of the check. (The Java runner's own figures are read from its README; where a JDK is
present, tests/test_claims.py also checks them against a real run.)"""
import glob
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

from agent_lineage.errors import ErrorCode

ROOT = Path(__file__).resolve().parent.parent

PLACES = [
    ("README.md", r"public attack suite of (?P<total>\d+) vectors"),
    ("docs/overview.md", r"(?P<total>\d+)/(?P<total2>\d+)\) and Java"),
    ("docs/overview.md", r"The (?P<total>\d+) attack cases are plain JSON"),
    ("docs/overview.md", r"sorts the original (?P<base>\d+) into"),
    ("docs/overview.md", r"All (?P<total>\d+) vectors run against this project's Python checker; the (?P<base>\d+) vectors.*?the (?P<added>\d+) added since are not mapped"),
    ("README.md", r"\*\*(?P<total>\d+) attack vectors, \d+ tests, \d+ error codes\.\*\*"),
    ("docs/demo.md", r"# the (?P<total>\d+) attack vectors against"),
    ("docs/demo.md", r"# (?P<jpass>\d+) pass, (?P<jgeneric>\d+) of them via a generic refusal, (?P<jnot>\d+) not expressible"),
    ("docs/overview.md", r"Supplies (?P<total>\d+) attack vectors"),
    ("docs/usage.md", r"over all (?P<total>\d+) vectors"),
    ("docs/claims.md", r"There are (?P<total>\d+) attack vectors"),
    ("docs/claims.md", r"\((?P<total>\d+)/(?P<total2>\d+)\)\."),
    ("docs/claims.md", r"The (?P<total>\d+) attack cases are plain JSON"),
    ("docs/claims.md", r"(?P<jpass>\d+) pass, (?P<jgeneric>\d+) of them only via a generic refusal \(not the exact code\), (?P<jfail>\d+) fail, (?P<jnot>\d+) documented"),
    ("docs/claims.md", r"original (?P<base>\d+) vectors to public threat lists.*?the (?P<added>\d+) vectors added after that"),
    ("docs/write-your-own-checker.md", r"Scores (?P<total>\d+)/(?P<total2>\d+)"),
    ("docs/write-your-own-checker.md", r"(?P<jpass>\d+) pass, (?P<jgeneric>\d+) of them via a generic\s+`refused`[^.]*?, (?P<jnot>\d+) `not_expressible`"),
    ("vectors/README.md", r"scores (?P<total>\d+)/(?P<total2>\d+)"),
    ("docs/threat-coverage.md", r"\*\*original (?P<base>\d+) vectors\*\*.*?The (?P<added>\d+) vectors added since"),
    ("docs/threat-coverage.md", r"Total: (?P<base>\d+) vectors\."),
    ("docs/threat-coverage.md", r"The (?P<v020>\d+) vectors added in `0\.2\.0`[^.]*?and the (?P<v030>\d+) added in `0\.3\.0`"),
    ("docs/ROADMAP.md", r"only the original (?P<base>\d+) vectors.*?The (?P<v020>\d+) vectors added in `0\.2\.0`.*?the (?P<v030>\d+) added in `0\.3\.0`"),
    ("CHANGELOG.md", r"## 0\.3\.0\n\n- (?P<v030>\d+) new vectors"),
    ("CHANGELOG.md", r"## 0\.2\.0\n\n- (?P<v020>\d+) new vectors"),
    ("CHANGELOG.md", r"The first (?P<base>\d+) vectors"),
    ("CLAUDE.md", r"(?P<total>\d+) language-neutral attack cases"),
    ("CLAUDE.md", r"our own Python verifier \((?P<total>\d+)/(?P<total2>\d+)\)"),
    ("CLAUDE.md", r"\((?P<jpass>\d+) pass, (?P<jnot>\d+) `not_expressible`"),
    ("examples/java-runner/README.md", r"\*\*(?P<jpass>\d+) pass\*\*.*?\*\*(?P<jfail>\d+) fail\*\*.*?\*\*(?P<jnot>\d+) not\s+expressible"),
]


def expected_counts():
    added_in = Counter(json.loads(Path(f).read_text())["added_in"]
                       for f in glob.glob(str(ROOT / "vectors" / "*.json"))
                       if not f.endswith("schema.json"))
    total = sum(added_in.values())
    java = (ROOT / "examples" / "java-runner" / "README.md").read_text()
    m = re.search(r"\*\*(\d+) pass\*\* \((\d+) of them.*?\*\*(\d+) fail\*\*.*?\*\*(\d+) not\s+expressible",
                  java, re.S)
    jpass, jgeneric, jfail, jnot = (int(g) for g in m.groups())
    return {"total": total, "total2": total, "base": added_in["0.1.0"],
            "added": total - added_in["0.1.0"], "v020": added_in["0.2.0"],
            "v030": added_in["0.3.0"], "jpass": jpass, "jgeneric": jgeneric, "jfail": jfail,
            "jnot": jnot}


def test_every_written_vector_count_is_right():
    expected = expected_counts()
    wrong = []
    for name, pattern in PLACES:
        matches = list(re.finditer(pattern, (ROOT / name).read_text(), re.S))
        if not matches:
            wrong.append(f"{name}: nothing matches {pattern!r}")
        for m in matches:
            wrong += [f"{name}: {key} says {value}, is {expected[key]} ({pattern!r})"
                      for key, value in m.groupdict().items() if int(value) != expected[key]]
    assert not wrong, "\n".join(wrong)


def test_java_runner_figures_add_up_to_every_vector():
    c = expected_counts()
    assert c["jpass"] + c["jfail"] + c["jnot"] == c["total"]


def test_vectors_version_is_the_newest_changelog_entry():
    version = (ROOT / "vectors" / "VERSION").read_text().strip()
    headings = re.findall(r"^## (\S+)$", (ROOT / "CHANGELOG.md").read_text(), re.M)
    assert headings[0] == version


def test_the_counts_line_under_the_readme_pitch():
    collected = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q"],
                               cwd=ROOT, capture_output=True, text=True, timeout=120, check=True)
    tests = sum("::" in line for line in collected.stdout.splitlines())
    line = (f"**{expected_counts()['total']} attack vectors, {tests} tests, "
            f"{len(ErrorCode)} error codes.**")
    assert line in (ROOT / "README.md").read_text(), f"README.md should say: {line}"


def test_the_manifest_lists_every_vector():
    lines = (ROOT / "vectors" / "MANIFEST.sha256").read_text().splitlines()
    assert len(lines) == expected_counts()["total"]
