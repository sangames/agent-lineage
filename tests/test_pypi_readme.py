"""The long description built for PyPI (setup.py): every rewritten link and image must name a
file that is in the repository, and the rewrite must give the same text every time."""
import os
import re
import runpy
import subprocess
import sys
from pathlib import Path

from test_doc_links import _anchors, _without_code_blocks

ROOT = Path(__file__).resolve().parent.parent
SETUP = runpy.run_path(str(ROOT / "setup.py"))
README = (ROOT / "README.md").read_text(encoding="utf-8")
VERSION = SETUP["package_version"]()
BUILT = SETUP["pypi_readme"](README, VERSION)
OWN = re.compile(r"https://(raw\.githubusercontent\.com|github\.com)/sangames/agent-lineage/"
                 r"(?:blob/)?v([0-9][^/]*)/(.+)")


def _targets(text):
    return re.findall(r"\]\(([^()\s]+)\)", _without_code_blocks(text))


def test_no_relative_target_is_left():
    assert [t for t in _targets(BUILT) if not re.match(r"https://", t)] == []


def test_every_rewritten_target_exists_in_the_repository():
    tracked = set(subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True,
                                 check=True).stdout.splitlines())
    images = set(re.findall(r"!\[[^\]]*\]\(([^()\s]+)\)", _without_code_blocks(BUILT)))
    rewritten = [t for t in _targets(BUILT) if t not in _targets(README)]
    assert len(rewritten) == sum(not re.match(r"[a-z]+:", t) for t in _targets(README)) > 0
    for url in rewritten:
        match = OWN.fullmatch(url)
        assert match, url
        host, tag, rest = match.groups()
        path, _, anchor = rest.partition("#")
        assert tag == VERSION, url
        assert path in tracked, url
        assert (host == "raw.githubusercontent.com") == (url in images), url
        assert not anchor or anchor in _anchors(ROOT / path), url


def test_pypi_shows_the_gif_in_place_of_the_animated_svg():
    assert f"/v{VERSION}/docs/assets/chain.gif)" in BUILT
    assert "chain.svg" not in BUILT


def test_code_blocks_are_left_as_written():
    fenced = re.compile(r"^```.*?^```", re.S | re.M)
    assert fenced.findall(BUILT) == fenced.findall(README)


def test_the_rewrite_is_deterministic():
    code = ("import runpy,sys;s=runpy.run_path('setup.py');"
            "sys.stdout.buffer.write(s['pypi_readme'](open('README.md',encoding='utf-8')"
            ".read(),s['package_version']()).encode())")
    runs = [subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True,
                           check=True, env={**os.environ, "PYTHONHASHSEED": seed}).stdout
            for seed in ("1", "2")]
    assert runs[0] == runs[1] == BUILT.encode()
    assert SETUP["pypi_readme"](BUILT, VERSION) == BUILT
