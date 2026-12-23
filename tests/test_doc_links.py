"""Every relative link and #anchor in a tracked Markdown file must resolve, so moving a
section between pages cannot silently leave a dead link."""
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LINK = re.compile(r"\]\(([^()\s]+)\)")


def _without_code_blocks(text):
    return re.sub(r"^```.*?^```", "", text, flags=re.S | re.M)


def _anchors(path):
    """The anchors GitHub makes from a page's headings."""
    seen, anchors = {}, set()
    for title in re.findall(r"^#{1,6} +(.+?) *$", _without_code_blocks(path.read_text()), re.M):
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        anchors.add(f"{slug}-{seen[slug]}" if slug in seen else slug)
        seen[slug] = seen.get(slug, 0) + 1
    return anchors


def test_every_relative_link_and_anchor_resolves():
    tracked = subprocess.run(["git", "ls-files", "*.md"], cwd=ROOT, capture_output=True,
                             text=True, check=True).stdout.splitlines()
    broken, checked = [], 0
    for name in tracked:
        for target in LINK.findall(_without_code_blocks((ROOT / name).read_text())):
            if re.match(r"[a-z]+:", target):  # http:, https:, mailto:
                continue
            path, _, anchor = target.partition("#")
            page = (ROOT / name).parent / path if path else ROOT / name
            checked += 1
            if not page.exists() or (anchor and anchor not in _anchors(page)):
                broken.append(f"{name}: {target}")
    assert checked, "no links found at all: the pattern is wrong"
    assert not broken, "\n".join(broken)
