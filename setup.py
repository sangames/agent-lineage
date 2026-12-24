"""Only the long description is built here; everything else is in pyproject.toml.

PyPI does not resolve relative links, so this rewrites README.md's relative targets to
absolute GitHub URLs at the tag of the version being built. README.md itself is unchanged.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = "https://github.com/sangames/agent-lineage"
RAW = "https://raw.githubusercontent.com/sangames/agent-lineage"
# PyPI may not display the animated SVG, so its page shows the GIF of the same animation.
PYPI_IMAGE = {"docs/assets/chain.svg": "docs/assets/chain.gif"}

FENCED = re.compile(r"(^```.*?^```)", re.S | re.M)
IMAGE = re.compile(r"(!\[[^\]]*\]\()([^()\s]+)(\))")
LINK = re.compile(r"(\]\()([^()\s]+)(\))")
ABSOLUTE = re.compile(r"[a-z]+:")


def package_version():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    return re.search(r'^version = "([^"]+)"', text, re.M)[1]


def pypi_readme(text, version):
    def image(m):
        target = m[2]
        if ABSOLUTE.match(target):
            return m[0]
        return f"{m[1]}{RAW}/v{version}/{PYPI_IMAGE.get(target, target)}{m[3]}"

    def link(m):
        target = m[2]
        if ABSOLUTE.match(target):
            return m[0]
        if target.startswith("#"):
            target = "README.md" + target
        return f"{m[1]}{REPO}/blob/v{version}/{target}{m[3]}"

    parts = FENCED.split(text)
    # Odd-numbered parts are fenced code blocks, which are left as written.
    parts[::2] = [LINK.sub(link, IMAGE.sub(image, p)) for p in parts[::2]]
    return "".join(parts)


if __name__ == "__main__":
    # Imported here so the tests can load the functions above without setuptools.
    from setuptools import setup

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    setup(long_description=pypi_readme(readme, package_version()),
          long_description_content_type="text/markdown")
