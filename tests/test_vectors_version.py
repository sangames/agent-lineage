"""DFMEA row H2: nothing in the suite checked that vectors/VERSION is well-formed semver
before this test -- a stray newline, a leading "v", or a typo would have gone unnoticed
until someone (or some other language's harness) tried to parse it.
"""
import re
from pathlib import Path

VERSION_FILE = Path(__file__).resolve().parent.parent / "vectors" / "VERSION"

# MAJOR.MINOR.PATCH, optionally with a pre-release/build suffix (semver.org, simplified).
_SEMVER_RE = re.compile(
    r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


def test_vectors_version_file_exists_and_is_well_formed_semver():
    raw = VERSION_FILE.read_text()
    assert raw in (raw.strip(), raw.strip() + "\n"), (
        "vectors/VERSION has more than a single trailing newline, or other whitespace")
    version = raw.strip()
    assert _SEMVER_RE.match(version), f"vectors/VERSION is not well-formed semver: {version!r}"
