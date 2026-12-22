"""Keeps .gitleaks.toml's "generic-api-key" allowlist in sync with the known-safe test public
keys it is meant to exempt, and guards against it ever being loosened back to a path-based
form.

generic-api-key is allowlisted in .gitleaks.toml by VALUE, not by path or rule: only the exact
public keys below are exempted, so a new or different generic-api-key-shaped secret anywhere
in vectors/*.json is still caught. A path-based allowlist for this one rule was tried and
proven, by hand in a scratch copy, to also hide a genuine secret of that same shape -- that is
why this rule (unlike "jwt", see .gitleaks.toml's own comment) is value-based.

If tools/gen_vectors.py starts using a new test identity whose public key lands in vectors/,
this test fails until .gitleaks.toml's regexes list for "generic-api-key" is updated to match
-- do not delete this test to make it pass. (Key-name list duplicated from
tests/test_no_private_key_material_in_vectors.py on purpose: so a bug in one file cannot
blind the other.)
"""
import hashlib
import json
import re
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent_lineage.keys import public_b64

ROOT = Path(__file__).resolve().parent.parent
VECTORS_DIR = ROOT / "vectors"
GITLEAKS_TOML = ROOT / ".gitleaks.toml"
VECTOR_FILES = sorted(p for p in VECTORS_DIR.glob("*.json") if p.name != "schema.json")

KNOWN_TEST_KEY_NAMES = (
    "user", "orch", "worker", "helper", "mallory",
    "user-new", "evil-agent", "sybil-1", "sybil-2",
)


def _public_key_b64(name: str) -> str:
    seed = hashlib.sha256(f"agent-lineage-test-key:{name}".encode()).digest()
    private = Ed25519PrivateKey.from_private_bytes(seed)
    return public_b64(private)


def _key_field_values_in(node, out):
    """Every string value of a dict key literally "key", anywhere in a parsed vector -- the
    field name gitleaks' generic-api-key rule actually fires on. A deliberately weak test key
    (e.g. the all-zero cnf) can also sit under this field name but is not a named identity's
    key and is excluded below -- matching gitleaks' own behavior, which does not flag it
    either (too little entropy)."""
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "key" and isinstance(v, str):
                out.add(v)
            _key_field_values_in(v, out)
    elif isinstance(node, list):
        for item in node:
            _key_field_values_in(item, out)


def _known_public_keys_actually_present_in_vectors() -> set:
    known_pubs = {_public_key_b64(name) for name in KNOWN_TEST_KEY_NAMES}
    key_field_values = set()
    for path in VECTOR_FILES:
        _key_field_values_in(json.loads(path.read_text()), key_field_values)
    return key_field_values & known_pubs


def _gitleaks_generic_api_key_regexes() -> set:
    text = GITLEAKS_TOML.read_text()
    m = re.search(r'id\s*=\s*"generic-api-key".*?regexes\s*=\s*\[(.*?)\]', text, re.S)
    assert m, '.gitleaks.toml has no "generic-api-key" rule with a regexes list'
    return set(re.findall(r"'''(.*?)'''", m.group(1)))


def test_gitleaks_generic_api_key_allowlist_matches_known_public_keys_exactly():
    actual = _known_public_keys_actually_present_in_vectors()
    allowlisted = _gitleaks_generic_api_key_regexes()
    assert allowlisted == actual, (
        ".gitleaks.toml's generic-api-key allowlist is out of sync with vectors/*.json -- "
        f"missing: {actual - allowlisted}, "
        f"stale (no longer used -- remove): {allowlisted - actual}"
    )


def test_gitleaks_toml_keeps_generic_api_key_allowlist_value_based():
    text = GITLEAKS_TOML.read_text()
    m = re.search(r'id\s*=\s*"generic-api-key".*?(?=\n\[\[rules\]\]|\Z)', text, re.S)
    assert m, '.gitleaks.toml has no "generic-api-key" rule'
    assert "paths" not in m.group(0), (
        '.gitleaks.toml\'s "generic-api-key" allowlist must stay value-based (regexes), not '
        "path-based -- a path-based allowlist for this rule was proven, by hand, to hide a "
        "real secret shape inside vectors/"
    )
