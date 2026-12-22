"""Guardrail for vectors/*.json: these files may hold public keys and signed tokens, never
private key material. This is what makes it safe for .gitleaks.toml to allowlist the "jwt" and
"generic-api-key" rules inside vectors/ -- that allowlist only works because this test keeps a
private key from ever landing there in the first place.

Checks, independent of tools/gen_vectors.py's own logic (duplicated here on purpose, so a bug
in the generator can't also blind this test):
  1. No vector's raw text contains a PEM private-key block.
  2. No vector's parsed JSON has a dict key literally "d" (the JWK private-exponent field,
     RFC 7517 6.3.2) or "seed" anywhere, at any nesting depth.
  3. No vector's raw text contains the actual private seed -- base64url of the raw 32 private
     key bytes, re-derived the same way tools/gen_vectors.py derives it -- of any of the test
     identities the generator is known to use.
"""
import base64
import hashlib
import json
import re
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

VECTORS_DIR = Path(__file__).resolve().parent.parent / "vectors"
VECTOR_FILES = sorted(p for p in VECTORS_DIR.glob("*.json") if p.name != "schema.json")

# Every test-key name tools/gen_vectors.py is known to pass to its key(name) helper, kept in
# sync by test_private_seed_names_match_generator below.
KNOWN_TEST_KEY_NAMES = (
    "user", "orch", "worker", "helper", "mallory",
    "user-new", "evil-agent", "sybil-1", "sybil-2",
)

PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")


def _private_seed_b64(name: str) -> str:
    """Re-derive the raw private seed the same way tools/gen_vectors.py's key() does, and
    base64url-encode it -- the exact string form a leaked private key would take."""
    seed = hashlib.sha256(f"agent-lineage-test-key:{name}".encode()).digest()
    private = Ed25519PrivateKey.from_private_bytes(seed)
    raw = private.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


KNOWN_PRIVATE_SEEDS_B64 = {name: _private_seed_b64(name) for name in KNOWN_TEST_KEY_NAMES}


def _find_private_dict_keys(value, path=""):
    """Recursively yield (path, key) for every dict key literally 'd' or 'seed', at any depth."""
    if isinstance(value, dict):
        for k, v in value.items():
            if k in ("d", "seed"):
                yield (path or "<root>", k)
            yield from _find_private_dict_keys(v, f"{path}.{k}" if path else k)
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from _find_private_dict_keys(item, f"{path}[{i}]")


@pytest.mark.parametrize("path", VECTOR_FILES, ids=lambda p: p.stem)
def test_vector_has_no_pem_private_key_block(path):
    text = path.read_text()
    match = PEM_PRIVATE_KEY_RE.search(text)
    assert not match, f"{path.name} contains a PEM private-key block: {match.group(0)!r}"


@pytest.mark.parametrize("path", VECTOR_FILES, ids=lambda p: p.stem)
def test_vector_has_no_jwk_or_seed_field(path):
    doc = json.loads(path.read_text())
    hits = list(_find_private_dict_keys(doc))
    assert not hits, f"{path.name} has a private-looking field: {hits}"


@pytest.mark.parametrize("path", VECTOR_FILES, ids=lambda p: p.stem)
def test_vector_does_not_contain_a_known_private_seed(path):
    text = path.read_text()
    leaked = [name for name, seed in KNOWN_PRIVATE_SEEDS_B64.items() if seed in text]
    assert not leaked, (
        f"{path.name} contains the actual PRIVATE seed for test key(s) {leaked} "
        f"-- should be the public key (public_b64), never the private one"
    )


def test_private_seed_names_match_generator():
    """If tools/gen_vectors.py starts using a key name not in KNOWN_TEST_KEY_NAMES above, this
    test fails loudly instead of silently missing that identity's private seed in the scan."""
    gen_vectors = (Path(__file__).resolve().parent.parent / "tools" / "gen_vectors.py").read_text()
    names_in_generator = set(re.findall(r'key\("([^"]+)"\)', gen_vectors))
    missing = names_in_generator - set(KNOWN_TEST_KEY_NAMES)
    assert not missing, (
        f"tools/gen_vectors.py uses key name(s) {missing} not listed in this test's "
        f"KNOWN_TEST_KEY_NAMES -- add them so their private seed is checked for too"
    )
