"""Run every vectors/*.json file against our verifier.

The JSON files are the language-neutral test pack. This file is only the Python runner:
for each file it builds ONE replay cache, runs the calls in order, and compares the
result ("ok" or an error code) with the file's `expect`.
"""
import hashlib
import importlib.util
import json
from pathlib import Path

import jsonschema
import pytest

from agent_lineage import (ErrorCode, ReplayCache, VerificationError, static_allow_list,
                           verify_invocation)

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "vectors"
FILES = sorted(VECTORS.glob("*.json"))
FILES = [p for p in FILES if p.name != "schema.json"]
VALID_EXPECTS = {"ok", "refused"} | {c.value for c in ErrorCode}
SCHEMA = json.loads((VECTORS / "schema.json").read_text())


def outcome(call: dict, doc: dict, replay: ReplayCache) -> str:
    kwargs = {k: doc[k] for k in ("max_depth", "access_token", "require_token_binding")
              if k in doc}
    if "allowed_identities" in doc:
        kwargs["identity_check"] = static_allow_list(doc["allowed_identities"])
    try:
        verify_invocation(call["chain"], call["proof"], tool=call["tool"], args=call["args"],
                          trust_anchors=doc["trust_anchors"], audience=doc["audience"],
                          replay=replay,
                          now=doc["now"], **kwargs)
    except VerificationError as err:
        return err.code.value
    return "ok"


def test_vectors_folder_is_not_empty():
    assert len(FILES) >= 107


@pytest.mark.parametrize("path", FILES, ids=[p.stem for p in FILES])
def test_vector(path):
    doc = json.loads(path.read_text())
    assert doc["calls"], "a vector needs at least one call"
    replay = ReplayCache()
    for n, call in enumerate(doc["calls"], start=1):
        assert call["expect"] in VALID_EXPECTS, f"unknown expect {call['expect']!r}"
        got = outcome(call, doc, replay)
        if call["expect"] == "refused":
            assert got != "ok", f"{path.stem}: call {n} was accepted, expected any refusal"
        else:
            assert got == call["expect"], f"{path.stem}: call {n}"


@pytest.mark.parametrize("path", FILES, ids=[p.stem for p in FILES])
def test_vector_matches_schema(path):
    jsonschema.validate(json.loads(path.read_text()), SCHEMA)


def test_files_match_generator():
    """vectors/ must be exactly what tools/gen_vectors.py produces (byte for byte)."""
    spec = importlib.util.spec_from_file_location("gen_vectors", ROOT / "tools" / "gen_vectors.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    built = gen.build_all()
    assert {p.stem for p in FILES} == set(built), "vectors/ has missing or extra files"
    for stem, doc in built.items():
        assert (VECTORS / f"{stem}.json").read_text() == gen.render(doc), stem
    assert gen.build_all() == built, "generator output changes between runs"


def test_schema_itself_is_valid_json_schema_2020_12():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)


def test_vectors_contain_no_private_keys():
    for path in FILES:
        text = path.read_text()
        assert "PRIVATE" not in text and "private" not in text, path.stem


@pytest.mark.parametrize("path", FILES, ids=[p.stem for p in FILES])
def test_vector_id_matches_its_filename(path):
    doc = json.loads(path.read_text())
    assert doc["id"] == path.stem


@pytest.mark.parametrize("path", FILES, ids=[p.stem for p in FILES])
def test_refusal_detail_never_contains_a_token_or_the_call_arguments(path):
    """A VerificationError's own text (shown verbatim to the caller on both bindings) must
    never repeat back a full token or the call's own argument values -- only structural facts
    and short caller-sent identifiers (a tool name, a claimed root id) ever belong in it."""
    doc = json.loads(path.read_text())
    kwargs = {k: doc[k] for k in ("max_depth", "access_token", "require_token_binding")
              if k in doc}
    if "allowed_identities" in doc:
        kwargs["identity_check"] = static_allow_list(doc["allowed_identities"])
    replay = ReplayCache()
    for call in doc["calls"]:
        try:
            verify_invocation(call["chain"], call["proof"], tool=call["tool"], args=call["args"],
                              trust_anchors=doc["trust_anchors"], audience=doc["audience"],
                              replay=replay, now=doc["now"], **kwargs)
        except VerificationError as err:
            msg = str(err)
            for token in list(call["chain"]) + [call["proof"]]:
                if isinstance(token, str) and len(token) > 20:
                    assert token not in msg, f"{path.stem}: a full token leaked into {msg!r}"
            args_json = json.dumps(call["args"], sort_keys=True)
            if len(args_json) > 10:
                assert args_json not in msg, f"{path.stem}: the call's args leaked into {msg!r}"


def test_manifest_matches_the_vector_files():
    """Anyone can confirm they hold exactly the published vectors with this file (also
    checkable by hand: `shasum -a 256 -c vectors/MANIFEST.sha256`, run from vectors/)."""
    manifest = (VECTORS / "MANIFEST.sha256").read_text().splitlines()
    recorded = {}
    for line in manifest:
        digest_hex, name = line.split("  ", 1)
        recorded[name] = digest_hex
    assert recorded == {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in FILES
    }
