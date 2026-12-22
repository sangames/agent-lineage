"""DFMEA row: resource exhaustion via deeply nested input. Two places in this project walk
a JSON-like structure recursively: `_parse_strict` (verify.py) parses a token's header and
payload with `json.loads(..., object_pairs_hook=...)`; and `records.args_digest`'s
`_reject_unsafe_numbers`, which walks `args` itself. Both must refuse a deeply nested input
cleanly, never let an uncaught `RecursionError` crash the call.

- The token-payload case already had a control (`except (ValueError, RecursionError):` in
  `_parse_strict`) before this DFMEA -- this test only adds the regression coverage that was
  missing.
- `args_digest` did NOT catch `RecursionError` and is fixed here.

CORRECTION (the previous version of this file's docstring and the token-payload test below
were both wrong about CPython's json scanner): `json.scanner.make_scanner` is
`c_make_scanner or py_make_scanner` -- it prefers the C-accelerated scanner whenever it is
available, REGARDLESS of whether `object_pairs_hook` is given. The C scanner is what runs
here, confirmed directly: `from json.scanner import c_make_scanner, make_scanner; assert
make_scanner is c_make_scanner`. It still recurses once per nesting level (each level calls
back into Python for the hook) and still raises `RecursionError` eventually, but empirically
CPython 3.12 and 3.13 tolerate noticeably deeper nesting before doing so than 3.10/3.11 do,
for the same `sys.getrecursionlimit()`. A depth of `sys.getrecursionlimit() + 20` (the
previous assumption) is NOT exceeded on 3.12/3.13 -- `_parse_strict` parses the token
successfully instead of refusing it -- which is why the old test passed locally (Python
3.11) and failed in CI's 3.12 and 3.13 jobs with "DID NOT RAISE VerificationError". This is
a test bug, not a product bug: reproduced locally under 3.10.19, 3.11.8, 3.12.12 and
3.13.12 (pyenv), the real control (`except (ValueError, RecursionError)` in `_parse_strict`)
works correctly on every one of them once the input is actually deep enough -- it was only
the test's assumed depth that was too shallow on newer Pythons. `args_digest`'s own
recursive walk (`_reject_unsafe_numbers`) is plain Python recursion with no C/Python
boundary crossing, and was confirmed to behave identically (ValueError at the same depth)
on all four versions -- this version-dependence is specific to the C json scanner's
callback path.
"""
import base64
import json
import sys

import pytest

from agent_lineage import verify as verify_module
from agent_lineage.errors import VerificationError
from agent_lineage.records import args_digest
from agent_lineage.verify import _parse_strict

# Confirmed (pyenv: 3.10.19, 3.11.8, 3.12.12, 3.13.12) to raise RecursionError inside
# _parse_strict's json.loads call on every one of them; sys.getrecursionlimit() + 20 does
# not, on 3.12/3.13 (see the module docstring above). Not tied to sys.getrecursionlimit()
# on purpose: that limit no longer reliably predicts where CPython's C json scanner (with an
# object_pairs_hook callback) actually gives up, across versions.
_DEPTH_PAST_EVERY_SUPPORTED_PYTHONS_LIMIT = 100_000


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def test_deeply_nested_token_payload_refuses_cleanly_never_crashes(monkeypatch):
    """Asserts the real property -- `_parse_strict` (the actual entry point that does this
    recursive parsing) never raises anything but `VerificationError`, however deep the
    input -- rather than a specific depth tied to `sys.getrecursionlimit()`, which turned out
    not to predict this reliably across Python versions (see module docstring).

    MAX_TOKEN_CHARS is monkeypatched up so this test can use a depth deep enough to exceed
    every supported Python version's limit while staying focused on the recursion guard
    specifically, not the separate, already-tested size-cap rule (`test_jwt_attacks.py`,
    `test_vectors.py::test_the_token_size_limit_is_exact`) that would otherwise refuse a
    token this size for an unrelated reason first."""
    depth = _DEPTH_PAST_EVERY_SUPPORTED_PYTHONS_LIMIT
    nested = '{"":' * depth + "1" + "}" * depth
    payload_text = '{"iss":"x","deep":' + nested + "}"
    header = _b64u(json.dumps({"alg": "EdDSA", "typ": "al-delegation+jwt"}).encode())
    payload = _b64u(payload_text.encode())
    token = header + "." + payload + "." + _b64u(b"sig")
    monkeypatch.setattr(verify_module, "MAX_TOKEN_CHARS", len(token) + 1)

    with pytest.raises(VerificationError) as exc:
        _parse_strict(token)
    assert exc.value.code.value == "malformed"


def test_deeply_nested_args_refuses_cleanly_instead_of_crashing():
    depth = sys.getrecursionlimit() * 2  # no char-length constraint here; a generous margin
    args = {}
    cur = args
    for _ in range(depth):
        cur["n"] = {}
        cur = cur["n"]

    with pytest.raises(ValueError):  # verify.py's call site catches ValueError as `malformed`
        args_digest(args)


def test_args_digest_is_reached_only_after_the_chain_and_proof_signature_are_verified():
    """DFMEA row RM1: args_digest can crash (before the fix) or otherwise burn CPU on a
    caller-supplied `args` dict -- but only AFTER verify_invocation has already verified the
    entire chain (every link's signature and narrowing rules) and the proof's OWN signature
    (verify.py: the chain-walk loop finishes, then `_decode(proof, signer_key, PROOF_TYP)`
    checks the proof's signature, both strictly before the `args_digest`/
    `precomputed_args_digest` call). So reaching this code at all already requires a validly
    signed proof from a real delegated key -- not a bare, unauthenticated request. This test
    proves the ordering directly: an INVALID chain, paired with a deeply nested `args` dict
    that would blow the recursion limit if ever reached, must fail with the chain's own
    error, never a RecursionError and never `malformed: args nested too deeply`."""
    from agent_lineage import issue_delegation
    from agent_lineage.keys import generate, public_b64
    from agent_lineage.verify import verify_invocation

    from agent_lineage.records import issue_proof

    user, worker, mallory = generate(), generate(), generate()
    chain = [issue_delegation(user, issuer="user", delegate="worker", delegate_key=worker,
                              scope=["read_issue"])]
    # A proof signed with ORDINARY small args, but by the WRONG key (mallory, not worker):
    # `_decode(proof, signer_key, PROOF_TYP)` must raise bad_signature before verification
    # ever reaches the args-digest line, whatever `args` the CALLER passes in to verify
    # with -- which is the point: the caller below passes a bomb that would blow the
    # recursion limit if `args_digest` were ever actually called on it.
    proof = issue_proof(mallory, caller="worker", audience="issues-server", tool="read_issue",
                        args={"id": 1}, chain=chain)

    depth = sys.getrecursionlimit() * 2
    bomb = {}
    cur = bomb
    for _ in range(depth):
        cur["n"] = {}
        cur = cur["n"]

    with pytest.raises(VerificationError) as exc:
        verify_invocation(chain, proof, tool="read_issue", args=bomb,
                          trust_anchors={"user": public_b64(user)}, audience="issues-server")
    assert exc.value.code.value == "bad_signature"
