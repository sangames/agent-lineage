"""A token whose `exp` is not later than its own `iat` (or `nbf`, if present) was never valid at
any moment: `malformed`. The two "not yet valid" checks still come first, so the published vector
`proof_nbf_in_future` keeps its answer."""
import jwt
import pytest

from agent_lineage import ErrorCode, VerificationError, verify_invocation
from agent_lineage.keys import generate, public_b64
from agent_lineage.records import DELEGATION_TYP, PROOF_TYP, args_digest, digest

USER, AGENT = generate(), generate()
NOW = 1_800_000_000


def _sign(key, typ, claims):
    return jwt.encode(claims, key, algorithm="EdDSA", headers={"typ": typ})


def _code(link=None, proof=None):
    """Verify a one-link chain with these time claims changed. None means accepted."""
    l0 = _sign(USER, DELEGATION_TYP, {
        "iss": "user", "sub": "agent", "cnf": public_b64(AGENT), "scope": ["read_issue"],
        "iat": NOW, "exp": NOW + 3600, **(link or {})})
    p = _sign(AGENT, PROOF_TYP, {
        "iss": "agent", "aud": "server", "tool": "read_issue", "args": args_digest({}),
        "chain": digest(l0), "nonce": "n", "iat": NOW, "exp": NOW + 60, **(proof or {})})
    try:
        verify_invocation([l0], p, tool="read_issue", args={},
                          trust_anchors={"user": public_b64(USER)}, audience="server", now=NOW)
    except VerificationError as err:
        return err.code
    return None


# Each of the first two is inside every other time rule: exp is in the future, iat and nbf are
# within the 5 seconds of clock skew. Only the new rule can refuse them.
@pytest.mark.parametrize("claims", [
    {"iat": NOW + 2, "exp": NOW + 2},
    {"iat": NOW + 3, "exp": NOW + 2},
    {"nbf": NOW + 2, "exp": NOW + 2},
    {"nbf": NOW + 3, "exp": NOW + 2},
    {"iat": NOW - 10, "exp": NOW - 20},  # long gone, but malformed before it is "expired"
], ids=["exp=iat", "exp<iat", "exp=nbf", "exp<nbf", "past"])
@pytest.mark.parametrize("token", ["link", "proof"])
def test_exp_not_later_than_iat_or_nbf_is_malformed(token, claims):
    assert _code(**{token: claims}) is ErrorCode.MALFORMED


@pytest.mark.parametrize("token", ["link", "proof"])
def test_the_other_time_answers_do_not_change(token):
    assert _code(**{token: {"iat": NOW, "nbf": NOW, "exp": NOW + 1}}) is None
    assert _code(**{token: {"iat": NOW - 20, "exp": NOW - 10}}) is ErrorCode.EXPIRED
    assert _code(**{token: {"nbf": NOW + 100, "exp": NOW + 60}}) is ErrorCode.NOT_YET_VALID
    assert _code(**{token: {"iat": NOW + 100, "exp": NOW + 60}}) is ErrorCode.NOT_YET_VALID
