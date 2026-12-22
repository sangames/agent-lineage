"""Test vectors: one happy path plus one case per error code (14 codes).
Every failing case asserts the exact ErrorCode, not just 'it raised'."""
import pytest

from agent_lineage import (ErrorCode, ReplayCache, VerificationError,
                           issue_delegation, issue_proof, verify_invocation)
from agent_lineage.keys import generate, public_b64
from agent_lineage.records import args_digest

NOW = 1_800_000_000
AUD = "issues-server"


class _FakeMonotonic:
    """A controllable stand-in for time.monotonic(), so a test can simulate real time passing
    (for replay-cache eviction, which is monotonic-clock-driven, DFMEA row CLK2) without an
    actual sleep."""
    def __init__(self, start: float = 0.0):
        self._t = start

    def __call__(self) -> float:
        return self._t

    def advance(self, seconds: float) -> None:
        self._t += seconds


@pytest.fixture
def w():
    """root(user) -> orchestrator -> worker. Worker may call only 'read_issue'."""
    user, orch, worker, mallory = generate(), generate(), generate(), generate()
    l0 = issue_delegation(user, issuer="user", delegate="orch", delegate_key=orch,
                          scope=["read_issue", "post_comment"], ttl=3600, now=NOW)
    l1 = issue_delegation(orch, issuer="orch", delegate="worker", delegate_key=worker,
                          scope=["read_issue"], ttl=1800, prev=l0, now=NOW)
    return dict(user=user, orch=orch, worker=worker, mallory=mallory, l0=l0, l1=l1,
                anchors={"user": public_b64(user)})


def call(w, chain=None, proof=None, tool="read_issue", args=None, **kw):
    args = args if args is not None else {"id": 7}
    chain = chain or [w["l0"], w["l1"]]
    proof = proof or issue_proof(w["worker"], caller="worker", audience=AUD, tool=tool, args=args,
                                 chain=chain, now=NOW)
    return verify_invocation(chain, proof, tool=tool, args=args,
                             audience=AUD, trust_anchors=w["anchors"], now=NOW, **kw)


def code(exc_info):
    return exc_info.value.code


def test_valid_chain(w):
    v = call(w)
    assert v.root == "user" and v.caller == "worker" and v.chain == ["user", "orch", "worker"]


def test_expired_link(w):
    with pytest.raises(VerificationError) as e:
        verify_invocation([w["l0"], w["l1"]], issue_proof(w["worker"], caller="worker", audience=AUD, tool="read_issue",
            args={"id": 7}, chain=[w["l0"], w["l1"]], now=NOW + 5000),
            tool="read_issue", args={"id": 7}, audience=AUD, trust_anchors=w["anchors"], now=NOW + 5000)
    assert code(e) is ErrorCode.EXPIRED


def test_not_yet_valid(w):
    with pytest.raises(VerificationError) as e:
        verify_invocation([w["l0"], w["l1"]], issue_proof(w["worker"], caller="worker", audience=AUD, tool="read_issue",
            args={"id": 7}, chain=[w["l0"], w["l1"]], now=NOW - 100),
            tool="read_issue", args={"id": 7}, audience=AUD, trust_anchors=w["anchors"], now=NOW - 100)
    assert code(e) is ErrorCode.NOT_YET_VALID


def test_scope_widened(w):  # worker's link grants a tool the orchestrator never got
    l1 = issue_delegation(w["orch"], issuer="orch", delegate="worker", delegate_key=w["worker"],
                          scope=["read_issue", "delete_repo"], ttl=1800, prev=w["l0"], now=NOW)
    with pytest.raises(VerificationError) as e:
        call(w, chain=[w["l0"], l1])
    assert code(e) is ErrorCode.SCOPE_WIDENED


def test_expiry_widened(w):
    l1 = issue_delegation(w["orch"], issuer="orch", delegate="worker", delegate_key=w["worker"],
                          scope=["read_issue"], ttl=99999, prev=w["l0"], now=NOW)
    with pytest.raises(VerificationError) as e:
        call(w, chain=[w["l0"], l1])
    assert code(e) is ErrorCode.EXPIRY_WIDENED


def test_wrong_signer_link(w):  # mallory forges the second link
    l1 = issue_delegation(w["mallory"], issuer="orch", delegate="worker", delegate_key=w["worker"],
                          scope=["read_issue"], ttl=1800, prev=w["l0"], now=NOW)
    with pytest.raises(VerificationError) as e:
        call(w, chain=[w["l0"], l1])
    assert code(e) is ErrorCode.WRONG_SIGNER


def test_bad_signature_proof(w):  # proof signed by a key that is not the last delegate's
    chain = [w["l0"], w["l1"]]
    bad = issue_proof(w["mallory"], caller="worker", audience=AUD, tool="read_issue", args={"id": 7}, chain=chain, now=NOW)
    with pytest.raises(VerificationError) as e:
        call(w, proof=bad)
    assert code(e) is ErrorCode.BAD_SIGNATURE


def test_unknown_root(w):
    with pytest.raises(VerificationError) as e:
        verify_invocation([w["l0"], w["l1"]], "x", tool="read_issue", args={},
                          audience=AUD, trust_anchors={"someone-else": public_b64(w["user"])}, now=NOW)
    assert code(e) is ErrorCode.UNKNOWN_ROOT


def test_root_key_swapped(w):  # trust anchor id matches but key does not
    with pytest.raises(VerificationError) as e:
        verify_invocation([w["l0"], w["l1"]], "x", tool="read_issue", args={},
                          audience=AUD, trust_anchors={"user": public_b64(w["mallory"])}, now=NOW)
    assert code(e) is ErrorCode.BAD_SIGNATURE


def test_broken_link_spliced_chain(w):  # l1 from another chain spliced under this root
    other = issue_delegation(w["user"], issuer="user", delegate="orch", delegate_key=w["orch"],
                             scope=["read_issue", "post_comment"], ttl=3600, now=NOW + 1)
    with pytest.raises(VerificationError) as e:
        call(w, chain=[other, w["l1"]])
    assert code(e) is ErrorCode.BROKEN_LINK


def test_broken_link_issuer_mismatch(w):  # l1 says it was issued by 'mallory-agent'
    l1 = issue_delegation(w["orch"], issuer="mallory-agent", delegate="worker", delegate_key=w["worker"],
                          scope=["read_issue"], ttl=1800, prev=w["l0"], now=NOW)
    with pytest.raises(VerificationError) as e:
        call(w, chain=[w["l0"], l1])
    assert code(e) is ErrorCode.BROKEN_LINK


def test_depth_exceeded(w):
    with pytest.raises(VerificationError) as e:
        call(w, max_depth=1)
    assert code(e) is ErrorCode.DEPTH_EXCEEDED


def test_replayed_proof(w):
    cache = ReplayCache()
    chain = [w["l0"], w["l1"]]
    proof = issue_proof(w["worker"], caller="worker", audience=AUD, tool="read_issue", args={"id": 7},
                        chain=chain, nonce="n-1", now=NOW)
    call(w, proof=proof, replay=cache)
    with pytest.raises(VerificationError) as e:
        call(w, proof=proof, replay=cache)
    assert code(e) is ErrorCode.REPLAYED


def test_tool_not_in_scope(w):  # confused deputy: worker tries a tool it was never given
    with pytest.raises(VerificationError) as e:
        call(w, tool="delete_repo")
    assert code(e) is ErrorCode.TOOL_NOT_IN_SCOPE


def test_proof_not_bound_to_args(w):  # proof for id=7 reused with injected id=8
    chain = [w["l0"], w["l1"]]
    proof = issue_proof(w["worker"], caller="worker", audience=AUD, tool="read_issue", args={"id": 7}, chain=chain, now=NOW)
    with pytest.raises(VerificationError) as e:
        verify_invocation(chain, proof, tool="read_issue", args={"id": 8},
                          audience=AUD, trust_anchors=w["anchors"], now=NOW)
    assert code(e) is ErrorCode.PROOF_NOT_BOUND


def test_proof_not_bound_to_chain(w):  # proof made for a shorter chain
    proof = issue_proof(w["worker"], caller="worker", audience=AUD, tool="read_issue", args={"id": 7}, chain=[w["l0"]], now=NOW)
    with pytest.raises(VerificationError) as e:
        call(w, proof=proof)
    assert code(e) is ErrorCode.PROOF_NOT_BOUND


def test_malformed_garbage(w):
    with pytest.raises(VerificationError) as e:
        call(w, chain=["not.a.jwt"])
    assert code(e) is ErrorCode.MALFORMED


def test_alg_none_rejected(w):
    import jwt as pyjwt
    forged = pyjwt.encode({"iss": "user", "sub": "orch", "cnf": "x", "scope": ["read_issue"],
                           "iat": NOW, "exp": NOW + 99}, key=None, algorithm="none",
                          headers={"typ": "al-delegation+jwt"})
    with pytest.raises(VerificationError) as e:
        call(w, chain=[forged])
    assert code(e) is ErrorCode.MALFORMED


def test_empty_chain(w):
    with pytest.raises(VerificationError) as e:
        verify_invocation([], "x", tool="t", args={}, audience=AUD, trust_anchors=w["anchors"], now=NOW)
    assert code(e) is ErrorCode.MALFORMED


# ---- audience, max_depth claim, scope type, duplicate agents, strict integers -------------

def test_wrong_audience(w):  # a proof made for server A is replayed against server B
    chain = [w["l0"], w["l1"]]
    proof = issue_proof(w["worker"], caller="worker", audience="other-server", tool="read_issue",
                        args={"id": 7}, chain=chain, now=NOW)
    with pytest.raises(VerificationError) as e:
        call(w, proof=proof)
    assert code(e) is ErrorCode.WRONG_AUDIENCE


def test_missing_audience_is_malformed(w):
    import jwt as pyjwt
    chain = [w["l0"], w["l1"]]
    good = issue_proof(w["worker"], caller="worker", audience=AUD, tool="read_issue",
                       args={"id": 7}, chain=chain, now=NOW)
    claims = pyjwt.decode(good, options={"verify_signature": False})
    del claims["aud"]
    bad = pyjwt.encode(claims, w["worker"], algorithm="EdDSA", headers={"typ": "al-proof+jwt"})
    with pytest.raises(VerificationError) as e:
        call(w, proof=bad)
    assert code(e) is ErrorCode.MALFORMED


def _three(w, **l0_kw):
    helper = generate()
    l0 = issue_delegation(w["user"], issuer="user", delegate="orch", delegate_key=w["orch"],
                          scope=["read_issue"], ttl=3600, now=NOW, **l0_kw)
    return helper, l0


def test_link_max_depth_exceeded(w):
    helper, l0 = _three(w, max_depth=2)
    l1 = issue_delegation(w["orch"], issuer="orch", delegate="worker", delegate_key=w["worker"],
                          scope=["read_issue"], ttl=1800, prev=l0, max_depth=2, now=NOW)
    l2 = issue_delegation(w["worker"], issuer="worker", delegate="helper", delegate_key=helper,
                          scope=["read_issue"], ttl=900, prev=l1, max_depth=2, now=NOW)
    chain = [l0, l1, l2]
    proof = issue_proof(helper, caller="helper", audience=AUD, tool="read_issue",
                        args={"id": 7}, chain=chain, now=NOW)
    with pytest.raises(VerificationError) as e:
        verify_invocation(chain, proof, tool="read_issue", args={"id": 7}, audience=AUD,
                          trust_anchors=w["anchors"], now=NOW)
    assert code(e) is ErrorCode.DEPTH_EXCEEDED


@pytest.mark.parametrize("child_depth", [3, None])  # raised, or dropped (= unlimited)
def test_link_max_depth_raised_is_scope_widened(w, child_depth):
    _, l0 = _three(w, max_depth=2)
    l1 = issue_delegation(w["orch"], issuer="orch", delegate="worker", delegate_key=w["worker"],
                          scope=["read_issue"], ttl=1800, prev=l0, max_depth=child_depth, now=NOW)
    with pytest.raises(VerificationError) as e:
        call(w, chain=[l0, l1])
    assert code(e) is ErrorCode.SCOPE_WIDENED


def test_link_max_depth_ok_when_within_limit(w):
    _, l0 = _three(w, max_depth=2)
    l1 = issue_delegation(w["orch"], issuer="orch", delegate="worker", delegate_key=w["worker"],
                          scope=["read_issue"], ttl=1800, prev=l0, max_depth=2, now=NOW)
    assert call(w, chain=[l0, l1]).caller == "worker"


@pytest.mark.parametrize("bad", [True, 0, -1, "2", 2.0])
def test_link_max_depth_wrong_type_or_range(w, bad):
    import jwt as pyjwt
    claims = pyjwt.decode(w["l0"], options={"verify_signature": False})
    claims["max_depth"] = bad
    forged = pyjwt.encode(claims, w["user"], algorithm="EdDSA", headers={"typ": "al-delegation+jwt"})
    with pytest.raises(VerificationError) as e:
        call(w, chain=[forged])
    assert code(e) is ErrorCode.MALFORMED


@pytest.mark.parametrize("bad_scope", ["read_issue_delete_repo", ["read_issue", 5], {"read_issue": True}, None])
def test_scope_must_be_list_of_strings(w, bad_scope):
    import jwt as pyjwt
    claims = pyjwt.decode(w["l0"], options={"verify_signature": False})
    claims["scope"] = bad_scope
    forged = pyjwt.encode(claims, w["user"], algorithm="EdDSA", headers={"typ": "al-delegation+jwt"})
    with pytest.raises(VerificationError) as e:
        call(w, chain=[forged])
    assert code(e) is ErrorCode.MALFORMED


def test_star_scope_is_not_a_wildcard(w):
    # "*" would only ever name a tool literally called *, never a wildcard -- but it is also not
    # a valid tool-id character, so the identifier grammar refuses it before scope matching runs.
    l0 = issue_delegation(w["user"], issuer="user", delegate="orch", delegate_key=w["orch"],
                          scope=["*"], ttl=3600, now=NOW)
    l1 = issue_delegation(w["orch"], issuer="orch", delegate="worker", delegate_key=w["worker"],
                          scope=["*"], ttl=1800, prev=l0, now=NOW)
    with pytest.raises(VerificationError) as e:
        call(w, chain=[l0, l1])
    assert code(e) is ErrorCode.MALFORMED


def test_same_agent_twice_is_broken_link(w):  # user -> orch -> worker -> orch
    l2 = issue_delegation(w["worker"], issuer="worker", delegate="orch", delegate_key=w["orch"],
                          scope=["read_issue"], ttl=900, prev=w["l1"], now=NOW)
    chain = [w["l0"], w["l1"], l2]
    proof = issue_proof(w["orch"], caller="orch", audience=AUD, tool="read_issue",
                        args={"id": 7}, chain=chain, now=NOW)
    with pytest.raises(VerificationError) as e:
        call(w, chain=chain, proof=proof)
    assert code(e) is ErrorCode.BROKEN_LINK


def test_delegating_back_to_the_root_is_broken_link(w):  # user -> orch -> user
    l1 = issue_delegation(w["orch"], issuer="orch", delegate="user", delegate_key=w["user"],
                          scope=["read_issue"], ttl=1800, prev=w["l0"], now=NOW)
    with pytest.raises(VerificationError) as e:
        call(w, chain=[w["l0"], l1])
    assert code(e) is ErrorCode.BROKEN_LINK


@pytest.mark.parametrize("claim,value", [("exp", True), ("iat", True), ("exp", float(NOW + 99)), ("exp", str(NOW + 99))])
def test_integer_claims_must_be_real_ints(w, claim, value):
    import jwt as pyjwt
    claims = pyjwt.decode(w["l0"], options={"verify_signature": False})
    claims[claim] = value
    forged = pyjwt.encode(claims, w["user"], algorithm="EdDSA", headers={"typ": "al-delegation+jwt"})
    with pytest.raises(VerificationError) as e:
        call(w, chain=[forged])
    assert code(e) is ErrorCode.MALFORMED


# ---- cnf strictness, token binding (ath), and PyJWT's aud check ---------------------------

def test_decode_does_not_let_pyjwt_check_aud(w):
    """PyJWT validates an `aud` claim by itself and raises InvalidAudienceError (which we would
    report as `malformed`). _decode must switch that off so OUR check gives wrong_audience."""
    from agent_lineage.keys import public_from_b64
    from agent_lineage.records import PROOF_TYP
    from agent_lineage.verify import _decode
    chain = [w["l0"], w["l1"]]
    proof = issue_proof(w["worker"], caller="worker", audience="other-server", tool="read_issue",
                        args={"id": 7}, chain=chain, now=NOW)
    claims = _decode(proof, w["worker"].public_key(), PROOF_TYP)  # must not raise
    assert claims["aud"] == "other-server"
    with pytest.raises(VerificationError) as e:                    # and end to end
        call(w, proof=proof)
    assert code(e) is ErrorCode.WRONG_AUDIENCE


def _link1_with_cnf(w, cnf):
    import jwt as pyjwt
    claims = pyjwt.decode(w["l1"], options={"verify_signature": False})
    claims["cnf"] = cnf
    return pyjwt.encode(claims, w["orch"], algorithm="EdDSA", headers={"typ": "al-delegation+jwt"})


@pytest.mark.parametrize("make_cnf", [
    lambda good: 12345,                      # not a string
    lambda good: None,                       # null
    lambda good: good[:-1],                  # 42 chars: 31 bytes
    lambda good: good + "=",                 # padding
    lambda good: "!" + good[1:],             # character outside the alphabet
    lambda good: " " + good,                 # whitespace
    lambda good: good + "AA",                # 33 bytes
], ids=["number", "null", "short", "padding", "bad-char", "space", "long"])
def test_cnf_must_be_strict_32_byte_base64url(w, make_cnf):
    from agent_lineage.keys import public_b64
    forged = _link1_with_cnf(w, make_cnf(public_b64(w["worker"])))
    with pytest.raises(VerificationError) as e:
        call(w, chain=[w["l0"], forged])
    assert code(e) is ErrorCode.MALFORMED


def test_cnf_alias_with_plus_or_slash_is_refused(w):
    """'+' and '/' decode as '-' and '_' under Python's lenient decoder: two spellings, one key."""
    import base64
    from agent_lineage.keys import public_b64
    key = next(k for k in (generate() for _ in range(200)) if set(public_b64(k)) & set("-_"))
    good = public_b64(key)
    alias = good.replace("-", "+").replace("_", "/")
    assert base64.urlsafe_b64decode(alias + "=") == base64.urlsafe_b64decode(good + "=")
    with pytest.raises(VerificationError) as e:
        call(w, chain=[w["l0"], _link1_with_cnf(w, alias)])
    assert code(e) is ErrorCode.MALFORMED


TOKEN = "fake-access-token"


def _bound_call(w, *, proof_token, verifier_token, **kw):
    chain = [w["l0"], w["l1"]]
    proof = issue_proof(w["worker"], caller="worker", audience=AUD, tool="read_issue",
                        args={"id": 7}, chain=chain, access_token=proof_token, now=NOW)
    return call(w, proof=proof, access_token=verifier_token, **kw)


def test_token_binding_matches(w):
    assert _bound_call(w, proof_token=TOKEN, verifier_token=TOKEN).caller == "worker"


@pytest.mark.parametrize("proof_token", [None, "another-token"], ids=["ath-missing", "ath-other-token"])
def test_token_binding_mismatch_is_proof_not_bound(w, proof_token):
    with pytest.raises(VerificationError) as e:
        _bound_call(w, proof_token=proof_token, verifier_token=TOKEN)
    assert code(e) is ErrorCode.PROOF_NOT_BOUND


def test_ath_is_ignored_when_verifier_has_no_token(w):
    assert _bound_call(w, proof_token=TOKEN, verifier_token=None).caller == "worker"


@pytest.mark.parametrize("proof_token,verifier_token", [
    (TOKEN, None),   # binding required but the server has no token
    (None, TOKEN),   # server has a token but the proof carries no ath
], ids=["no-token", "no-ath"])
def test_require_token_binding(w, proof_token, verifier_token):
    with pytest.raises(VerificationError) as e:
        _bound_call(w, proof_token=proof_token, verifier_token=verifier_token,
                    require_token_binding=True)
    assert code(e) is ErrorCode.PROOF_NOT_BOUND


def test_require_token_binding_passes_when_bound(w):
    assert _bound_call(w, proof_token=TOKEN, verifier_token=TOKEN,
                       require_token_binding=True).caller == "worker"


# ---------------------------------------------------------------- replay cache (tuple keys) ----

def test_replay_cache_keys_are_tuples_not_joined_strings():
    """signer "a:b", nonce "c" must not collide with signer "a", nonce "b:c": joining them with
    ":" into one string (the old design) would make these the same key."""
    cache = ReplayCache()
    assert cache.check_and_add(("a:b", "c"), NOW + 100, NOW)
    assert cache.check_and_add(("a", "b:c"), NOW + 100, NOW)  # would be a false replay if joined


def test_replay_cache_forgets_entries_after_their_forget_time():
    # Eviction is driven by the monotonic clock, not the wall-clock `now` argument (CLK2), so
    # this test advances a fake monotonic clock in step with the simulated passage of time.
    clock = _FakeMonotonic()
    cache = ReplayCache(monotonic_clock=clock)
    assert cache.check_and_add(("worker", "n-1"), NOW + 10, NOW)
    # Not forgotten yet: a replay before the forget time is still caught.
    clock.advance(5)
    assert not cache.check_and_add(("worker", "n-1"), NOW + 10, NOW + 5)
    # Once its forget time has passed for real, memory for it is reclaimed: the SAME pair
    # looks new again (by then the proof that first used this nonce would itself be long
    # expired, so there is nothing left to protect, and the set does not grow without bound).
    clock.advance(6)
    assert cache.check_and_add(("worker", "n-1"), NOW + 200, NOW + 11)
    assert len(cache.seen) == 1


# ---------------------------------------------------------------- I-JSON args (RFC 7493) -------
# NaN and Infinity cannot appear in a standard JSON vector file, so these are direct tests of
# args_digest; the equivalent out-of-range-integer cases also have vectors
# (args_integer_beyond_safe_range, args_float_beyond_safe_range).

def test_args_digest_rejects_nan():
    with pytest.raises(ValueError):
        args_digest({"x": float("nan")})


def test_args_digest_rejects_infinity():
    with pytest.raises(ValueError):
        args_digest({"x": float("inf")})
    with pytest.raises(ValueError):
        args_digest({"x": float("-inf")})


def test_args_digest_rejects_integer_valued_float_beyond_safe_range():
    with pytest.raises(ValueError):
        args_digest({"x": float(2**60)})  # rfc8785 alone would silently round this, not raise


def test_args_digest_accepts_ordinary_values():
    args_digest({"a": 1, "b": 1.5, "c": [1, 2, 3], "d": {"e": "f"}, "g": 2**53 - 1, "h": -(2**53 - 1)})


class _NotJSON:
    """A plain object `rfc8785` has never heard of -- stands in for 'anything else a caller
    could hand us', not a specific attack."""


@pytest.mark.parametrize("bad_args", [
    {"x": {1, 2, 3}},            # a set
    {"x": b"hello"},             # raw bytes
    {"x": float("nan")},         # NaN
    {"x": float("inf")},         # Infinity
    {"x": 2**60},                # a plain int beyond 2**53 - 1
    {"x": _NotJSON()},           # a custom object
    {1: "a"},                    # non-string key
], ids=["set", "bytes", "nan", "infinity", "big_int", "custom_object", "nonstring_keys"])
def test_verify_invocation_refuses_non_json_safe_args_cleanly(w, bad_args):
    """V1's residual args-type gap (docs/dfmea.md): `args_digest` hands the live, caller-supplied
    `args` to `rfc8785.dumps`, which raises `rfc8785._impl.CanonicalizationError` -- a `ValueError`
    subclass -- for anything it cannot serialise. `verify_invocation` only catches `ValueError`
    around that call, so this pins down, as a test rather than an unasserted fact about a
    dependency's exception hierarchy, that every one of these still produces a clean `malformed`
    refusal and not a crash of some other kind. The proof is signed over ordinary args ({"id": 7});
    `args_digest(bad_args)` raises before the tool/args comparison is ever reached, so the proof's
    own validity does not matter here -- this is purely about what verify_invocation does with
    attacker- or bug-supplied `args` at its own boundary."""
    chain = [w["l0"], w["l1"]]
    proof = issue_proof(w["worker"], caller="worker", audience=AUD, tool="read_issue",
                        args={"id": 7}, chain=chain, now=NOW)
    with pytest.raises(VerificationError) as e:
        verify_invocation(chain, proof, tool="read_issue", args=bad_args,
                          audience=AUD, trust_anchors=w["anchors"], now=NOW)
    assert code(e) is ErrorCode.MALFORMED
