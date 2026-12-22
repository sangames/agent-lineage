"""Unit tests for the classic JWT attacks (the JSON vectors are the portable version of these)."""
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from agent_lineage import ErrorCode, VerificationError, verify_invocation
from agent_lineage import verify as verify_module
from agent_lineage.keys import b64u, generate, public_b64, public_from_b64
from test_fuzz import ANCHORS, AUD, ARGS, CHAIN, NOW, PROOF, USER, WORKER, assemble, forge, hdr, refused_with, run

P = 2**255 - 19


def as_b64(raw: bytes) -> str:
    return b64u(raw)


# ---- weak keys: refused by libsodium's crypto_core_ed25519_is_valid_point (via PyNaCl) -----------
# These are TEST INPUTS (libsodium's own list of small-order encodings, from
# src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c, 1.0.18). Our code holds no such list.
SMALL_ORDER = [bytes.fromhex(h) for h in (
    "00" * 32, "01" + "00" * 31,
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "ec" + "ff" * 30 + "7f", "ed" + "ff" * 30 + "7f", "ee" + "ff" * 30 + "7f")]

# A "mixed-order" key: a real point with a torsion component. Not small order, canonical, but
# libsodium refuses it (stricter than RFC 8032). Source: ed25519-speccheck, cases.json entry 3
# (https://github.com/novifinancial/ed25519-speccheck, licence Apache-2.0: reuse allowed with attribution).
MIXED_ORDER = bytes.fromhex("cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d")


@pytest.mark.parametrize("raw", SMALL_ORDER, ids=lambda r: r[:4].hex() + "...")
@pytest.mark.parametrize("sign_bit", [0x00, 0x80], ids=["sign0", "sign1"])
def test_small_order_keys_are_refused_with_either_sign_bit(raw, sign_bit):
    weak = raw[:31] + bytes([raw[31] | sign_bit])
    with pytest.raises(ValueError):
        public_from_b64(as_b64(weak))


def test_a_mixed_order_key_is_refused():
    with pytest.raises(ValueError):
        public_from_b64(as_b64(MIXED_ORDER))


def test_many_ordinary_keys_are_all_accepted():
    """is_valid_point is stricter than RFC 8032, so make sure honest keys are never caught."""
    for _ in range(300):
        assert public_from_b64(public_b64(generate())) is not None


@settings(max_examples=2000, deadline=None, derandomize=True, database=None)
@given(st.binary(min_size=32, max_size=32))
def test_any_32_bytes_either_work_or_raise_value_error(raw):
    """No input may raise anything but ValueError (a TypeError here would escape as a crash)."""
    try:
        public_from_b64(as_b64(raw))
    except ValueError:
        pass


@pytest.mark.parametrize("extra", [2, 3, 18])
def test_a_y_value_not_below_p_is_refused(extra):
    non_canonical = (P + extra).to_bytes(32, "little")  # y = p + extra, still fits in 255 bits
    with pytest.raises(ValueError):
        public_from_b64(as_b64(non_canonical))


def test_ordinary_keys_still_work():
    for who in (USER, WORKER):
        assert public_from_b64(public_b64(who)) is not None


@pytest.mark.parametrize("anchor", ["not base64url!", "", 5, None, as_b64(b"\x00" * 32), as_b64(b"\x01" * 31)])
def test_a_bad_trust_anchor_is_malformed(anchor):
    with pytest.raises(VerificationError) as e:
        verify_invocation(CHAIN, PROOF, tool="read_issue", args=ARGS, audience=AUD,
                          trust_anchors={"user": anchor}, now=NOW)
    assert e.value.code is ErrorCode.MALFORMED


# ---- repeated keys -------------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    '{"a":1,"a":2}', '{"a":{"x":1,"x":2}}', '{"a":[{"x":1,"x":1}]}',
    '{"scope":["a"],"sc\\u006fpe":["b"]}',  # the same key spelled with an escape
])
def test_repeated_keys_are_refused_at_any_depth(text):
    from agent_lineage.verify import _parse_strict
    token = f"{b64u(b'{}')}.{b64u(text.encode())}.{b64u(b'x' * 64)}"
    with pytest.raises(VerificationError) as e:
        _parse_strict(token)
    assert e.value.code is ErrorCode.MALFORMED


# ---- size limits: the numbers, and "longer than" (not "at least") -----------------------------------

def test_the_limits_are_8kb_and_64kb():
    assert verify_module.MAX_TOKEN_CHARS == 8 * 1024
    assert verify_module.MAX_CHAIN_CHARS == 64 * 1024


def test_a_token_exactly_at_the_limit_is_fine_and_one_more_is_not(monkeypatch):
    longest = max(len(t) for t in CHAIN + [PROOF])
    monkeypatch.setattr(verify_module, "MAX_TOKEN_CHARS", longest)
    assert run(CHAIN, PROOF).caller == "worker"
    monkeypatch.setattr(verify_module, "MAX_TOKEN_CHARS", longest - 1)
    assert refused_with(CHAIN, PROOF) is ErrorCode.MALFORMED


def test_a_chain_exactly_at_the_limit_is_fine_and_one_more_is_not(monkeypatch):
    total = sum(len(t) for t in CHAIN)
    monkeypatch.setattr(verify_module, "MAX_CHAIN_CHARS", total)
    assert run(CHAIN, PROOF).caller == "worker"
    monkeypatch.setattr(verify_module, "MAX_CHAIN_CHARS", total - 1)
    assert refused_with(CHAIN, PROOF) is ErrorCode.MALFORMED


# ---- a signature with S >= L ---------------------------------------------------------------------

def test_a_signature_with_s_plus_l_is_refused():
    """The same maths with S replaced by S + L. If a library upgrade ever starts accepting this,
    this test (and the vector signature_s_not_reduced) fails."""
    import base64
    L = 2**252 + 27742317777372353535851937790883648493
    head, payload, sig = PROOF.split(".")
    raw = base64.urlsafe_b64decode(sig + "==")
    spelled = raw[:32] + (int.from_bytes(raw[32:], "little") + L).to_bytes(32, "little")
    assert refused_with(CHAIN, f"{head}.{payload}.{b64u(spelled)}") is ErrorCode.BAD_SIGNATURE


# ---- algorithm confusion: HS256 with the public key as the secret --------------------------------

def test_hs256_signed_with_the_public_key_is_refused():
    import base64, hashlib, hmac, json
    secret = base64.urlsafe_b64decode(public_b64(WORKER) + "=")
    claims = json.loads(base64.urlsafe_b64decode(PROOF.split(".")[1] + "=="))
    enc = lambda x: b64u(json.dumps(x, separators=(",", ":")).encode())
    si = f"{enc({'alg': 'HS256', 'typ': 'al-proof+jwt'})}.{enc(claims)}"
    token = si + "." + b64u(hmac.new(secret, si.encode(), hashlib.sha256).digest())
    assert refused_with(CHAIN, token) is ErrorCode.MALFORMED
