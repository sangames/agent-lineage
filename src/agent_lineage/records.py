"""Issuing signed Delegation Records and Invocation Proofs (JWS compact, EdDSA).

Delegation Record claims:
  iss    delegator id        sub  delegate id        cnf  delegate public key (b64u)
  scope  list of tool names  iat/exp  seconds        prev  sha256 of previous record (b64u), absent on L0
  max_depth  optional int >= 1: most records allowed in the whole chain; can only shrink
  typ header = "al-delegation+jwt"

Invocation Proof claims:
  iss  caller id   tool  name   args  sha256 of canonical args   chain  sha256 of the last record
  nonce  unique string   aud  id of the server this proof is for   iat/exp  seconds
  ath  optional: sha256 of the access token the call travels with (b64u), as in DPoP (RFC 9449)
  typ header = "al-proof+jwt"
"""
from __future__ import annotations

import hashlib
import time
import uuid
from typing import Optional, Sequence, Union

import jwt
import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .keys import b64u, public_b64

DELEGATION_TYP = "al-delegation+jwt"
PROOF_TYP = "al-proof+jwt"

# The most an integer-valued number may hold without losing precision once it has gone through
# a JSON round trip as a double: this is I-JSON's (RFC 7493) "safe integer" rule. rfc8785 itself
# already refuses a plain Python `int` beyond this, and refuses NaN and Infinity outright, but it
# silently ROUNDS a `float` that is integer-valued beyond this range instead of refusing it (for
# example float(2**60) re-serializes as 1152921504606847000, not the true value) — floats this
# large can arrive over the wire as ordinary JSON numbers like 1e20, so we check every number
# ourselves, first, rather than rely on the library to catch every case.
MAX_SAFE_INT = 2**53 - 1


def digest(data: Union[str, bytes]) -> str:
    """sha256, b64u-encoded. `prev`/`chain` hash token text; the gRPC binding also uses this,
    unchanged, to hash the raw bytes of a request exactly as it arrived on the wire."""
    raw = data.encode() if isinstance(data, str) else data
    return b64u(hashlib.sha256(raw).digest())


def _reject_unsafe_numbers(value, where: str = "args") -> None:
    """Walk a JSON-like structure and raise ValueError on anything I-JSON forbids: NaN, Infinity,
    or a number (int or float) that is integer-valued with abs(x) > MAX_SAFE_INT. Booleans are
    skipped (Python's `bool` is an `int` subclass, but True/False are never "numbers" here)."""
    # isinstance, not type(): the canonicaliser also accepts tuples and subclasses, and its own
    # error text would repeat the number.
    if isinstance(value, bool):
        return
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):  # NaN != NaN
            raise ValueError(f"{where}: not a finite number")
        if value == int(value) and abs(value) > MAX_SAFE_INT:
            raise ValueError(f"{where}: integer beyond 2**53 - 1")
    elif isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise ValueError(f"{where}: integer beyond 2**53 - 1")
    elif isinstance(value, dict):
        for k, v in value.items():
            _reject_unsafe_numbers(v, f"{where}.{k}")
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            _reject_unsafe_numbers(v, f"{where}[{i}]")


def args_digest(args: dict) -> str:
    """The digest a proof binds to: RFC 8785 JSON Canonicalization Scheme (JCS), via the
    `rfc8785` library (no hand-rolled canonicaliser). `args` must be I-JSON (RFC 7493): no NaN,
    no Infinity, no integer-valued number beyond 2**53 - 1, checked by us before canonicalising,
    so the same rule applies whatever JCS implementation another language uses. This is a FORMAT
    CHANGE from the plain `json.dumps(sort_keys=True)` digest used before v0.2: a proof signed
    under the old recipe does not verify under this one. See vectors/README.md."""
    if type(args) is not dict:
        raise ValueError("args must be a JSON object")
    try:
        _reject_unsafe_numbers(args)
        canon = rfc8785.dumps(args)
    except RecursionError:
        raise ValueError("args: nested too deeply")
    return b64u(hashlib.sha256(canon).digest())


def issue_delegation(
    signer: Ed25519PrivateKey,
    *,
    issuer: str,
    delegate: str,
    delegate_key: Ed25519PrivateKey,
    scope: Sequence[str],
    ttl: int = 3600,
    prev: Optional[str] = None,
    max_depth: Optional[int] = None,
    now: Optional[int] = None,
) -> str:
    now = int(time.time()) if now is None else now
    claims = {
        "iss": issuer,
        "sub": delegate,
        "cnf": public_b64(delegate_key),
        "scope": sorted(scope),
        "iat": now,
        "exp": now + ttl,
    }
    if prev is not None:
        claims["prev"] = digest(prev)
    if max_depth is not None:
        claims["max_depth"] = max_depth
    return jwt.encode(claims, signer, algorithm="EdDSA", headers={"typ": DELEGATION_TYP})


def issue_proof(
    signer: Ed25519PrivateKey,
    *,
    caller: str,
    audience: str,
    tool: str,
    args: Optional[dict] = None,
    chain: Sequence[str],
    ttl: int = 60,
    nonce: Optional[str] = None,
    access_token: Optional[str] = None,
    now: Optional[int] = None,
    precomputed_args_digest: Optional[str] = None,
) -> str:
    """`precomputed_args_digest`, if given, is used in place of the usual RFC 8785 JCS digest
    of `args` -- for a binding like gRPC's, where the call's arguments are not JSON at all, so
    `args` is ignored and the caller supplies `digest(raw_request_bytes)` directly instead."""
    now = int(time.time()) if now is None else now
    claims = {
        "iss": caller,
        "aud": audience,
        "tool": tool,
        "args": precomputed_args_digest if precomputed_args_digest is not None else args_digest(args),
        "chain": digest(chain[-1]),
        "nonce": nonce or uuid.uuid4().hex,
        "iat": now,
        "exp": now + ttl,
    }
    if access_token is not None:
        claims["ath"] = digest(access_token)  # same recipe as DPoP: b64u(sha256(token))
    return jwt.encode(claims, signer, algorithm="EdDSA", headers={"typ": PROOF_TYP})
