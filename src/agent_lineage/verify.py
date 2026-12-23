"""Reference verifier. Fails closed: the first problem raises VerificationError."""
from __future__ import annotations

import json
import logging
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .anchors import parse_anchor
from .errors import ErrorCode, VerificationError
from .keys import b64u_decode_strict, public_from_b64  # noqa: F401 (public_from_b64 used below)
from .records import DELEGATION_TYP, PROOF_TYP, args_digest, digest

AUDIT = logging.getLogger("agent_lineage.audit")  # accepted calls, and identity_check failures

SKEW = 5  # seconds of clock skew tolerated
MAX_TOKEN_CHARS = 8 * 1024    # one token (a link or the proof), counted in characters of its text
MAX_CHAIN_CHARS = 64 * 1024   # all the links of a chain together (the proof is not counted)
MAX_PROOF_LIFETIME = 300      # seconds; a proof's exp - iat beyond this is malformed

# Our own identifiers (iss, sub, aud): ASCII letters, digits, dot, underscore, colon and dash,
# 1-128 characters. "/" is left out here on purpose: these name US and OUR servers, never an
# MCP tool, so there is no outside convention to match, and leaving "/" out keeps an id from
# ever looking like a path.
_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
# A tool name (the `tool` claim, and every `scope` entry): the same characters plus "/", which
# real tool names use for namespacing. Two official sources disagree on the exact set:
#   - the current spec (modelcontextprotocol.io/specification/2026-07-28/server/tools) SHOULDs
#     1-128 characters and only A-Z a-z 0-9 _ - . (no "/");
#   - SEP-986 ("Specify Format for Tool Names", Final; the historical proposal this grew from)
#     SHOULDs 1-64 characters and explicitly allows "/", e.g. "user-profile/update".
# We take the union (allow "/") and the newer, longer limit, so a real slash-namespaced tool
# name is not refused. "/" is matched exactly like any other character here: never a path
# separator, a wildcard boundary or anything else special to us (see vectors/README.md, and the
# `scope_slash_*` vectors). Note this also means the literal tool name "*" can never appear in a
# `scope` entry or a `tool` claim: see `star_scope_is_not_a_wildcard`.
_TOOL_ID_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")


@dataclass
class ReplayCache:
    """Seen (signer, nonce) pairs. Each is remembered only until its OWN proof's `exp` (plus the
    clock skew we already tolerate) has passed: the verifier refuses an expired proof on its own,
    so once that window has closed the pair can never be replayed again, and forgetting it keeps
    memory bounded under a steady stream of short-lived proofs (without eviction the set would
    grow forever).

    The key is a (signer, nonce) TUPLE, never a joined string: joining with a separator such as
    ":" would let signer "a:b", nonce "c" collide with signer "a", nonce "b:c".

    Eviction is driven by a MONOTONIC clock, never by the wall-clock `now` the caller passes in.
    At insertion we record how much longer this entry has left (`forget_after - now`) and the
    monotonic reading at that moment; an entry is forgotten only once that much real time has
    actually elapsed. A wall clock that jumps forward and then back (NTP correction, a VM
    pause/resume, or a deliberate attack) can therefore no longer evict an entry early and let
    the same proof be replayed once the clock steps back into its still-valid window (DFMEA row
    CLK2, docs/dfmea.md): the forward jump alone never advances the monotonic clock, so nothing
    is evicted on the strength of it. `monotonic_clock` defaults to `time.monotonic` and is the
    one new, optional, keyword-only constructor field this fix adds -- every existing call to
    `ReplayCache()` or `check_and_add(key, forget_after, now)` is unchanged; a test overrides
    `monotonic_clock` to simulate real time passing without an actual `sleep`.

    The check and the add are one atomic step under `_lock`: without it, two concurrent calls
    with the same key can both observe "not seen" before either records it, so both would be
    told "not a replay" (see tests/test_replay_race.py). A lock only protects one process; a
    replay cache shared across server replicas is a separate problem (docs/ROADMAP.md)."""
    seen: Dict[Tuple[str, str], int] = field(default_factory=dict)  # key -> forget-after (wall-clock seconds); kept for introspection, no longer drives eviction
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)
    monotonic_clock: Callable[[], float] = field(default=time.monotonic, repr=False, compare=False)
    _deadlines: Dict[Tuple[str, str], float] = field(default_factory=dict, repr=False, compare=False)  # key -> monotonic deadline

    def check_and_add(self, key: Tuple[str, str], forget_after: int, now: int) -> bool:
        with self._lock:
            elapsed_clock = self.monotonic_clock()
            expired = [k for k, deadline in self._deadlines.items() if elapsed_clock >= deadline]
            for k in expired:
                del self._deadlines[k]
                del self.seen[k]
            seen = key in self.seen
            self._between_check_and_add()  # no-op; a test may patch this in to force a race
            if seen:
                return False
            self.seen[key] = forget_after
            self._deadlines[key] = elapsed_clock + (forget_after - now)
            return True

    def _between_check_and_add(self) -> None:
        """Does nothing in production. tests/test_replay_race.py patches this in to force a
        deterministic rendezvous between the membership check and recording the key, instead
        of hoping for unlucky OS thread scheduling."""


@dataclass
class Verified:
    """What an accepted call returns, enough to answer "who allowed this?" later."""
    root: str        # the trust anchor the chain starts from
    chain: list      # every id from the root to the caller: [root, sub of link 0, sub of link 1, ...]
    caller: str      # the last agent, who signed the proof
    tool: str
    audience: str    # the server the proof was made for
    nonce: str       # the proof's one-time number
    time: int        # the clock the verifier used (seconds)

    def audit_record(self) -> dict:
        """A plain dict for an audit log. It holds no arguments and no tokens, on purpose."""
        return {"event": "accepted", "root": self.root, "chain": list(self.chain),
                "caller": self.caller, "tool": self.tool, "aud": self.audience,
                "nonce": self.nonce, "time": self.time}


# What every claim must look like, one table per token type. A claim is (name, kind, required).
# kinds: "str" a string, "nonempty" a non-empty string, "int" a real integer (`type(x) is int`,
# because in Python True is an int), "strlist" a list of strings (a bare string would turn
# "is this tool allowed?" into a substring test). Claims we do not know are ignored.
_DELEGATION_CLAIMS = (
    ("iss", "agentid", True), ("sub", "agentid", True), ("cnf", "str", True),
    ("scope", "toolidlist", True), ("iat", "int", True), ("exp", "int", True),
    ("prev", "str", False), ("max_depth", "int", False), ("nbf", "int", False),
)
_PROOF_CLAIMS = (
    ("iss", "agentid", True), ("aud", "agentid", True), ("tool", "toolid", True),
    ("args", "str", True), ("chain", "str", True), ("nonce", "nonempty", True),
    ("iat", "int", True), ("exp", "int", True), ("ath", "str", False), ("nbf", "int", False),
)
# The header may hold only these. Anything else (crit, jwk, jku, x5u, kid, ...) can change how
# a key is chosen or how the token is read, so it is refused.
_HEADER_FIELDS = frozenset({"alg", "typ"})


def safe_audit_write(logger: logging.Logger, level: int, record: dict) -> None:
    """Write one audit record as JSON. If building or writing it fails for ANY reason (a
    record field that turns out not to be JSON-serializable, a broken handler, a full disk)
    fall back to a minimal record carrying only the two fields we already know are plain,
    safe strings -- `event` and `error` -- and never let an audit-logging failure propagate
    into the caller, crash the call, or change the verification result. If even the fallback
    fails, give up silently: the call must still proceed either way."""
    try:
        logger.log(level, "%s", json.dumps(record, sort_keys=True), extra={"audit": record})
    except Exception:
        fallback = {"event": record.get("event"), "error": record.get("error")}
        try:
            logger.log(level, "%s", json.dumps(fallback, sort_keys=True), extra={"audit": fallback})
        except Exception:
            pass


def _kind_ok(kind: str, value) -> bool:
    if kind == "str":
        return type(value) is str
    if kind == "nonempty":
        return type(value) is str and value != ""
    if kind == "int":
        return type(value) is int
    if kind == "agentid":
        return type(value) is str and bool(_AGENT_ID_RE.match(value))
    if kind == "toolid":
        return type(value) is str and bool(_TOOL_ID_RE.match(value))
    if kind == "toolidlist":
        return type(value) is list and all(type(t) is str and _TOOL_ID_RE.match(t) for t in value)
    raise AssertionError(f"unknown claim kind {kind!r}")  # a bug in this file, not a bad token


def _check_claims(claims: dict, schema, where: str) -> None:
    """The one place that checks claim types. The first mismatch is `malformed`."""
    for name, kind, required in schema:
        if name not in claims:
            if required:
                raise VerificationError(ErrorCode.MALFORMED, f"{where}: missing {name}")
        elif not _kind_ok(kind, claims[name]):
            raise VerificationError(ErrorCode.MALFORMED, f"{where}: {name} has the wrong type")


def _object_without_duplicates(pairs):
    """json.loads keeps the LAST of two equal keys, and other parsers keep the first, so a token
    with `scope` twice could mean two different things to two systems. Refuse it. (Python
    decodes escapes before this runs, so "scope" and "sc\\u006fpe" count as the same key.)"""
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError(f"duplicate key {name!r}")
        result[name] = value
    return result


def _parse_strict(token) -> tuple:
    """Split a compact JWS into (header, claims) WITHOUT checking the signature.

    Every segment must be canonical unpadded base64url. We hash token text (`prev`, `chain`), so
    two spellings of the same bytes must not both be valid: with a lenient decoder the last
    character of a segment can often change without changing the decoded bytes."""
    if type(token) is not str:
        raise VerificationError(ErrorCode.MALFORMED, "token must be a string")
    if len(token) > MAX_TOKEN_CHARS:
        raise VerificationError(ErrorCode.MALFORMED, f"token longer than {MAX_TOKEN_CHARS} characters")
    parts = token.split(".")
    if len(parts) != 3:
        raise VerificationError(ErrorCode.MALFORMED, "not a compact JWS")
    try:
        header_raw, claims_raw, _signature = [b64u_decode_strict(part) for part in parts]
    except ValueError:
        raise VerificationError(ErrorCode.MALFORMED, "segment is not canonical base64url")
    try:
        header = json.loads(header_raw.decode("utf-8"), object_pairs_hook=_object_without_duplicates)
        claims = json.loads(claims_raw.decode("utf-8"), object_pairs_hook=_object_without_duplicates)
    except (ValueError, RecursionError):
        raise VerificationError(ErrorCode.MALFORMED, "header or payload is not JSON, or repeats a key")
    if type(header) is not dict or type(claims) is not dict:
        raise VerificationError(ErrorCode.MALFORMED, "header and payload must be JSON objects")
    extra = sorted(set(header) - _HEADER_FIELDS)
    if extra:
        raise VerificationError(ErrorCode.MALFORMED, f"header field not allowed: {extra[0]}")
    return header, claims


def _decode(token: str, key: Ed25519PublicKey, typ: str) -> dict:
    header, _ = _parse_strict(token)
    if header.get("alg") != "EdDSA" or header.get("typ") != typ:
        raise VerificationError(ErrorCode.MALFORMED, "wrong alg or typ")
    try:
        return jwt.decode(
            token, key, algorithms=["EdDSA"],
            # We do the time and audience checks ourselves, with our own error codes.
            options={"verify_exp": False, "verify_iat": False, "verify_nbf": False,
                     "verify_aud": False, "require": []},
        )
    except jwt.InvalidSignatureError:
        raise VerificationError(ErrorCode.BAD_SIGNATURE)
    except jwt.PyJWTError as exc:
        raise VerificationError(ErrorCode.MALFORMED, str(exc))


def _cnf_key(claims: dict, where: str) -> Ed25519PublicKey:
    """The key a link hands to its delegate: strict base64url, 32 bytes, and a key that libsodium
    accepts (so not invalid, small-order, non-canonical or mixed-order)."""
    try:
        return public_from_b64(claims["cnf"])
    except ValueError:
        raise VerificationError(
            ErrorCode.MALFORMED, f"{where}: cnf is not a usable Ed25519 public key")


def _decode_root(token: str, live: list, expired: list) -> dict:
    """Open the root link with any trusted key of its anchor. A root signed by a key that has
    passed its `not_after` is `unknown_root` (the key is no longer trusted); otherwise a wrong
    signature is `bad_signature`."""
    last = None
    for key in live:
        try:
            return _decode(token, key, DELEGATION_TYP)
        except VerificationError as err:
            if err.code is not ErrorCode.BAD_SIGNATURE:
                raise
            last = err
    for key in expired:  # used ONLY to choose the error code, never to accept
        try:
            _decode(token, key, DELEGATION_TYP)
        except VerificationError as err:
            if err.code is not ErrorCode.BAD_SIGNATURE:
                raise
        else:
            raise VerificationError(ErrorCode.UNKNOWN_ROOT, "root signed by an expired anchor key")
    if last is None:
        raise VerificationError(ErrorCode.UNKNOWN_ROOT, "every key of this trust anchor has expired")
    raise last


def _identity_ok(check: Callable[[str, str], bool], sub: str, cnf: str, where: str) -> None:
    """Ask the identity_check hook. Fails closed: only exactly True passes; a hook that raises is
    logged (with its traceback) and counts as a refusal."""
    try:
        allowed = check(sub, cnf)
    except Exception:
        AUDIT.exception("identity_check raised for %r (%s); refusing", sub, where)
        raise VerificationError(ErrorCode.WRONG_SIGNER, f"{where}: identity_check raised")
    if allowed is not True:
        raise VerificationError(ErrorCode.WRONG_SIGNER, f"{where}: identity not allowed")


def _time_ok(claims: dict, now: int) -> None:
    if claims["iat"] > now + SKEW:
        raise VerificationError(ErrorCode.NOT_YET_VALID)
    nbf = claims.get("nbf")
    if nbf is not None and nbf > now + SKEW:
        raise VerificationError(ErrorCode.NOT_YET_VALID)
    # Never valid at any moment. After the two checks above, so their answer does not change.
    if claims["exp"] <= claims["iat"] or (nbf is not None and claims["exp"] <= nbf):
        raise VerificationError(ErrorCode.MALFORMED, "exp is not later than iat or nbf")
    if claims["exp"] <= now:
        raise VerificationError(ErrorCode.EXPIRED)


def verify_invocation(
    chain: Sequence[str],
    proof: str,
    *,
    tool: str,
    args: Optional[dict] = None,
    trust_anchors: Mapping[str, Any],
    audience: str,
    identity_check: Optional[Callable[[str, str], bool]] = None,
    access_token: Optional[str] = None,
    require_token_binding: bool = False,
    replay: Optional[ReplayCache] = None,
    max_depth: int = 5,
    now: Optional[int] = None,
    precomputed_args_digest: Optional[str] = None,
) -> Verified:
    now = int(time.time()) if now is None else now
    if not isinstance(chain, (list, tuple)):  # a direct caller may pass anything
        raise VerificationError(ErrorCode.MALFORMED, "chain must be a list of tokens")
    if not chain:
        raise VerificationError(ErrorCode.MALFORMED, "empty chain")
    if len(chain) > max_depth:
        raise VerificationError(ErrorCode.DEPTH_EXCEEDED)
    # Size limits first, before any parsing or signature work.
    if sum(len(t) for t in chain if type(t) is str) > MAX_CHAIN_CHARS:
        raise VerificationError(ErrorCode.MALFORMED, f"chain longer than {MAX_CHAIN_CHARS} characters")
    if type(proof) is str and len(proof) > MAX_TOKEN_CHARS:
        raise VerificationError(ErrorCode.MALFORMED, f"proof longer than {MAX_TOKEN_CHARS} characters")

    # 1. Root link: signed by a trust anchor.
    _, root_claims = _parse_strict(chain[0])
    root_id = root_claims.get("iss")
    if type(root_id) is not str:  # must be checked before it is used as a lookup key
        raise VerificationError(ErrorCode.MALFORMED, "root iss must be a string")
    if root_id not in trust_anchors:
        raise VerificationError(ErrorCode.UNKNOWN_ROOT, str(root_id))
    try:  # checked here too, so a verifier that is not given pre-loaded anchors is still safe
        anchor = parse_anchor(trust_anchors[root_id])
    except ValueError as exc:
        raise VerificationError(ErrorCode.MALFORMED, f"trust anchor {root_id!r} is not usable: {exc}")
    live = [k.key for k in anchor.keys if k.live(now)]
    expired = [k.key for k in anchor.keys if not k.live(now)]
    signer_key = None  # set after the root link; the root may be signed by any live anchor key
    signer_id = root_id

    subjects = [root_id]
    parent: Optional[dict] = None
    prev_token: Optional[str] = None
    for i, token in enumerate(chain):
        if i == 0:
            claims = _decode_root(token, live, expired)
        else:
            try:
                claims = _decode(token, signer_key, DELEGATION_TYP)
            except VerificationError as err:
                if err.code is ErrorCode.BAD_SIGNATURE:
                    raise VerificationError(ErrorCode.WRONG_SIGNER, f"link {i}")
                raise
        _check_claims(claims, _DELEGATION_CLAIMS, f"link {i}")
        _time_ok(claims, now)
        scope = claims["scope"]
        next_key = _cnf_key(claims, f"link {i}")
        limit = claims.get("max_depth")
        if limit is not None and limit < 1:
            raise VerificationError(ErrorCode.MALFORMED, f"link {i} max_depth must be >= 1")
        if claims["iss"] != signer_id:
            raise VerificationError(ErrorCode.BROKEN_LINK, f"link {i} issuer mismatch")
        if claims["sub"] in subjects:
            raise VerificationError(ErrorCode.BROKEN_LINK, f"link {i} agent appears twice")
        if i == 0:
            if "prev" in claims:
                raise VerificationError(ErrorCode.BROKEN_LINK, "root has prev")
            # Like X.509 name constraints: the anchor caps what its root link may grant.
            if anchor.max_scope is not None and not set(scope) <= anchor.max_scope:
                raise VerificationError(ErrorCode.SCOPE_WIDENED, "root scope is beyond the anchor's max_scope")
        else:
            if claims.get("prev") != digest(prev_token):
                raise VerificationError(ErrorCode.BROKEN_LINK, f"link {i} prev hash")
            if not set(scope) <= set(parent["scope"]):
                raise VerificationError(ErrorCode.SCOPE_WIDENED, f"link {i}")
            if claims["exp"] > parent["exp"]:
                raise VerificationError(ErrorCode.EXPIRY_WIDENED, f"link {i}")
            # max_depth can only shrink. Leaving it out counts as unlimited, so it is a raise.
            if "max_depth" in parent and (limit is None or limit > parent["max_depth"]):
                raise VerificationError(ErrorCode.SCOPE_WIDENED, f"link {i} max_depth")
        if limit is not None and len(chain) > limit:
            raise VerificationError(ErrorCode.DEPTH_EXCEEDED, f"link {i} max_depth {limit}")
        if identity_check is not None:  # last, so it only sees links that passed every other rule
            _identity_ok(identity_check, claims["sub"], claims["cnf"], f"link {i}")
        parent, prev_token = claims, token
        signer_id = claims["sub"]
        subjects.append(signer_id)
        signer_key = next_key

    # 2. Invocation proof: signed by the last delegate, bound to this chain and call.
    p = _decode(proof, signer_key, PROOF_TYP)
    _check_claims(p, _PROOF_CLAIMS, "proof")
    if p["exp"] - p["iat"] > MAX_PROOF_LIFETIME:
        raise VerificationError(ErrorCode.MALFORMED, f"proof lifetime exceeds {MAX_PROOF_LIFETIME} seconds")
    _time_ok(p, now)
    if p["iss"] != signer_id:
        raise VerificationError(ErrorCode.WRONG_SIGNER, "proof issuer")
    if p["aud"] != audience:
        raise VerificationError(ErrorCode.WRONG_AUDIENCE, f"proof is for {p['aud']!r}")
    if p["chain"] != digest(chain[-1]):
        raise VerificationError(ErrorCode.PROOF_NOT_BOUND, "chain digest")
    if precomputed_args_digest is not None:
        computed_args_digest = precomputed_args_digest
    else:
        try:
            computed_args_digest = args_digest(args)
        except ValueError as exc:
            raise VerificationError(ErrorCode.MALFORMED, f"args: {exc}")
    if p["tool"] != tool or p["args"] != computed_args_digest:
        raise VerificationError(ErrorCode.PROOF_NOT_BOUND, "tool or args")
    # Optional token binding (like DPoP's `ath`): tie this proof to one access token.
    if require_token_binding and access_token is None:
        raise VerificationError(ErrorCode.PROOF_NOT_BOUND, "token binding required, no access token")
    if access_token is not None:
        if "ath" not in p:
            raise VerificationError(ErrorCode.PROOF_NOT_BOUND, "ath missing")
        if p["ath"] != digest(access_token):
            raise VerificationError(ErrorCode.PROOF_NOT_BOUND, "ath does not match the access token")
    if tool not in parent["scope"]:
        raise VerificationError(ErrorCode.TOOL_NOT_IN_SCOPE, tool)
    if replay is not None and not replay.check_and_add((signer_id, p["nonce"]), p["exp"] + SKEW, now):
        raise VerificationError(ErrorCode.REPLAYED)
    return Verified(root=root_id, chain=subjects, caller=signer_id, tool=tool,
                    audience=p["aud"], nonce=p["nonce"], time=now)
