"""gRPC binding: carry a Delegation Record chain and an Invocation Proof in call metadata.

Client side:  metadata = provenance_metadata(chain, proof)
              stub.SomeMethod(request, metadata=metadata)

Server side:  interceptor = ProvenanceInterceptor(trust_anchors={"user": "<b64 public key>"},
                                                   audience="my-server")
              server = grpc.server(pool, interceptors=[interceptor],
                                    options=RECOMMENDED_SERVER_OPTIONS)

The interceptor verifies before the handler runs and fails closed (`context.abort`); the real
handler never runs on a refused call. This is the same verifier and the same 14 error codes as
everywhere else in this project -- no new crypto, no new verification logic. All this file does
is extract the tokens from metadata, bind them to the request's exact wire bytes, and map error
codes to gRPC statuses.

Args binding (a deliberate departure from the MCP binding): protobuf is not JSON, so RFC 8785
JCS does not apply. The proof's `args` digest is bound to the exact serialized request bytes as
they arrive on the wire, after gRPC's own decompression and before any protobuf parsing --
`records.digest(raw_bytes)`, the same sha256+base64url primitive used everywhere else, just
given bytes instead of token text. See docs/decisions/0001-grpc-raw-bytes-args-digest.md.

Streaming calls (client-streaming, server-streaming, bidi) are refused with UNIMPLEMENTED in
v0.1. No verification is attempted, so no audit record is written either.
See docs/decisions/0003-grpc-error-mapping-and-streaming-scope.md.
"""
from __future__ import annotations

import json
import logging
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .anchors import load_trust_anchors
from .errors import ErrorCode, VerificationError
from .records import digest
from .verify import (ReplayCache, _object_without_duplicates, safe_audit_write,
                     verify_invocation)

try:
    import grpc
except ImportError as exc:  # pragma: no cover - exercised only without the extra installed
    raise ImportError(
        "the gRPC binding needs the 'grpc' extra: pip install 'agent-lineage[grpc]'"
    ) from exc

METADATA_KEY = "agent-lineage-provenance-bin"
AUDIT = logging.getLogger("agent_lineage.audit")  # one record per call our verifier accepts or refuses

# gRPC's C-core defaults are far smaller than our own 64 KB chain cap: 8 KB soft
# (grpc.max_metadata_size) and 16 KB hard (grpc.absolute_max_metadata_size). A -bin metadata
# value is base64-encoded on the wire (~1.33x inflation), so a legitimate near-64-KB chain
# plus an 8 KB proof can exceed even the hard default before our interceptor ever runs.
# Apply these on BOTH the server and any client sending large chains. See
# docs/decisions/0002-grpc-metadata-size-limits.md for the numbers and their source.
RECOMMENDED_SERVER_OPTIONS: Tuple[Tuple[str, int], ...] = (
    ("grpc.max_metadata_size", 100 * 1024),
    ("grpc.absolute_max_metadata_size", 128 * 1024),
)
RECOMMENDED_CHANNEL_OPTIONS: Tuple[Tuple[str, int], ...] = RECOMMENDED_SERVER_OPTIONS

# Identity/freshness failures vs policy-limit failures -- see docs/decisions/0003-....md.
_UNAUTHENTICATED_CODES = {
    ErrorCode.MALFORMED, ErrorCode.BAD_SIGNATURE, ErrorCode.WRONG_SIGNER,
    ErrorCode.UNKNOWN_ROOT, ErrorCode.EXPIRED, ErrorCode.NOT_YET_VALID,
    ErrorCode.BROKEN_LINK, ErrorCode.REPLAYED, ErrorCode.WRONG_AUDIENCE,
    ErrorCode.PROOF_NOT_BOUND,
}
_PERMISSION_DENIED_CODES = {
    ErrorCode.SCOPE_WIDENED, ErrorCode.EXPIRY_WIDENED, ErrorCode.DEPTH_EXCEEDED,
    ErrorCode.TOOL_NOT_IN_SCOPE,
}
assert _UNAUTHENTICATED_CODES | _PERMISSION_DENIED_CODES == set(ErrorCode)
assert not (_UNAUTHENTICATED_CODES & _PERMISSION_DENIED_CODES)


def grpc_status_for(code: ErrorCode) -> "grpc.StatusCode":
    return grpc.StatusCode.UNAUTHENTICATED if code in _UNAUTHENTICATED_CODES \
        else grpc.StatusCode.PERMISSION_DENIED


def provenance_metadata(chain: Sequence[str], proof: str) -> List[Tuple[str, bytes]]:
    """Build the gRPC metadata entry a client attaches to a call."""
    payload = json.dumps({"chain": list(chain), "proof": proof}, separators=(",", ":")).encode()
    return [(METADATA_KEY, payload)]


def issue_grpc_proof(signer, *, caller: str, audience: str, method: str, raw_request: bytes,
                     chain: Sequence[str], **kw) -> str:
    """Sign a proof bound to a request's exact serialized bytes, the way this binding checks
    it server-side -- a thin wrapper around `records.issue_proof` with a raw-bytes digest
    instead of RFC 8785 JCS. `raw_request` is normally `request.SerializeToString()`."""
    from .records import issue_proof

    return issue_proof(signer, caller=caller, audience=audience, tool=method, chain=chain,
                       precomputed_args_digest=digest(raw_request), **kw)


def _lenient_peek(token: Any) -> Optional[dict]:
    """Best-effort read of a token's payload, for the audit log only -- never a security
    decision. A refused call's chain may itself be garbage; this just logs what little can
    still be read. Mirrors mcp_binding._lenient_peek."""
    import base64

    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        raw = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
        payload = json.loads(raw)
        return payload if type(payload) is dict else None
    except Exception:
        return None


def _refusal_record(chain: Any, method: str, aud: str, now: int, err: VerificationError) -> dict:
    root, ids = None, []
    if isinstance(chain, list):
        for i, token in enumerate(chain):
            payload = _lenient_peek(token) if isinstance(token, str) else None
            if payload is None:
                continue
            if i == 0 and type(payload.get("iss")) is str:
                root = payload["iss"]
                ids.append(root)
            if type(payload.get("sub")) is str:
                ids.append(payload["sub"])
    return {"event": "refused", "error": err.code.value, "root": root, "chain": ids,
            "tool": method, "aud": aud, "time": now}


def _extract_metadata(invocation_metadata) -> Tuple[list, str]:
    """Exactly one `agent-lineage-provenance-bin` entry, case-insensitive, and no entry at all
    under the bare (non `-bin`) spelling -- anything else (zero, more than one, or a mix of the
    two spellings) is refused outright, never silently resolved by picking one."""
    bin_matches = [v for k, v in invocation_metadata if k.lower() == METADATA_KEY]
    text_matches = [v for k, v in invocation_metadata if k.lower() == "agent-lineage-provenance"]
    if len(bin_matches) + len(text_matches) > 1:
        raise VerificationError(ErrorCode.MALFORMED, "duplicate provenance metadata")
    if len(bin_matches) != 1:
        raise VerificationError(ErrorCode.MALFORMED, "missing provenance metadata")
    raw = bin_matches[0]
    try:
        entry = json.loads(raw, object_pairs_hook=_object_without_duplicates)
    except Exception:
        raise VerificationError(ErrorCode.MALFORMED,
                                "provenance metadata is not valid JSON, or repeats a key")
    if not isinstance(entry, dict):
        raise VerificationError(ErrorCode.MALFORMED, "provenance metadata is not a JSON object")
    chain, proof = entry.get("chain"), entry.get("proof")
    if not isinstance(chain, list) or not all(isinstance(t, str) for t in chain) \
            or not isinstance(proof, str):
        raise VerificationError(ErrorCode.MALFORMED, "chain must be a list of strings, proof a string")
    return chain, proof


class ProvenanceInterceptor(grpc.ServerInterceptor):
    """One interceptor (and its replay cache) shared by every method on a server."""

    def __init__(
        self,
        trust_anchors: Dict[str, Any],
        *,
        audience: str,
        identity_check: Optional[Callable[[str, str], bool]] = None,
        access_token: Optional[str] = None,
        require_token_binding: bool = False,
        max_depth: int = 5,
        replay: Optional[ReplayCache] = None,
        clock: Callable[[], int] = lambda: int(time.time()),
    ):
        # Check every anchor now, so a typo in the config stops the server at startup.
        self.trust_anchors = load_trust_anchors(trust_anchors)
        self.audience = audience
        self.identity_check = identity_check
        self.access_token = access_token
        self.require_token_binding = require_token_binding
        self.max_depth = max_depth
        self.replay = replay if replay is not None else ReplayCache()
        self.clock = clock

    def intercept_service(self, continuation, handler_call_details):
        handler = continuation(handler_call_details)
        if handler is None:
            return None  # unknown method: let gRPC's own UNIMPLEMENTED happen untouched

        if handler.request_streaming or handler.response_streaming:
            def refuse_streaming(request, context):
                context.abort(grpc.StatusCode.UNIMPLEMENTED,
                              "agent-lineage: streaming calls are not supported in v0.1")

            return grpc.unary_unary_rpc_method_handler(refuse_streaming)

        real_deserializer = handler.request_deserializer
        real_behavior = handler.unary_unary
        method = handler_call_details.method
        guard = self

        def wrapped_deserializer(raw_bytes):
            # Deferred on purpose: never parsed, never raised here. Verification must run
            # against these exact bytes whether or not they turn out to be valid protobuf.
            return raw_bytes

        def wrapped_behavior(raw_bytes, context):
            now = guard.clock()
            invocation_metadata = context.invocation_metadata() or ()
            chain = None
            try:
                chain, proof = _extract_metadata(invocation_metadata)
                verified = verify_invocation(
                    chain, proof, tool=method, trust_anchors=guard.trust_anchors,
                    audience=guard.audience, identity_check=guard.identity_check,
                    access_token=guard.access_token,
                    require_token_binding=guard.require_token_binding,
                    replay=guard.replay, max_depth=guard.max_depth, now=now,
                    precomputed_args_digest=digest(raw_bytes),
                )
            except VerificationError as err:
                record = _refusal_record(chain, method, guard.audience, now, err)
                safe_audit_write(AUDIT, logging.WARNING, record)
                context.abort(grpc_status_for(err.code), f"agent-lineage: {err}")
                return
            record = verified.audit_record()  # no arguments, no tokens: only who, what, when
            safe_audit_write(AUDIT, logging.INFO, record)
            try:
                parsed = real_deserializer(raw_bytes) if real_deserializer else raw_bytes
            except Exception:
                context.abort(grpc.StatusCode.INVALID_ARGUMENT,
                              "agent-lineage: request body is not a valid protobuf message")
                return
            return real_behavior(parsed, context)

        return grpc.unary_unary_rpc_method_handler(
            wrapped_behavior,
            request_deserializer=wrapped_deserializer,
            response_serializer=handler.response_serializer,
        )
