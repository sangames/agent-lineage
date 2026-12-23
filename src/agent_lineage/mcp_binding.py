"""MCP binding: carry a delegation chain and invocation proof in a tool call's `_meta`.

Client side:  meta = provenance_meta(chain, proof)
              await client.call_tool("read_issue", {"id": 7}, meta=meta)

Server side:  guard = ProvenanceGuard(trust_anchors={"user": "<b64 public key>"},
                                      audience="issues-server")

              @server.tool()
              @guard.require
              async def read_issue(id: int, ctx: Context) -> str: ...

The guard verifies before the tool body runs. On any failure the call returns
`is_error=True` with the fixed error code, and the tool body never runs (fail closed).
"""
from __future__ import annotations

import base64
import functools
import inspect
import json
import logging
import time
from typing import Any, Callable, Dict, Optional, Sequence

from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError

from .anchors import load_trust_anchors
from .errors import ErrorCode, VerificationError
from .verify import ReplayCache, safe_audit_write, verify_invocation

META_KEY = "agent-lineage/provenance"
AUDIT = logging.getLogger("agent_lineage.audit")  # one record per call, accepted or refused


def _lenient_peek(token: Any) -> Optional[dict]:
    """Best-effort read of a token's PAYLOAD, for the audit log only: never used for a security
    decision. No signature check, no base64 strictness, no claim checks -- a refused call's chain
    may itself be garbage, and the point here is to log what little can still be read, not to
    validate it. Any failure just means less detail in the log line."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        raw = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
        payload = json.loads(raw)
        return payload if type(payload) is dict else None
    except Exception:
        return None


def _refusal_record(chain: Any, tool: str, aud: str, now: int, err: VerificationError) -> dict:
    """A refused call, logged with only who, what and when: the error code, the root and chain
    ids it can still make out, the tool name and the audience -- never a token or an argument."""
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
            "tool": tool, "aud": aud, "time": now}


def _bearer_token(headers) -> Optional[str]:
    """The token in `Authorization: Bearer <token>`, or None. `headers` may be None (stdio and
    in-process transports have none) or any mapping; the name is matched case-insensitively."""
    if not headers:
        return None
    value = next((v for k, v in headers.items() if str(k).lower() == "authorization"), None)
    if not isinstance(value, str):
        return None
    scheme, _, rest = value.partition(" ")
    token = rest.strip()
    return token if scheme.lower() == "bearer" and token else None


def provenance_meta(chain: Sequence[str], proof: str) -> Dict[str, Any]:
    """Build the `_meta` entry a client attaches to a tools/call request."""
    return {META_KEY: {"chain": list(chain), "proof": proof}}


def _extract(ctx: Context) -> tuple[list, str]:
    meta = ctx.request_context.meta or {}
    entry = meta.get(META_KEY)
    if not isinstance(entry, dict):
        raise VerificationError(ErrorCode.MALFORMED, f"missing _meta[{META_KEY!r}]")
    chain, proof = entry.get("chain"), entry.get("proof")
    if not isinstance(chain, list) or not all(isinstance(t, str) for t in chain) \
            or not isinstance(proof, str):
        raise VerificationError(ErrorCode.MALFORMED, "chain must be a list of strings, proof a string")
    return chain, proof


class ProvenanceGuard:
    """Server-side check. One guard (and its replay cache) is shared by all guarded tools."""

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
        self.identity_check = identity_check
        self.audience = audience
        self.access_token = access_token
        self.require_token_binding = require_token_binding
        self.max_depth = max_depth
        self.replay = replay if replay is not None else ReplayCache()
        self.clock = clock

    def check(self, ctx: Context, tool: str, args: Dict[str, Any],
              access_token: Optional[str] = None):
        """Which access token the proof must be bound to, first match wins:
        the `access_token` argument, then the guard's own `access_token`, then the request's
        `Authorization: Bearer` header (HTTP transports only)."""
        now = self.clock()
        chain = None
        try:
            chain, proof = _extract(ctx)
            if access_token is None:
                access_token = self.access_token
            if access_token is None:
                access_token = _bearer_token(ctx.headers)
            verified = verify_invocation(
                chain, proof, tool=tool, args=args, trust_anchors=self.trust_anchors,
                audience=self.audience, identity_check=self.identity_check,
                access_token=access_token, require_token_binding=self.require_token_binding,
                replay=self.replay, max_depth=self.max_depth, now=now,
            )
        except VerificationError as err:
            record = _refusal_record(chain, tool, self.audience, now, err)
            safe_audit_write(AUDIT, logging.WARNING, record)
            raise
        record = verified.audit_record()  # no arguments, no tokens: only who, what, when
        safe_audit_write(AUDIT, logging.INFO, record)
        return verified

    def require(self, fn=None, *, name: Optional[str] = None):
        """Decorator. The tool must declare a `ctx: Context` parameter.

        `name` must match the name the tool is registered under (default: function name),
        because the proof is bound to that name.
        """
        def wrap(func):
            sig = inspect.signature(func)
            ctx_params = [p for p, v in sig.parameters.items() if v.annotation in (Context, "Context")]
            if len(ctx_params) != 1:
                raise TypeError(f"{func.__name__} needs exactly one `ctx: Context` parameter")
            ctx_name = ctx_params[0]
            tool_name = name or func.__name__

            @functools.wraps(func)
            async def wrapper(*a, **kw):
                bound = sig.bind(*a, **kw)
                ctx = bound.arguments[ctx_name]
                # Bind the proof to the arguments exactly as the client sent them on the
                # wire, not after the server's type coercion or default filling.
                params = ctx.request_context.params
                if params is not None:
                    # Only a MISSING key means "no arguments". Anything else is passed on as sent,
                    # and a value that is not an object is refused as `malformed`.
                    args = params.get("arguments", {})
                else:
                    args = {k: v for k, v in bound.arguments.items() if k != ctx_name}
                try:
                    self.check(ctx, tool_name, args)
                except VerificationError as err:
                    raise ToolError(f"agent-lineage: {err}") from None
                result = func(*a, **kw)
                return await result if inspect.isawaitable(result) else result

            return wrapper

        return wrap(fn) if fn is not None else wrap
