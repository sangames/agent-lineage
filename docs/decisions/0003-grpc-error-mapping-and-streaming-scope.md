# 0003: error-code mapping, and streaming out of scope for v0.1

## Context

Our 14 fixed error codes (`errors.py`) have no built-in notion of a gRPC status; some
transport binding has to decide how each one surfaces to a gRPC client, and gRPC also has
call shapes (client-streaming, server-streaming, bidirectional) that our verifier was never
designed around (it verifies one request against one chain and one proof; there is no
notion of "verify, then keep receiving").

## Decision

### Error mapping

Every error code is sorted into exactly one of two gRPC statuses, by what kind of failure
it represents:

- **`UNAUTHENTICATED`**: the caller's identity, or the freshness/integrity of what they
  presented, could not be established -- `malformed`, `bad_signature`, `wrong_signer`,
  `unknown_root`, `expired`, `not_yet_valid`, `broken_link`, `replayed`, `wrong_audience`,
  `proof_not_bound`.
- **`PERMISSION_DENIED`**: the caller's identity was fine, but what they asked for exceeds
  what they were actually granted -- `scope_widened`, `expiry_widened`, `depth_exceeded`,
  `tool_not_in_scope`.

`grpc_binding.py` asserts at import time that this partition covers every `ErrorCode`
exactly once (`_UNAUTHENTICATED_CODES | _PERMISSION_DENIED_CODES == set(ErrorCode)`, and
the two sets are disjoint), so a future 15th error code cannot silently fall through
unmapped.

The gRPC status detail string includes the full `str(VerificationError)` (code plus any
free-text detail, e.g. `"malformed: duplicate provenance metadata"`), not just the bare
code: that detail text is diagnostic ("which rule, roughly why"), never an argument or a
token, so it is safe to put on the wire, and it makes a client's own test assertions (and a
human reading a log) considerably less guesswork-dependent than the bare code alone would
be.

### Tool identity

The tool a proof's `tool` claim names is the **full gRPC method name**
(`/package.Service/Method`, exactly as `handler_call_details.method` gives it to an
interceptor) -- not a shortened or renamed form. This already fits the existing tool-id
grammar (`^[A-Za-z0-9._:/-]{1,128}$`) with no code change, because `/` and `.` are both
already permitted. The grammar's existing 128-character cap is therefore a real,
already-enforced constraint on method-name length for this binding; see
`test_tool_name_of_exactly_128_characters_is_ok` /
`test_tool_name_of_129_characters_is_malformed` in `tests/test_grpc_failure_modes.py`.

### Streaming is out of scope for v0.1

`ProvenanceInterceptor.intercept_service` detects a client-streaming or server-streaming
handler (`handler.request_streaming or handler.response_streaming`) and, without ever
constructing or touching the real handler, substitutes a synthetic unary handler whose
single behavior calls `context.abort(grpc.StatusCode.UNIMPLEMENTED, ...)` immediately. This
is a deliberate scope limit, not an oversight: our verifier's model is "one proof binds one
request", and a streaming call has either many requests (client-streaming) or many
responses (server-streaming) with no obvious single thing for one proof to bind to. Solving
that properly (binding a proof per message? per stream? with what replay semantics for a
long-lived stream?) is design work for a later version, not something to improvise inside
this binding.

The refusal is logged separately from an ordinary verification refusal: no
`VerificationError` is ever raised for a streaming call (there is nothing to verify -- the
real handler, and the metadata extraction that would normally run first, are never
reached), so no `"refused"` audit record is written for it either. A streaming attempt is
visible only as the gRPC-level `UNIMPLEMENTED` the client receives, same as a genuinely
unknown method.

## Consequences

- Any future streaming support is additive: it can define its own binding semantics without
  having to change how unary calls work today.
- A caller who depends on streaming for this service simply cannot use the gRPC binding yet;
  `docs/design-notes.md` and this ADR are where that limitation is recorded.
- The error-mapping assertion means adding a 15th error code without updating this file is a
  hard import-time failure here, not a silent gap.
