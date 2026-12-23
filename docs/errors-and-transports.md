# Error codes and transports

[Back to the README](../README.md)

The closed set of refusals, and how a slip travels on each transport.

## The 14 error codes

This set is closed: exactly these 14, defined in `src/agent_lineage/errors.py`'s
`ErrorCode` enum. Every refusal maps to one of them; a verifier never invents a new one.
Adding a rule reuses an existing code rather than adding a new one, so the count stays
fixed -- see `docs/design-notes.md`'s note on the identity-check hook, which added a rule
but "does not add an error code (still 14)." Closed on purpose: another implementation's
refusals can be compared against this table one for one.

| Code | Meaning |
|---|---|
| `bad_signature` | A signature does not verify. |
| `wrong_signer` | Signed by a key that is not the previous delegate, or refused by an optional identity check. |
| `unknown_root` | The chain's root issuer is not a trust anchor, or every key that could have signed it has expired. |
| `expired` | A link or the proof is past its expiry. |
| `not_yet_valid` | `iat` is in the future beyond clock skew, or `nbf` (if present) is in the future. |
| `scope_widened` | A hop widens any limit except expiry (tool scope, `max_depth`, a trust anchor's `max_scope`). |
| `expiry_widened` | A hop outlives its own parent. |
| `broken_link` | A parent hash or a delegator/delegate mismatch; also, the same agent appearing twice in one chain. |
| `depth_exceeded` | The chain is longer than the server or a link's own `max_depth` allows. |
| `replayed` | This invocation proof's nonce has already been seen. |
| `tool_not_in_scope` | The tool actually being called was never granted by the chain. |
| `proof_not_bound` | The proof does not bind this chain, these arguments, this audience, or (if configured) this access token. |
| `wrong_audience` | The proof was made for a different server. |
| `malformed` | Missing or invalid fields, a wrong type, a disallowed header field, the wrong algorithm, or any input outside the identifier grammar -- this is also the project's injection-hardening line (SQL text, path traversal, CRLF, NUL bytes, zero-width/full-width Unicode, and so on are all refused on characters alone). |

## The two transport bindings

- **MCP** (`src/agent_lineage/mcp_binding.py`): a slip travels in a tool call's `_meta`
  under `agent-lineage/provenance`; `ProvenanceGuard.require` (a decorator) or
  `ProvenanceGuard.check` (called directly, from inside the tool body) verifies it, over
  stdio or real streamable HTTP, with an optional `Authorization: Bearer` access-token
  binding.
- **gRPC** (`src/agent_lineage/grpc_binding.py`): the same provenance travels in a call's
  metadata (key `agent-lineage-provenance-bin`); on a server where it is installed,
  `ProvenanceInterceptor` verifies it before a unary method handler runs, binding the proof to the request's exact raw bytes rather than a
  JSON digest (see `docs/decisions/0001-grpc-raw-bytes-args-digest.md`).
