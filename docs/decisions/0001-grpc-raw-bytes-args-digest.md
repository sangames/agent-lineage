# 0001: raw-bytes args digest, not RFC 8785 JCS

## Context

Every other binding (plain Python, MCP) binds an Invocation Proof's `args` claim to
`args_digest(args)`: the RFC 8785 JCS canonical bytes of a JSON `dict`, after an I-JSON
safety walk (`records.py`). This is what lets two different language implementations agree
on the digest of the same logical arguments regardless of key order or whitespace.

gRPC requests are protobuf messages, not JSON. There is no `dict` to canonicalise, and
protobuf already has its own well-defined, deterministic-enough wire encoding for a given
set of field values written by a given library version. Forcing a protobuf message through
`args_digest` would mean either converting it to a JSON `dict` first (lossy and
implementation-specific: which fields, what default-value handling) or canonicalising
protobuf bytes ourselves (a form of "no custom crypto" territory we want to stay out of,
since protobuf's own canonical-encoding rules are subtle and this project writes no custom
serialisation logic).

## Decision

The gRPC binding digests the **exact bytes the server's deserializer receives for this
call**, after gRPC's own transport-level decompression and before any protobuf parsing:
`digest(raw_request_bytes)` (`records.digest`, generalised in this change to accept
`str | bytes` instead of only `str`). `records.issue_proof` and `verify.verify_invocation`
both grew an optional `precomputed_args_digest` keyword, defaulting to `None`, which — when
given — is used in place of the usual `args_digest(args)` call. Every existing call site
(MCP, the vectors, the fuzz tests) is unaffected, because it never passes this argument.

This means the proof is bound to the literal wire bytes, not to "the same logical message":
adding a field, reordering fields, or re-serialising an identical-looking message with a
different protobuf library can all change the digest and make a previously-valid proof
refuse as `proof_not_bound`. This is intentional and stricter than JCS, not a weaker
equivalent of it — see the `unknown_field` test in `tests/test_grpc_failure_modes.py`. A
caller who signs against one serialization and sends another is, by definition, sending
something that was not signed for.

## Consequences

- Confirmed by prototyping that gRPC decompresses *before* our interceptor's deserializer
  ever sees the bytes, so a compressed and an uncompressed send of the same logical message
  produce the same digest (`tests/test_grpc_binding.py` is not where this lives; see
  `test_compressed_call_verifies_the_same_as_uncompressed` in
  `tests/test_grpc_failure_modes.py`).
- A proof issued for the MCP binding and a proof issued for the gRPC binding are never
  interchangeable, even for a call that happens to carry similar-looking arguments: the two
  bindings digest fundamentally different things. `tests/test_grpc_binding.py` tests this
  explicitly in both directions (`test_mcp_proof_does_not_verify_on_grpc`,
  `test_grpc_proof_does_not_verify_on_mcp`).
- `vectors/*.json` need no change: the vector format's `args`/`args_digest` fields describe
  the JSON-args bindings (plain Python, MCP); gRPC's raw-bytes digest has no JSON-args
  equivalent to express as a vector, so it stays a Python-only integration test, same as the
  rest of this binding's transport-specific behaviour.
