# Design notes

Fixed design decisions for the verifier and its bindings -- the parts of the behavior that
are not obvious from the code alone, kept here so a change to any of them is a deliberate
one, not an accident. (Moved out of `CLAUDE.md`, which now holds only build and test
conventions; see `docs/decisions/` for the handful of these written up as full decision
records with alternatives considered.)

- JWS compact, EdDSA (Ed25519) only. Reject `alg: none` and every other algorithm.
- Scope can only narrow and expiry can only shrink down the chain.
- The proof binds tool name, the arguments exactly as sent on the wire, the chain digest, a nonce and the audience (`aud`, the server id). `verify_invocation` and `ProvenanceGuard` require `audience`; a mismatch is `wrong_audience`.
- A Delegation Record may carry `max_depth` (most records allowed in the whole chain). It can only shrink; leaving it out under a parent that set it counts as raising it. Raising it is `scope_widened`, exceeding it is `depth_exceeded`. So `scope_widened` means any widening of a limit except expiry.
- `scope` must be a list of strings, matched exactly. Anything else is `malformed`. `"*"` can never appear in `scope` or `tool` at all: it fails the tool-id grammar below, so it is `malformed`, not a wildcard (`star_scope_is_not_a_wildcard`).
- Integer claims (`iat`, `exp`, `max_depth`, `nbf`) must be real ints: check `type(x) is int`, never `isinstance` (Python's `True` is an int).
- Identifier grammar: `iss`, `sub`, `aud` must match `^[A-Za-z0-9._:-]{1,128}$`; `tool` and every `scope` entry must match `^[A-Za-z0-9._:/-]{1,128}$` (tool ids also allow `/`, per the current MCP spec and SEP-986; see comments in `verify.py` and `vectors/README.md`). Anything outside the grammar is `malformed`. This is also the injection-hardening line (SQL text, path traversal, CRLF, NUL, zero-width/full-width Unicode, a very long name -- all refused on characters alone). `/` is never special (not a path separator or a wildcard); case is never folded. (This grammar has shipped since vector-format version 0.2.0 -- see `vectors/VERSION` -- it is not a future change.)
- `nbf` (optional, both token types): if present and more than 5 seconds in the future, `not_yet_valid`, same as `iat`.
- A proof's `exp - iat` may not exceed `MAX_PROOF_LIFETIME = 300` seconds, else `malformed`.
- A token (link or proof) whose `exp` is not later than its `iat`, or than its `nbf` if present, is `malformed`. The two `not_yet_valid` checks run first; `expired` runs after.
- The MCP binding passes a tool call's `arguments` on as sent. Only a missing key means `{}`; `null`, a list, a string, a number or a boolean is `malformed`.
- The gRPC provenance envelope is parsed with the same duplicate-key rule as tokens: a repeated key is `malformed`.
- `args_digest` (`records.py`) uses RFC 8785 JCS (`rfc8785`, pinned to 0.1.4), not hand-rolled JSON. Before calling it, `args` is walked for I-JSON (RFC 7493) safety: no NaN, no Infinity, no int-or-float that is integer-valued with `abs(x) > 2**53 - 1`, looking inside dicts, lists and tuples and including number subclasses (checked ourselves -- `rfc8785` alone silently rounds an out-of-range integer-valued float instead of refusing it).
- `ReplayCache` keys are `(signer, nonce)` tuples, never a joined string (joining would let `"a:b"`/`"c"` collide with `"a"`/`"b:c"`). An entry is forgotten once its own proof's `exp` (plus skew) has passed, so memory stays bounded.
- `ProvenanceGuard` logs a `"refused"` record (error code, best-effort root and chain ids via a lenient unchecked peek, tool, audience, time -- never a token or an argument) for every call a `VerificationError` stops, alongside the existing `"accepted"` record.
- The same agent id may not appear twice in a chain, root included: `broken_link`.
- PyJWT's own `aud` check is switched off in `_decode`; we check audience ourselves so it gets our error code.
- `cnf` (the next signer's key) is strict unpadded base64url of exactly 32 bytes, else `malformed`. Python's `urlsafe_b64decode` is lenient (drops bad characters, treats `+` `/` as `-` `_`), so never use it to read keys; use `keys.public_from_b64`.
- Token binding is optional: the proof may carry `ath` = b64u(sha256(access token)), as in DPoP (RFC 9449). If the verifier is given an `access_token`, `ath` must be present and match, else `proof_not_bound`. If no token is given, `ath` is ignored, unless `require_token_binding=True`, which makes a missing token or `ath` a `proof_not_bound`.
- `ProvenanceGuard` finds the access token in this order: `check(..., access_token=)`, the guard's own `access_token`, then the `Authorization: Bearer` header (`ctx.headers`, HTTP transports only).
- One claim-type table per token type in `verify.py` (`_DELEGATION_CLAIMS`, `_PROOF_CLAIMS`), checked right after decoding by `_check_claims`: `iss`, `sub`, `aud` match the agent-id grammar; `tool` matches the tool-id grammar and `scope` is a list of tool-id-grammar strings; `cnf`, `prev`, `args`, `chain`, `ath` are plain strings; `nonce` is a non-empty string; `iat`, `exp`, `max_depth`, `nbf` are ints. Any mismatch is `malformed`. Unknown extra claims are ignored. Do not add one-off type checks elsewhere; add the claim to the table.
- A token header may hold only `alg` and `typ`. Any other field (`kid`, `jwk`, `jku`, `x5u`, `crit`...) is `malformed`, because those change how a key is chosen.
- Every token segment must be canonical unpadded base64url (`keys.b64u_decode_strict`). `prev` and `chain` hash token text, so two spellings of one token must not both be valid. Never decode a token or key with `urlsafe_b64decode` directly.
- Public keys (`cnf` and trust anchors) must pass libsodium's `crypto_core_ed25519_is_valid_point`, called through PyNaCl in `keys.public_from_b64`. This refuses invalid, small-order, non-canonical and mixed-order (torsion) keys: `malformed`. It is stricter than plain RFC 8032, on purpose. A bad trust anchor is `malformed`.
- A JSON object that repeats a key (header or payload, any depth) is `malformed`. A token over 8192 characters, or a chain over 65536 characters in total, is `malformed` (checked before parsing; exactly at the limit is fine).
- Tool names are matched exactly, with no case folding or Unicode normalisation. A non-ASCII look-alike usually fails the tool-id grammar first (`malformed`); an ASCII case variant passes the grammar but is still `tool_not_in_scope` if it differs from the granted name.
- Trust anchors are `{id: {"keys": [{"key", "not_after"?}], "max_scope"?}}`; the old `{id: b64u}` form still works. A key with `not_after <= now` is never used to accept (root signed by it, or all keys expired: `unknown_root`; a live key that does not verify: `bad_signature`). `max_scope` caps the root link's scope (`scope_widened`). Bad shapes and unknown fields are `malformed`. `load_trust_anchors` checks every entry at startup (raises `AnchorConfigError`) and `ProvenanceGuard.__init__` calls it; the per-request check stays.
- `identity_check(sub, cnf) -> bool` (optional, on `verify_invocation` and `ProvenanceGuard`) runs for every link after its other checks. It must return exactly `True`; anything else, or an exception (logged), is `wrong_signer`. It does not add an error code (still 14).
- Audit trail: `verify_invocation` returns `Verified` with root, full chain of ids, caller, tool, audience, nonce and time; `ProvenanceGuard` logs `audit_record()` as JSON on the `agent_lineage.audit` logger for every accepted call. The record never holds arguments or tokens.
- Python only for now. Dependencies: PyJWT[crypto], PyNaCl>=1.5, rfc8785==0.1.4 (pinned); `mcp>=2.3,<3` and `grpcio>=1.68,<2` as optional extras; `hypothesis`, `jsonschema>=4.18` in the dev extra.
- Out of scope: new token formats, registries, capability discovery. TypeScript is a roadmap
  idea (`docs/ROADMAP.md`, "TypeScript port"), not permanently out of scope; reputation scoring
  is also a roadmap idea there ("Decentralised reputation layer"), not a fixed boundary.
- gRPC streaming (client-streaming, server-streaming, bidirectional) is out of scope for the gRPC binding: a streaming call is refused as `UNIMPLEMENTED` before the real handler or any verification runs, with no `VerificationError` and no audit record either way. Our verifier's model is one proof binding one request; see `docs/decisions/0003-grpc-error-mapping-and-streaming-scope.md` for why that doesn't extend cleanly to a stream.

`docs/claims.md` lists the main claims made about this project in `README.md`, the pages under `docs/` and
elsewhere, each with its evidence; `tests/test_claims.py` checks that the evidence exists
and that the numbers match -- see that file for exactly what is, and is not, checked.

## How the checker treats time

- `now` is injectable: `verify_invocation(..., now=None)` defaults to the real wall clock
  but accepts a fixed integer, so a caller can pin time exactly. Every time check (`exp`,
  `iat`, `nbf`, replay-cache forgetting) is computed against this one value.
- 5 seconds of clock skew are tolerated (`verify.py`'s `SKEW = 5`): a slip or proof is not
  refused for being up to 5 seconds early or late against the checker's own clock.
- `ReplayCache` has a second, separate injectable clock, `monotonic_clock` (default
  `time.monotonic`), used only for deciding when a seen-nonce entry can be forgotten --
  never for `exp`/`iat`/`nbf`, which must stay wall-clock since they are compared against
  token claims written by other processes.
- A wall clock that jumps backward (NTP correction, a VM pause/resume) does not create a
  replay window: the design compares against the *token's own* `iat`/`exp` fields, never
  "time since we last checked," so a replay right after a backward jump is refused as
  `not_yet_valid` instead of `replayed` (`docs/dfmea.md` row CLK1 -- no code change needed).
- A wall clock that jumps forward far enough to evict a nonce's replay-cache entry, then
  jumps back into that proof's still-valid window, *was* a genuine gap (`docs/dfmea.md` row
  CLK2): eviction is now keyed on elapsed monotonic time instead of the wall clock alone, so
  a wall-clock-only forward jump never evicts anything, and stepping the clock back
  afterward cannot resurrect a replay. Fixed and mutation-confirmed; see
  `tests/test_clock_jump.py::test_forward_then_backward_jump_no_longer_lets_a_replay_through`.

## Why the replay check runs last

`verify_invocation`'s call to `replay.check_and_add` (`verify.py`) is the last check before
returning `Verified`: it runs after the proof's own signature is verified, after the proof
is bound to this exact chain, tool, arguments and audience, and after the tool-in-scope
check. Two things follow from that ordering, each proved by a test rather than asserted:

- A call refused for any other reason never consumes its nonce --
  `tests/test_replay_runs_last.py::test_refused_call_leaves_its_nonce_unused` refuses a
  call as `tool_not_in_scope`, then reuses the same nonce for an in-scope call and confirms
  it succeeds.
- A proof that is not validly signed by the real delegate can never add an entry to the
  replay cache -- `tests/test_replay_runs_last.py::test_a_forged_proof_cannot_add_an_entry_to_the_replay_cache`
  sends a proof signed by the wrong key, confirms it is refused as `bad_signature`, then
  reuses the same nonce for a genuinely signed proof and confirms it succeeds.

Mutation-checked for the first test: moving the replay check to run right after the proof
is decoded, before the tool-in-scope check, makes
`test_refused_call_leaves_its_nonce_unused` fail, and restoring the order makes it pass
again. (The second test is protected by a different, earlier check instead: the proof's
header is parsed and its `alg`/`typ` checked first, but no claim is trusted or acted on
until the signature has verified -- so this particular mutation does not affect it.)
