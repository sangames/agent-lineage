# Changelog

This tracks `vectors/` (the language-neutral attack vector set) and its own `vectors/VERSION`,
not the `agent_lineage` Python package. Once a vector is published under a version here, its
file never changes again: a new rule gets a new vector, and the version moves forward. See
`vectors/README.md`.

## 0.3.0

- 4 new vectors for one new rule: a token (link or proof) whose `exp` is not later than its
  `iat`, or than its `nbf` if present, is `malformed`: `link_exp_not_after_iat`,
  `link_exp_not_after_nbf`, `proof_exp_not_after_iat`, `proof_exp_not_after_nbf`.
- A checker that passed 0.2.0 may fail these until it adds the rule.
- No field was added and no published vector changed.

## 0.2.0

- 30 new vectors: an identifier grammar for `iss`/`sub`/`aud`/`tool`/`scope` (also the
  injection-hardening line: SQL text, path traversal, CRLF, NUL, zero-width/full-width
  Unicode, a 100 KB name — all refused on characters alone), `nbf`, the 300-second proof
  lifetime cap, and collusion coverage (`chain_merge_scope_pooling`,
  `sybil_helpers_not_on_allow_list`).
- The args digest switched from plain `json.dumps` to RFC 8785 JCS with I-JSON safety
  checks (RFC 7493) — a format-breaking change to how `args_digest` is computed, documented
  in `vectors/README.md`. Two existing vectors' expected answer changed because the new
  grammar now refuses them outright: `star_scope_is_not_a_wildcard` and
  `homoglyph_tool_name_refused` (both were `tool_not_in_scope`, now `malformed`).
  `ReplayCache` keys became `(signer, nonce)` tuples instead of a joined string.
- `vectors/schema.json` (JSON Schema 2020-12): every vector validates against it.
  `expect` may be `"refused"` (any refusal), for implementations without our 14 codes.
- `tools/run_external.py`: a language-neutral harness (any program, no shell, a timeout and
  output cap per vector, an `--expectations` file). `tools/reference_runner.py`.
- `examples/java-runner`: a minimal Java (JDK 17+, no frameworks) implementation of a chunk
  of the rules, run through the harness.
- Every vector gained `id`, `added_in` and `references`. `vectors/VERSION` and this file.
  `vectors/MANIFEST.sha256`, one SHA-256 per vector file, with a test that checks it.

## 0.1.0

- The first 107 vectors: one JSON file per attack case, covering all 14 error codes, the
  claim-type table, header allowlist, strict base64url, weak-Ed25519-key rejection, size
  limits, trust-anchor rotation/expiry/`max_scope`, and the `identity_check` hook.
