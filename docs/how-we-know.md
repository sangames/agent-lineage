# How this project knows it works

[Back to the README](../README.md)

Tests, the failure-mode analysis (DFMEA), mutation checks, review, and the standards cited.

## The checks

- **The attack vectors** ([`vectors/`](../vectors/)) -- a fixed, published set of adversarial
  cases, one JSON file per case, run against this project's own reference checker and open
  for any other implementation to run against itself too.
- **The property tests** ([`tests/test_fuzz.py`](../tests/test_fuzz.py)) -- randomly generated
  inputs, not just the fixed cases above, checking that the verifier only ever refuses with
  one of its fixed error codes and never crashes on attacker-controlled input.
- **The failure-mode analysis** ([`docs/dfmea.md`](dfmea.md)). In its own words: "This
  is a row-by-row look at how agent-lineage's verifier, its two transport bindings, and the
  tooling around them could fail -- not just a list of what they are meant to do." "57 rows
  are rated for severity, occurrence and detection, then given an Action Priority
  (High/Medium/Low)." "Four real bugs were found and fixed (see "Gaps found and closed during
  the v0.1 analysis")". "One gap (`R4`, the replay cache's amnesia on restart) is a real, open
  risk, not an oversight".
- **Mutation checks** -- several of the project's own safety nets (the secret scanner's
  allowlist, the private-key guard behind it, the fuzz harness itself) are proven by
  deliberately breaking something on purpose and confirming the check actually catches it,
  not just trusted to. [`tools/mutation_pass.py`](../tools/mutation_pass.py), run by hand rather
  than in CI, disables or alters one control at a time in `verify.py`, `keys.py`, `anchors.py` or
  `grpc_binding.py`, runs the tests named for that control, reports whether they failed, and
  restores the file. Run it on a clean working tree: it temporarily edits real source files.
- **A human review step**: every change is reviewed by the maintainer before it is
  committed -- see the status line in [the README](../README.md), and the commit history itself.

## Why JWS, EdDSA, and nothing else

The algorithm is fixed to one choice, EdDSA (Ed25519), and `alg: none` is rejected outright
-- this closes algorithm-confusion attacks (a token claiming `HS256`, "signed" with the
server's own public key as a shared secret) and the classic no-signature bypass, before any
signature is even looked at. Key validity itself is never checked by this project's own
math: weak, small-order or non-canonical keys are refused by libsodium through PyNaCl,
because this project writes no cryptography of its own.

What each piece is built on. These are the standards this project's code or docs cite; no
full conformance to any of them is claimed.

- The token envelope is JWS Compact Serialization, defined in RFC 7515.
- `iss`, `aud`, `exp`, `iat` and `nbf` are JWT's own registered claim names, defined in
  RFC 7519, reused here as named.
- The Ed25519 signature rule (a non-canonical `S >= L` signature is refused) follows
  RFC 8032 -- stricter than the RFC in one place: weak and mixed-order keys, which RFC 8032
  itself accepts, are refused here too.
- A proof's `args` digest is RFC 8785 JSON Canonicalization Scheme (JCS) over
  RFC 7493 (I-JSON) -safe input.
- The optional `ath` claim, binding a proof to one access token, is modelled on DPoP
  (RFC 9449), not a full implementation of it.

`sub`, `cnf`, `scope`, `prev`, `max_depth`, `tool`, `args` and `chain` are this project's own
design, not a published standard -- documented in `vectors/README.md`'s file-format table,
not borrowed from anywhere else. One name is worth a caveat: `cnf` echoes the name of
RFC 7800's confirmation claim, but its shape here is a bare base64url public key, not
RFC 7800's JSON object -- no compatibility with RFC 7800 is claimed.

Checking a *different* delegation format against this project's own attack cases is a
planned v0.2 item (`docs/ROADMAP.md`, "Adapter/conformance profiles for other delegation
formats"), not something today's vectors do.
