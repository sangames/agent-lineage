# Attack vectors

One JSON file per case. Any language can load these and check that its verifier gives the
expected answer. Each file is a small story: a stack of signed permission slips, a signed request,
and the answer a correct shopkeeper (verifier) must give.

## File format

| Field | Meaning |
|---|---|
| `id` | The vector's stable name (same as its file stem). Never changes once published. |
| `added_in` | The `vectors/VERSION` this vector first appeared in (see `CHANGELOG.md`). Never changes once published. |
| `references` | URLs or citations this vector is based on; `[]` if it is this project's own design. |
| `description` | One line: what this case proves. |
| `trust_anchors` | The only roots the verifier trusts: `{issuer id: entry}`. An entry is either a base64url Ed25519 public key (the old form), or `{"keys": [{"key": base64url, "not_after": int?}], "max_scope": [string]?}`. See *Trust anchors* below. |
| `audience` | The id of the server doing the check. A proof's `aud` must equal it. |
| `now` | The fixed clock in seconds. Use it instead of the real time. |
| `max_depth` | Optional. Longest chain allowed. Default 5. |
| `access_token` | Optional. The access token the call travels with (a made-up string in these files). If given, the proof's `ath` must match it. |
| `require_token_binding` | Optional boolean. If true, a missing `access_token` or `ath` is `proof_not_bound`. |
| `allowed_identities` | Optional `{delegate name: base64url public key}`. If present, the verifier runs an identity check on **every** link: the link's `sub` must be listed with exactly the link's `cnf`, otherwise `wrong_signer`. (A static allow-list; a real deployment would use any `identity_check(sub, cnf) -> bool`.) |
| `calls` | List of calls, run in order, **sharing one replay cache per file**. |

Each call:

| Field | Meaning |
|---|---|
| `chain` | List of delegation records (JWS compact strings), root first. |
| `proof` | The invocation proof (JWS compact string). |
| `tool` | The tool name the server received. |
| `args` | The arguments the server received, exactly as sent. |
| `expect` | `"ok"` or one of the 14 error codes below. |

Most files have one call. `replayed_proof.json` has two: the first is `ok`, the second `replayed`.

The two tables above are the **complete** field list: every field that appears in any of the
vectors is one of these, and `vectors/schema.json` enforces exactly this set.

## Versioning

The format is now frozen: `vectors/VERSION` holds its current version (semver), `CHANGELOG.md`
records what changed in each one, and `vectors/MANIFEST.sha256` lists the SHA-256 of every
vector file, so anyone can confirm (by hand with `shasum -a 256 -c vectors/MANIFEST.sha256`,
run from inside `vectors/`, or with `tests/test_json_vectors.py`) that they hold exactly the
published set. **Once a vector is published, its file never changes again**: a new rule gets a
new vector with a new `id`, not an edit to an old one. `tools/gen_vectors.py` regenerates every
vector byte for byte (a test checks this), including its `MANIFEST.sha256`; re-run it after
adding a new vector, and record the change in `CHANGELOG.md` with a bump to `vectors/VERSION`.

No further breaking change to this format is currently planned. A breaking change here means:
removing or renaming a field, changing what a field means, or changing an already-published
vector's content. Adding a new, optional field to the format, or adding a wholly new vector,
is not breaking and does not need a major version bump (ordinary semver: see `CHANGELOG.md`).

## Error codes

`bad_signature`, `wrong_signer`, `unknown_root`, `expired`, `not_yet_valid`, `scope_widened`,
`expiry_widened`, `broken_link`, `depth_exceeded`, `replayed`, `tool_not_in_scope`,
`proof_not_bound`, `wrong_audience`, `malformed`.

### Which vectors need an exact code

`expect` is either `"ok"`, one of the 14 codes above, or the literal string `"refused"` (any
refusal at all). **Every vector in this repository today uses `"ok"` or an exact code**: the
whole point of this project is that WHICH rule fired is precise and checkable, not just whether
the call was refused. `"refused"` exists in the schema (`vectors/schema.json`) for two reasons,
neither of which is "we were not sure which code to use":

1. A future vector might only need to prove "this is refused, for any reason" (for example, a
   pure resource-exhaustion probe where the exact code is incidental). None exist yet.
2. **Scoring an implementation that has no error codes of its own.** `tools/run_external.py`
   lets a program answer with a generic `"refused"` instead of naming one of our 14 codes. Against
   an exact-code vector, a `"refused"` answer still counts as a **pass** (the rule WAS enforced),
   but the results table marks it "pass (generic refusal)", separately from an exact match, so a
   report never overstates how precisely an implementation conforms. See `examples/java-runner`
   for a worked example of both kinds of pass in one run.

## External protocol (any language)

`tools/run_external.py --cmd "<program>"` runs `<program>` once per vector file: the vector's raw
JSON text goes to its stdin, and it must print exactly one line per call (in order) to stdout:
`ok`, one of the 14 codes, or `refused`. Nothing else on stdout. The program is run fresh for
each vector, with a 5 second timeout and a capped stdout size (both configurable); a crash,
timeout or oversized output fails every call in that vector without stopping the harness. See
`tools/run_external.py --help` and its own docstring for `--expectations` (recording
"differs by design" / "not expressible" with a reason, per vector) and `--out` (a JSON results
file). `tools/reference_runner.py` is the simplest possible example: it is the protocol wrapped
around agent-lineage's own Python verifier, and scores 141/141.

Full worked example, JDK 17+, no dependencies: `examples/java-runner`.

```java
// Read one vector, print one line per call. (Full rules omitted -- see examples/java-runner.)
Map<String, Object> doc = parseJson(new String(System.in.readAllBytes()));
for (Object call : (List<Object>) doc.get("calls")) {
    System.out.println(verify((Map<String, Object>) call, doc) ? "ok" : "refused");
}
```

```go
// package main; read one vector, print one line per call.
var doc map[string]any
json.NewDecoder(os.Stdin).Decode(&doc)
for _, c := range doc["calls"].([]any) {
    if verify(c.(map[string]any), doc) {
        fmt.Println("ok")
    } else {
        fmt.Println("refused")
    }
}
```

```rust
// Read one vector, print one line per call.
let doc: serde_json::Value = serde_json::from_reader(std::io::stdin())?;
for call in doc["calls"].as_array().unwrap() {
    println!("{}", if verify(call, &doc) { "ok" } else { "refused" });
}
```

None of the three snippets above implement any actual rule (that is the whole point of the test
pack); they only show the stdin-in, one-line-per-call-out shape the harness expects.

## Identifier grammar (v0.2+)

`iss`, `sub` and `aud` (every claim naming an agent or a server) must match:

    ^[A-Za-z0-9._:-]{1,128}$

`tool` and every entry of `scope` (every claim naming a tool) must match:

    ^[A-Za-z0-9._:/-]{1,128}$

A value outside its grammar is `malformed`, whatever else is true about the token. This is also
our injection-hardening line: the same fixed character set refuses SQL text, path traversal,
prompt-injection text, control characters (CRLF, NUL) and look-alike Unicode in one place, before
any other rule runs, without the verifier having to recognise any of them specifically.

**Why tool and scope allow "/" but iss, sub and aud do not:** two official MCP sources disagree
on the exact tool-name charset:
- the current spec (`modelcontextprotocol.io/specification/2026-07-28/server/tools`) SHOULDs
  1-128 characters, charset `A-Z a-z 0-9 _ - .` (no `/`);
- SEP-986 ("Specify Format for Tool Names", *Final*; the historical proposal this grew from)
  SHOULDs 1-64 characters, and explicitly allows `/`, with the example `user-profile/update`.

We take the union (allow `/`) and the newer, longer limit (128), so a real slash-namespaced tool
name is never wrongly refused. `iss`, `sub` and `aud` name agents and servers, never an MCP tool,
so there is no outside convention to match for them, and leaving `/` out keeps an agent id from
ever looking like a path.

**`/` is never special.** It is matched exactly like any other character: never a path separator,
a namespace boundary or a wildcard. `scope_slash_prefix_does_not_grant_sibling` shows that
`["files/a"]` does not grant `files/b`; `scope_slash_traversal_is_a_different_string` and
`scope_slash_double_slash_is_a_different_string` show that `files/../a` and `files//a` are just
different literal strings, never resolved as a path; `tool_leading_slash_matched_exactly` shows a
leading `/` is kept, not stripped.

**`"*"` can never appear in `tool` or a `scope` entry**, because `*` is not in either grammar: see
`star_scope_is_not_a_wildcard` (refused by the identifier grammar before scope matching ever
runs, not by `tool_not_in_scope`) and `anchor_max_scope_star_is_not_a_wildcard` (a
`max_scope` entry, a config value, not a claim, so it is not covered by this grammar and is still
just "not a wildcard" by the ordinary subset rule).

**Case is never folded.** `Delete_Repo` and `delete_repo` are both valid, and different, tool
names: see `tool_name_case_variant_not_in_scope`. A look-alike name (for example a Cyrillic "е"
in `delete_repo`, or full-width Unicode) usually fails the grammar outright (ASCII only), which is
why `homoglyph_tool_name_refused` now expects `malformed`, not `tool_not_in_scope`.

Representative vectors for the wider injection corpus (regex/glob metacharacters, path traversal,
SQL text, prompt-injection text, CRLF, a NUL byte, zero-width and full-width Unicode, a trailing
space, a 100 KB name) are named `agent_id_*`, `tool_id_*` and `scope_entry_*`. The fuzz suite
(`tests/test_fuzz.py`) tries the same corpus, and more random strings besides, against every
identifier-bearing claim on every link and the proof.

## Args: RFC 8785 JCS and I-JSON (v0.2+, a FORMAT CHANGE)

A proof's `args` digest is now **RFC 8785 JSON Canonicalization Scheme (JCS)**, not plain
`json.dumps(sort_keys=True)`: `base64url(sha256(JCS(args)))`. Use a maintained JCS library (we use
`rfc8785`, pinned to 0.1.4); do not write your own canonicaliser.

`args` must also be **I-JSON (RFC 7493)**: no `NaN`, no `Infinity`/`-Infinity`, and no number
(integer or float) that is integer-valued with `abs(x) > 2**53 - 1`. **Check this yourself,
before calling your JCS library**: at least one maintained JCS implementation refuses a plain
too-large integer but silently *rounds* a too-large integer-valued float instead of refusing it
(for example `float(2**60)` re-serializes as `1152921504606847000`, not the true value), which
would let two different `args` values hash to the same digest. `args_integer_beyond_safe_range`
and `args_float_beyond_safe_range` are vectors for this (a plain JSON number, well-formed by any
standard parser, that must still be refused). `NaN` and `Infinity` are **not** vectors, because
neither is valid in standard JSON at all; they are instead a direct test in `test_vectors.py`
(`test_args_digest_rejects_nan`, `..._infinity`, `..._integer_valued_float_beyond_safe_range`).
Another language's implementation must enforce the same I-JSON limit itself; JCS libraries differ
in how much of it they already catch.

This changes the digest bytes for any `args` that were not already canonical under the old
recipe (most existing vectors use plain integers and are unaffected; regenerating produced a
byte-identical `vectors/` except for the two vectors noted above whose *expected error code*
changed because of the grammar, not the digest). A proof signed under the pre-v0.2 recipe does
not verify under this one.

## nbf and the proof lifetime cap (v0.2+)

Both token types may carry an optional `nbf` (not valid before), an integer like `iat`/`exp`. If
present and more than 5 seconds in the future, the verifier must refuse with `not_yet_valid`
(the same code as a future `iat`): see `link_nbf_in_future` and `proof_nbf_in_future`.

A proof's `exp - iat` may not exceed **300 seconds**; a longer-lived proof is `malformed`. See
`proof_lifetime_too_long` (301 seconds, refused) and `proof_lifetime_exactly_300_ok` (exactly
300, the limit itself, not past it).

## Token rules the verifier must follow

- Algorithm is EdDSA (Ed25519) only. Reject `alg: none` and anything else (`malformed`).
- Header `typ` is `al-delegation+jwt` for records and `al-proof+jwt` for proofs. The header may
  hold **only** `alg` and `typ`: any other field (`kid`, `jwk`, `jku`, `x5u`, `x5c`, `crit`, ...)
  is `malformed`, because those can change how a key is chosen or how the token is read.
- Each of the three token segments must be canonical unpadded base64url: only `A-Z a-z 0-9 - _`,
  no `=`, and exactly the spelling that encoding the decoded bytes would produce. The last
  character of a segment can often be changed without changing the decoded bytes; because `prev`
  and `chain` hash the token *text*, two spellings of one token must not both be valid. A
  non-canonical segment is `malformed`. Do not rely on your JWT library for this; check it yourself.
- Claim types are exact, and a mismatch is `malformed`: `cnf`, `prev` (records) and `args`,
  `chain`, `ath` (proofs) are plain strings; `iss` and `sub` (records) and `iss`, `aud` (proofs)
  must also match the agent-id grammar above; `tool` (proofs) and every entry of `scope`
  (records) must also match the tool-id grammar above; `nonce` is a non-empty string; `iat`,
  `exp`, `max_depth` and `nbf` (where present) are integers. A root `iss` that is not a string is
  `malformed` (it is checked before the trust-anchor lookup). Missing required claims are
  `malformed` too. Unknown extra claims are ignored.
- A record's `prev` is base64url SHA-256 of the previous record's full token text. The root has none.
- A proof's `chain` is that digest of the last record. Its `args` is base64url SHA-256 of the RFC
  8785 JCS canonicalization of the arguments (see "Args: RFC 8785 JCS and I-JSON" above).
- A proof carries `aud`, the id of the server it is for. It must match the agent-id grammar (else
  `malformed`) and equal the verifier's own id (else `wrong_audience`). If your JWT library checks
  `aud` by itself, turn that off and compare it yourself, or you will get the wrong error code.
- `scope` must be a list of strings, matched by exact name, each matching the tool-id grammar
  above. A single string, a list with a non-string, a list with a string outside the grammar, or
  anything else, is `malformed`. (A bare string would turn "is the tool allowed?" into a
  substring test: scope `"read_issue_delete_repo"` would wrongly allow `delete_repo`.) `"*"` can
  never be a scope entry (it is not in the tool-id grammar) or a tool name.
- A record may carry `max_depth`, an integer >= 1: the most records allowed in the whole chain.
  It can only shrink. Leaving it out below a parent that set it counts as raising it.
  Exceeding it is `depth_exceeded`.
- **`scope_widened` covers any widening of a limit except expiry**, so it is also the answer when a
  hop raises (or drops) `max_depth`. Expiry has its own code, `expiry_widened`.
- `cnf` (the public key a record hands to its delegate) must be a string of `A-Z a-z 0-9 - _` only,
  no padding, that decodes to exactly 32 bytes. Anything else is `malformed`. Do not use a lenient
  decoder: Python's `urlsafe_b64decode` silently drops bad characters and also accepts `+` and `/`
  as `-` and `_`, so two different strings could name the same key.
- **Public keys** (a record's `cnf`, and a server's trust anchors) must be keys that libsodium
  accepts. In one line: **reject keys that libsodium's `crypto_core_ed25519_is_valid_point`
  rejects.** That covers bytes that are not a point on the curve, non-canonical encodings
  (y not below p), small-order points (all zeros, the identity point, ...) and points with a
  torsion component ("mixed order"). Result: `malformed`; a bad trust anchor is `malformed` too.
  We use PyNaCl (a libsodium binding) and write no curve code of our own. If your language has no
  libsodium binding, the equivalent is: refuse unless the point is canonical, on the curve, not of
  small order and in the prime-order subgroup.
  **This is stricter than plain RFC 8032 verification**, which accepts a mixed-order public key;
  we refuse it, matching libsodium. See `cnf_has_a_torsion_component` (the key comes from the
  ed25519-speccheck test set, README table row 3).
- A JSON object that repeats a key, in the header or the payload and at any depth, is `malformed`.
  (Two parsers could keep different copies, for example the first and the last `scope`.)
- Size limits, checked before any parsing: a token longer than 8192 characters, or links whose
  total length is more than 65536 characters, is `malformed`. A length exactly at the limit is
  fine; the proof is not counted in the 65536. See `chain_just_under_64kb` and `chain_larger_than_64kb`.
- Signatures: only EdDSA. A signature whose S is not reduced (S >= L, the RFC 8032 rule) is refused
  by a strict verifier: `bad_signature` (`signature_s_not_reduced`). A signature that is empty or
  missing is `malformed`; one cut short is `bad_signature`.
- Tool names are compared exactly, with no case folding or Unicode normalisation (see
  `tool_name_case_variant_not_in_scope`). A non-ASCII look-alike (for example a Cyrillic "е" in
  `delete_repo`) usually fails the tool-id grammar first (`malformed`, see
  `homoglyph_tool_name_refused`); an ASCII case variant passes the grammar but is still a
  different exact string: `tool_not_in_scope`.
- Optional token binding: a proof may carry `ath` = base64url(sha256(access token)), the same recipe
  as DPoP (RFC 9449). If the verifier is given an access token, `ath` must be present (else
  `proof_not_bound`), a string (else `malformed`) and equal to that digest (else `proof_not_bound`).
  If no token is given, `ath` is ignored (but if present it must still be a string, like every claim).
  With `require_token_binding`, no token means `proof_not_bound`.
- Integer claims (`iat`, `exp`, `max_depth`, `nbf`) must be real integers. A JSON boolean, a
  float or a string is `malformed`. (In Python `True` is an int, so check the type exactly.)
- The same agent id may not appear twice in a chain, and the root counts: `broken_link`.
- Clock skew allowed: 5 seconds, on the "issued in the future" check (`iat`, and `nbf` if
  present) only.
- A token (link or proof) whose `exp` is not later than its `iat`, or than its `nbf` if
  present, is `malformed` (from 0.3.0). Check this after the two "in the future" checks and
  before expiry.
- Expiry check: `exp <= now` is expired.
- A proof's `exp - iat` may not exceed 300 seconds (a constant, not a claim): a longer-lived
  proof is `malformed`. See "nbf and the proof lifetime cap" above.
- The replay cache key is a `(signer, nonce)` pair, never a joined string (joining would let
  signer `"a:b"`, nonce `"c"` collide with signer `"a"`, nonce `"b:c"`). An entry is forgotten
  once its own proof's `exp` (plus the clock skew) has passed, so memory stays bounded.

The full claim list is in `src/agent_lineage/records.py` (top docstring).

## Keys

All keys are **test keys** derived from `sha256("agent-lineage-test-key:<name>")`. Anyone can
recompute them. Only public keys appear in these files. Never use them for anything real.

## Regenerating

    python tools/gen_vectors.py

The output is byte-identical every time. `tests/test_json_vectors.py` fails if the files drift
from the generator.

## Running them (Python)

    python -m pytest -q tests/test_json_vectors.py

*Written with Claude's help and reviewed by the maintainer.*


## Trust anchors

An anchor entry in object form:

```json
{"user": {"keys": [{"key": "<base64url>", "not_after": 1800003600}, {"key": "<base64url>"}],
          "max_scope": ["read_issue", "post_comment"]}}
```

- **Several keys, rotation.** The root link may be signed by any listed key that has not expired. A key is expired when `not_after <= now` (the same rule as `exp`). A root signed by an expired key is `unknown_root`, and so is any root when every key has expired. If a live key exists but none of the live keys verifies the root, it is `bad_signature`. An expired key is never used to accept.
- **`max_scope`** caps the **root link's** scope, like X.509 name constraints. A root scope that is not a subset is `scope_widened`. Names are matched exactly; `"*"` is not a wildcard.
- **Bad shapes are `malformed`:** the entry is not a string or object, `keys` is missing, not a list or empty, a key entry is not an object, a key is unusable (same rules as `cnf`, see below), `not_after` is not a real integer (a boolean or a string is refused), `max_scope` is not a list of strings, or **any unknown field** appears (so a typo like `max_scopes` cannot silently switch the ceiling off).
- A broken entry only matters when a chain uses it (the verifier checks lazily). A server should still check all of them at startup; the Python reference does this in `load_trust_anchors`.

## Identity check

`allowed_identities` models an optional hook, `identity_check(sub, cnf) -> bool`, called for every link **after** that link passed all the other checks. It must return exactly `true` to accept. Anything else, or an error inside the hook, is `wrong_signer`. This is how a verifier says "I know this agent": a valid signature only proves who signed, not that the delegate is someone you want. `fooled_delegation_unknown_agent.json` shows the case it exists for: a trusted agent is tricked into validly delegating to a stranger.

## Source and licence of the borrowed test key

The mixed-order key in `anchor`/`cnf` weak-key vectors comes from the `ed25519-speccheck` test set (`cases.json`, entry 3; README table row 3, "A ord = mixed"): <https://github.com/novifinancial/ed25519-speccheck>. That project is licensed **Apache-2.0** (its `LICENSE` file and `Cargo.toml`), which allows reuse and redistribution with attribution. This repository is Apache-2.0 too. Only the public key bytes are used, as a test input.
