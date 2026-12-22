# DFMEA: the verifier, its bindings, and what surrounds them

A Design Failure Mode and Effects Analysis of agent-lineage: the verifier core
(`verify.py`), issuing (`records.py`), trust anchors (`anchors.py`), the replay cache, the
audit log, the MCP binding, the gRPC binding, the vectors/harness tooling, and the
project's dependencies. It follows the AIAG-VDA 7-step shape (planning and scope; structure
analysis; function analysis; failure analysis; risk analysis; optimisation; results
documentation), adapted for a security verifier rather than a manufactured part.

This file is drafted with Claude Code and reviewed by the maintainer; it is not generated
from the code by a script, and its ratings and prose are judgment, not test output, so they
can drift. Two things about it are checked by a test, nothing more:
`tests/test_claims.py::test_counts_in_readme_and_claims_match_reality` recomputes this
file's row count (lines shaped like `| V1 |`, `| CLK2 |`, and so on) and asserts that
`README.md` and `docs/claims.md` cite that same number; and
`tests/test_claims.py::test_every_claims_evidence_reference_exists` confirms that wherever
`docs/claims.md` points into this file, the thing pointed at still exists. No test checks
that a row's S/O/D rating, its Action Priority, its "current control" citation, or its
prose is still accurate. See "Keeping this honest" for how to manually re-check it.

A record of what changed as a direct result of this analysis is in "Gaps found and closed
during the v0.1 analysis" at the end, kept separate from the rating tables so the tables
read as a description of the system as it stands today, not as a diff.

**Version:** v0.1 -- **Date:** 2026-12-22

**In five lines:** This is a row-by-row look at how agent-lineage's verifier, its two
transport bindings, and the tooling around them could fail -- not just a list of what they
are meant to do. 57 rows are rated for severity, occurrence and detection, then given an
Action Priority (High/Medium/Low). Four real bugs were found and fixed (see "Gaps found and
closed during the v0.1 analysis"): the replay-cache race (`R1`) and the clock-jump replay
gap (`CLK2`) are mutation-confirmed; the audit-log crash (`AU1`) and the deep-nesting
`RecursionError` (`RM1`) are each proven by a test that fails before the fix and passes
after, but score below the severity this file runs mutation checks on, so neither was run
through one. Two gaps (`R4`, the replay cache's amnesia on restart; `CLK2`, scored Medium
even after its fix) are real, open or partly-open risks, not oversights -- each is
explained in its own row.

**Legend, in plain words** (full detail in "Rating scales" and "Action Priority rule" below):
- **Severity (S):** how bad it is if this failure actually happens -- 10 means an invalid
  chain or proof gets accepted.
- **Occurrence (O):** given the controls already built, how likely the failure's cause is
  to actually occur -- not how often someone tries, but how often an attempt still gets
  through.
- **Detection (D):** if this protection ever regressed, would something catch it, and how
  directly -- 1 means a named test, confirmed by mutation testing, would fail immediately.
- **Action Priority (AP):** High, Medium or Low -- our own rule, not the official AIAG-VDA
  table, combining S, O and D so a severe-but-well-defended row can rank Low, and a
  moderate-but-undefended row can still outrank its raw numbers.

## 1. Planning and scope

In scope: everything a request to `verify_invocation` (or a binding wrapping it) actually
touches, plus the things around it that could make a correct verifier still fail in
practice -- concurrency, the clock, dependency upgrades, resource limits, and
misconfiguration. Out of scope (unchanged from `docs/threat-model.md`): prompt injection,
transport-layer confidentiality (TLS), tool-poisoning, and anything already listed there as
"not this project's job".

Both attacker-caused and non-attacker-caused failure modes are covered; a row says which
kind it is through its cause.

### Rating scales

**Severity (S), 1-10 -- what happens if this failure mode actually occurs:**

| S | Meaning |
|---|---|
| 10 | A forged, widened, or otherwise invalid chain/proof is **accepted**: the core guarantee is broken and an attacker gets to act. |
| 9 | Any other way a call that should be refused is silently allowed through, or an attacker's identity/scope is misattributed. |
| 8 | Correct refusal, but something sensitive (a token, an argument) leaks into a log, error, or exception. |
| 7 | Correct refusal, but the wrong error code, an inconsistent error path, or a caller-visible crash instead of a clean refusal. |
| 6 | Availability impact with a real but bounded blast radius (one call, one connection). |
| 4-5 | Availability impact that is clearly recoverable, or a real but intentional, documented trade-off. |
| 2-3 | A cosmetic or developer-experience problem; no security or availability effect. |
| 1 | No observable effect outside tests. |

**Occurrence (O), 1-10 -- how likely this failure mode's cause is to actually occur, GIVEN
the prevention controls already built into the design** (a lock, a grammar check, a
monotonic-clock eviction rule). This is **not** "how often does someone try it" (assume
constant attempts, as Severity already does); it is "how likely does such an attempt still
get through today's prevention and actually happen." **Occurrence and Detection cover two
different halves of a failure mode's defence: Occurrence asks whether prevention stops the
cause from occurring at all; Detection, below, asks whether a test, vector or monitor would
notice if that prevention ever failed.** A row can therefore have D=1 (a named,
mutation-confirmed test proving the control works today) while still scoring O=2 rather
than O=1, when the prevention control itself, though it works today, is intricate enough
that a careless future change could plausibly weaken it without anyone noticing -- see
CLK2's dual-clock-source eviction tracking and AU1's catch-and-substitute audit fallback
below, next to R1's `threading.Lock`, about as simple and foolproof a prevention mechanism
as exists.

| O | Meaning |
|---|---|
| 1 | A simple, deterministic check enforces this; very unlikely anything slips through. |
| 2 | Enforced, but by logic complex enough that a future refactor could plausibly break it unnoticed. |
| 3 | Depends on a condition outside this code's direct control (timing, configuration, the clock) that commonly occurs in real deployments. |
| 4-5 | The condition is close to the default path (ordinary concurrent load, an unconfigured option, the out-of-the-box setting). |
| 6+ | Essentially guaranteed under normal operation. |

**Detection (D), 1-10, higher = harder to detect -- would a regression of this protection
be caught, and how:**

| D | Meaning |
|---|---|
| 1 | A vector or a named unit test exercises exactly this; a regression fails CI immediately. **Claimed only where that has actually been demonstrated by mutation testing** (see "Mutation-checked" column below), not from reading the code and assuming the test would catch it. |
| 2 | Either covered indirectly (a broader test would fail as collateral damage), or a direct-looking test exists but mutation testing has not yet confirmed it actually depends on this specific control. |
| 3-4 | Covered by the test suite's general shape (fuzzing, property tests) but no direct, named assertion. |
| 5-7 | No test; a human reviewing the code might notice. |
| 8-10 | No test and no runtime signal either: silent, in production too. **"No control."** |

**Mutation-checked** (new column, every S>=9 row): **yes** means a named test was
confirmed, directly, to fail when the specific control this row cites was removed or
inverted in a scratch copy of the code, and to pass again once restored. **not yet** means
either the mutation was tried and the named test kept passing anyway (because a separate,
independent control in the same call path also blocks the attack -- a defense-in-depth
finding in its own right, not a false claim of coverage), or no clean single-line mutation
exists to try. **n/a** means there is no control to mutate at all (the row is already
scored "no control"), or the control is a third-party cryptography library's own code,
which this project's own rules say never to reimplement or patch for testing. **D is set
to 1 only where this column says yes; everywhere else among S>=9 rows it is capped at 2**,
even where the underlying protection is probably real, until it has actually been
demonstrated rather than assumed.

### Action Priority rule

**AP-style rule inspired by AIAG-VDA, not the official table** (we do not have the official
AP table and must not copy it; this is our own, documented here):

```
if S >= 9:
    High   if D >= 7  or  O >= 4
    Medium if D >= 4  or  O >= 3
    Low    otherwise
elif S in 7..8:
    Medium if D >= 6  or  O >= 4
    Low    otherwise
else:  # S <= 6
    Low
```

A severe (S>=9), well-tested (D low), rare (O low) failure mode stays Low: the point of AP
over RPN is that a catastrophic failure mode that has genuinely, verifiably been closed off
should not keep demanding attention forever. RPN = S x O x D is still given, per row, as the
classic reference figure -- it does not drive the AP column, and the two sometimes disagree
sharply (see `RM1` and `G6` below): a severe-but-capped, well-detected issue can have a big
RPN and a Low AP, and that disagreement is expected, not a bug in the rating.

### High-AP rows

| ID | Failure mode | Why |
|---|---|---|
| **R4** | Process restart loses all replay-cache memory; a call "replayed" before restart succeeds again just after. | S9, O2, D8: no control today (no persistence), a genuine double-execution risk, and nothing catches it. Needs a new feature (shared/persistent replay store), not a bug fix -- tracked in `docs/ROADMAP.md`. |

**What:** `R1` (the replay race) is Low, after its fix.
**Why it matters:** `R4` is the one High-AP row standing in the whole project.
**Where:** R1's fix is written up under "Gaps found and closed during the v0.1 analysis."

### Medium-AP rows

| ID | Failure mode | Why |
|---|---|---|
| **A5** | `max_scope` (or the anchor set) configured too wide by the deployer. | S7, O4, D6: a legitimate deployer choice, not a code bug -- no control is possible at the code level, only better documentation. |
| **CLK2** | A clock jump forward far enough to evict a nonce's replay-cache entry, followed by a jump back into that proof's still-valid window, lets the proof be replayed. | S9, O3, D1: fixed and mutation-confirmed, but still Medium -- the AP rule's `O >= 3` branch keeps a row at Medium regardless of D, because O measures how realistic the *triggering condition* (a real clock manipulation) is, which the fix does not change; only the control that catches it once it happens does. |

`A5` and `CLK2` are the two standing Medium-AP rows in the whole project.

### S >= 9 rows (every one, regardless of AP)

`V1, V2, V3, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V17` (verifier core), `CLK2`
(clock behaviour), `R1 (before its fix), R2, R4` (replay cache), `A1, A2, A3` (trust
anchors), `M2` (MCP binding), `G1, G2, G3, G4` (gRPC binding), `DEP2` (PyNaCl/libsodium).
26 rows total. `R4` (High) and `CLK2` (Medium, even though fixed -- see its own row) are
the only two rows not at Low. Every Low row among these is exactly the core invariants a
delegation verifier exists to enforce, each with a direct, named test or vector --
confirmed by mutation testing for most of them (see each row's "Mutation-checked" column;
three rows -- `V1`, `V5`, `G4` -- turned out, on actually trying the mutation, to be
protected by a second, independent control rather than by the one line originally cited,
which is noted in their own rows rather than papered over).

## 2. Structure analysis

| Component | What it is |
|---|---|
| Verifier core (`verify.py`) | Decode, per-claim-type checks, signature check, chain walk, narrowing rules, time checks, binding checks, the `identity_check` hook. |
| ReplayCache (`verify.py`) | In-process seen-nonce store with eviction. |
| Issuing (`records.py`) | Builds Delegation Records and Invocation Proofs; `args_digest` (JCS + I-JSON walk); `digest()` (plain sha256, used for `prev`/`chain` and the gRPC raw-bytes binding). |
| Trust anchors (`anchors.py`) | Loads and validates `{id: {"keys": [...], "max_scope": [...]}}`; key rotation and `not_after`. |
| MCP binding (`mcp_binding.py`) | Extracts chain/proof from `_meta`, resolves the access token, calls the verifier, writes the audit record. |
| gRPC binding (`grpc_binding.py`) | Same, over gRPC metadata; also handles streaming refusal and the raw-bytes args digest. |
| Audit log | `safe_audit_write` (shared, `verify.py`), used by both bindings. |
| vectors/ + harness | `gen_vectors.py`, `run_external.py`, `reference_runner.py`, the Java runner -- the tooling that proves the rules above, which can itself fail to prove anything. |
| Dependencies | PyJWT, PyNaCl/libsodium, `rfc8785`, `grpcio`, `mcp`. |

## 3. Function analysis

- **Verifier core**: accept a chain+proof pair only if every narrowing, binding, freshness,
  and identity rule holds; refuse everything else with one of the 14 fixed codes; never
  raise anything else.
- **ReplayCache**: tell the truth about whether a `(signer, nonce)` pair has been seen
  before, exactly once, even under concurrent callers; forget entries only once they can no
  longer matter.
- **Issuing**: produce tokens whose digests another correct implementation, in another
  language, would compute identically from the same logical input.
- **Trust anchors**: be the one source of "who may start a chain," with keys that can
  rotate and expire without a window where either the old or the new key is wrongly
  trusted.
- **MCP / gRPC bindings**: get the chain and proof off the wire, bind the proof to the
  literal thing the handler is about to do, and never let a binding-specific wire detail
  (headers, metadata, protobuf bytes) change what the verifier itself decides.
- **Audit log**: record who did what, when, accepted or refused, with no secret ever in it,
  and never let writing that record change whether the call succeeds.

## 4-5. Failure analysis and risk analysis

### Verifier core

| ID | Failure mode | Effect | Cause | Control | S | O | D | Mutation-checked | AP | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| V1 | `alg: none`/HS256/RS256/ES256 accepted | Forged chain accepted | Algorithm not pinned to EdDSA | `_decode`'s own header check plus PyJWT's `algorithms=["EdDSA"]` allow-list, vectors `alg_*`, `tests/test_jwt_attacks.py` | 10 | 1 | 2 | **not yet** -- removing only `_decode`'s own pre-check does not let the attack through: PyJWT's `algorithms=` allow-list independently blocks it. Also widening *that* allow-list to accept HS256 still does not produce an accept; it produces an uncaught `TypeError` instead (PyJWT tries to use the Ed25519 public-key object as an HMAC secret), because that crash path is in PyJWT/`cryptography`'s own code, not something this project may patch to test under its no-custom-crypto rule. | Low | 20 |
| V2 | Stripped/empty/truncated signature accepted | Forged chain accepted | Signature not actually checked | PyJWT's own check, vectors `signature_*` | 10 | 1 | 2 | **n/a** -- the control is entirely inside PyJWT/`cryptography`'s own signature verification; there is no line of this project's own code to mutate without writing custom crypto, which the project's rules forbid. | Low | 20 |
| V3 | Header field (`kid`/`jwk`/`jku`/`x5u`/`crit`) lets an attacker steer key selection | Forged signer accepted | Extra header fields not refused | `_HEADER_FIELDS` allow-list, vectors `header_has_*` | 9 | 1 | 1 | **yes** -- disabling the allow-list check made `tests/test_json_vectors.py::test_vector[header_has_jwk_on_proof]` fail; restoring it made the test pass again. | Low | 9 |
| V4 | Duplicate JSON key (e.g. `scope` twice) read differently by us vs. another implementation | Cross-implementation disagreement on what was signed | `json.loads` keeps the last key by default | `_object_without_duplicates`, vectors `duplicate_key_*`, `test_fuzz.py` corpus | 8 | 3 | 1 | n/a (S<9, outside this file's mutation-check scope) | Low | 24 |
| V5 | Non-canonical base64url segment (same bytes, different spelling) defeats a `prev`/`chain` digest check | Chain splice goes undetected | Lenient base64 decoding | `keys.b64u_decode_strict`, vectors `token_signature_alias_spelling_*` | 9 | 1 | 2 | **not yet** -- disabling `b64u_decode_strict`'s canonical check did not let either vector through. The link-level vector is still caught by the `prev`/`chain` hash-of-text comparison (an independent control). The proof-level vector -- which has no such digest to fall back on -- is still caught, but by `cryptography`'s own signature verification rejecting the re-spelled bytes as invalid padding, one level below this project's own code. | Low | 18 |
| V6 | Weak/invalid/small-order/torsion Ed25519 key accepted as `cnf` or anchor | Forged delegate accepted | Key not validated as a real curve point | libsodium `crypto_core_ed25519_is_valid_point` via PyNaCl, 15 `cnf_*`/anchor vectors | 10 | 1 | 1 | **yes** -- disabling the point-validation check made `tests/test_json_vectors.py::test_vector[cnf_is_the_all_zero_key]` fail; restoring it made the test pass again. | Low | 10 |
| V7 | Scope widened at a hop | Over-privileged delegate | Narrowing check missing/wrong | `set(scope) <= set(parent["scope"])`, vectors `scope_widened*` | 10 | 1 | 1 | **yes** | Low | 10 |
| V8 | Expiry widened at a hop | A delegate outlives its parent's grant | Narrowing check missing/wrong | `claims["exp"] > parent["exp"]` check, vector `expiry_widened` | 10 | 1 | 1 | **yes** | Low | 10 |
| V9 | `max_depth` raised, or dropped and silently treated as unlimited | Chain allowed deeper than intended | Narrowing check missing/wrong | verify.py's `max_depth` narrowing block, vectors `max_depth_claim_*` | 9 | 1 | 1 | **yes** | Low | 9 |
| V10 | Spliced/dropped/looped chain (same agent twice, wrong issuer, borrowed link) | A chain that was never actually signed end-to-end is accepted | `prev` digest or subject-dedup check missing | `prev` hash check, `subjects` list, vectors in threat-coverage group E | 10 | 1 | 1 | **yes** -- disabling the same-agent-twice check made `tests/test_json_vectors.py::test_vector[same_agent_twice]` fail. | Low | 10 |
| V11 | Grammar bypass on an id/tool name (injection chars, homoglyph, CRLF, oversized name) | Injection or a look-alike name treated as the real one | Regex allow-list missing or wrong | `_AGENT_ID_RE`/`_TOOL_ID_RE`, the injection corpus, `test_fuzz.py` (2000 examples/property) | 9 | 1 | 1 | **yes** | Low | 9 |
| V12 | `"*"` treated as a wildcard | Over-granted scope | Grammar accidentally allows `*` | `*` fails the tool-id grammar on purpose, vector `star_scope_is_not_a_wildcard` | 10 | 1 | 1 | **yes** | Low | 10 |
| V13 | Proof not actually bound to chain/args/audience/tool | A proof signed for one call is accepted for another | A binding check missing or comparing the wrong digest | `p["chain"]`/`p["args"]`/`p["aud"]`/`p["tool"]` compares, vectors `proof_not_bound_*`, cross-binding tests in `tests/test_grpc_binding.py` | 10 | 1 | 1 | **yes** | Low | 10 |
| V14 | `identity_check` hook exception treated as "allowed" | A caller the hook meant to refuse gets through | Exception swallowed instead of refusing | `_identity_ok`'s try/except -> `WRONG_SIGNER`, `tests/test_anchors_identity.py` | 9 | 1 | 1 | **yes** | Low | 9 |
| V15 | `True`/`False` accepted where an int claim (e.g. `max_depth`) is expected | A boolean silently becomes 0/1, bypassing an intended limit | `isinstance` used instead of `type(x) is int` | `type(x) is int` checks throughout, vectors `max_depth_claim_boolean`/`exp_is_boolean` | 8 | 1 | 1 | n/a (S<9) | Low | 8 |
| V16 | Deeply nested token **header or payload** (crafted raw, not via our own signer) crashes the parser | One request fails with an uncaught `RecursionError` instead of a clean refusal | `json.loads` with `object_pairs_hook` recurses per nesting level | `except (ValueError, RecursionError)` in `_parse_strict`, `tests/test_deep_nesting.py` | 5 | 1 | 1 | n/a (S<9) | Low | 5 |
| V17 | `exp`/`iat`/`nbf` boundary (exactly-now, 1 second past skew) mishandled | A token accepted one tick too early/late, or refused one tick too soon | Off-by-one at the `SKEW` boundary | `_time_ok`, vectors `exp_is_boolean`/`expired_link`/`not_yet_valid`, anchor `not_after` boundary tests | 9 | 1 | 1 | **yes** -- disabling the expiry check made `tests/test_json_vectors.py::test_vector[expired_link]` fail. | Low | 9 |
| V18 | A single claim value (not nested, just very long) exhausts memory or parsing time | Oversized input processed at cost disproportionate to its meaning | No length cap on a claim | Agent/tool-id grammar's 128-char cap, `MAX_TOKEN_CHARS`/`MAX_CHAIN_CHARS`, vectors in threat-coverage group I | 5 | 1 | 1 | n/a (S<9) | Low | 5 |

**What we checked:** V1's mutation (above) surfaced one case, reachable only by mutating
the code itself, where a dependency (PyJWT, via `cryptography`) could raise something other
than `VerificationError` or `jwt.PyJWTError`. That prompted a wider question: does any
*reachable* call into PyJWT, PyNaCl, `cryptography`, `rfc8785` or `json` inside
`verify_invocation` ever let an exception other than `VerificationError` escape, given real
attacker-controlled input (not a mutated allow-list)?

**What we found:** Every call site was read against the installed versions (PyJWT 2.15.1,
`rfc8785` 0.1.4). The hardcoded `algorithms=["EdDSA"]` in `_decode` is never derived from
the token's own header, so the V1 `TypeError` cannot occur via any input a caller controls.
PyJWT's own `_validate_iss`/`_validate_sub`/`_validate_jti` (which run by default even
though we do our own `iss`/time/audience checks) only ever raise `PyJWTError` subclasses,
already caught. `keys.public_from_b64` and `anchors.parse_anchor` only ever raise
`ValueError`, already caught at every call site. The one call worth real scrutiny is
`records.args_digest`, which hands the live, caller-supplied `args` dict to
`rfc8785.dumps`: a value `rfc8785` cannot serialise (a `set`, raw `bytes`, an arbitrary
object -- none of which `_reject_unsafe_numbers` itself rejects, since it only recognises
bool/float/int/dict/list) raises `rfc8785._impl.CanonicalizationError`. Checked directly:
`CanonicalizationError` **is** a `ValueError` subclass, so `verify_invocation`'s `except
ValueError as exc: raise VerificationError(ErrorCode.MALFORMED, ...)` around the
`args_digest` call already catches it -- confirmed empirically by calling
`verify_invocation` with `args={"x": {1, 2, 3}}` and getting a clean `malformed` refusal,
not a crash.

**Why it matters:** The property holds today for every path checked. The existing proof of
the *general* version of this property is
`tests/test_fuzz.py::test_random_claims_and_headers_never_crash` and
`test_well_typed_edits_never_crash_and_only_valid_chains_pass` (2000 examples each;
`refused_with`'s own docstring is explicit: "Any other exception propagates (= failure)",
so either test would itself fail, not just the assertion inside it, if a dependency ever
let something else through). But both fuzz tests always call `verify_invocation` with the
SAME fixed `args=ARGS` dict (`{"id": 7}`); neither, nor any other existing test, fuzzes the
*Python type* of the live `args` parameter itself.

**What we did:** `tests/test_vectors.py::test_verify_invocation_refuses_non_json_safe_args_cleanly`
(parametrized over a set, raw `bytes`, NaN, Infinity, an int beyond `2**53 - 1`, a plain
custom object, and a dict with a non-string key) calls `verify_invocation` itself, not just
`args_digest`, with a validly-signed proof and each of these as the live `args` argument, and
asserts a clean `malformed` `VerificationError` every time -- pinning down what was an
unasserted detail of `rfc8785`'s exception hierarchy, so a future `rfc8785` upgrade that
changes what it raises is now caught immediately instead of silently reopening this
path. Mutation-checked: removing the `except ValueError` around the `args_digest` call in
`verify.py` makes all seven cases fail with an escaped `rfc8785._impl.CanonicalizationError`;
restoring it, all seven pass again. (`args_digest` itself was left catching only
`RecursionError`, per the plan's second option above, since the broader guard already lives
at the one call site that needs it, in `verify.py`; widening `args_digest`'s own `try` as well
would duplicate that guard without changing what either caller sees.)

### Clock behaviour

| ID | Failure mode | Effect | Cause | Control | S | O | D | Mutation-checked | AP | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| CLK1 | Clock steps backward (NTP correction, VM pause/resume) | A replay succeeds, or the cache is corrupted, around the jump | Time-dependent logic assumes a monotonic clock | `tests/test_clock_jump.py`, using the existing injectable `now=`/`clock=` parameter on `verify_invocation` and both bindings | 8 | 2 | 1 | n/a (S<9) | Low | 16 |
| CLK2 | A clock jump forward far enough to evict a nonce's replay-cache entry, followed by a jump back into that proof's still-valid window, let the original proof be replayed | A call that should be refused as `replayed` was silently accepted | `ReplayCache.check_and_add`'s eviction sweep used to key purely on the wall-clock `now` argument (`when <= now`), which assumed `now` only moves forward between calls; a forward-then-backward jump defeated that assumption | **Fixed.** Eviction is now driven by a monotonic clock, never by `now` alone: at insertion, `ReplayCache` records how much longer an entry has left (`forget_after - now`) and the monotonic reading at that moment, and only evicts once that much real time has actually elapsed. A wall-clock-only forward jump no longer evicts anything, so stepping the clock back afterward cannot resurrect a replay. `tests/test_clock_jump.py::test_forward_then_backward_jump_no_longer_lets_a_replay_through` asserts the correct (refused) behaviour and now passes; two further tests (`test_backward_jump_alone_never_evicts_an_entry_that_still_has_time_left`, `test_forward_jump_alone_with_real_time_elapsed_still_evicts_correctly`) separately confirm neither jump alone breaks anything, in either direction. | 9 | 2 | 1 | **yes** -- `tools/mutation_pass.py`'s `CLK2` entry reverts `check_and_add` to the old wall-clock-only eviction in a scratch copy; both of the tests above then fail, and pass again once restored | Low | 18 |

**What (CLK1):** No code change was needed. The existing design (comparing against the
*token's own* `iat`/`exp`/eviction-time fields, never "time since we last checked") already
behaves safely under a backward jump: a replay right after a backward jump is refused as
`not_yet_valid` instead of `replayed`, and the cache's eviction cannot be tricked into
evicting something early by a *smaller* `now`.

**What (CLK2):** A genuine, confirmed gap, now fixed. `ReplayCache` gained one new,
optional, defaulted constructor field, `monotonic_clock` (default `time.monotonic`), so a
test can inject a controllable fake clock; every existing public signature --
`ReplayCache()`, `check_and_add(key, forget_after, now)`, and every call site in
`verify_invocation` and both bindings -- is unchanged. Of three remediation options
considered, this is the one that uses a monotonic clock for eviction bookkeeping
specifically, keeping wall-clock `now` for `iat`/`exp`/`nbf`, which must stay wall-clock
since they are compared against token claims from other processes; it does not require
changing `verify_invocation`'s own signature, since the monotonic reading is sourced from
the `ReplayCache` instance itself rather than threaded through as a new parameter.

**Why it still shows Medium, not Low:** The AP rule's `S >= 9` branch is Medium whenever
`O >= 3`, regardless of D, and O here describes how realistic a genuine clock manipulation
is in the field (NTP corrections, VM pause/resume) -- which the fix does not change. Only D
changed, from "a test tracks this known-open gap" to "a genuine, mutation-confirmed
control." This is intentional: a row like this is meant to keep demanding a little
attention even once well-defended, because the trigger itself stays plausible. Contrast
`R4` below, whose own trigger (a process restart) is also plausible but has no control at
all, which is why it is High rather than Medium.

**What's still open:** `R4` (the replay cache has no memory across a restart) is a
separate, still-open gap -- a restart loses every entry regardless of how eviction is
computed, so a replay that would have been caught right before a restart is not caught
right after one. CLK2's fix does not touch this; see R4's own row below and
`docs/ROADMAP.md`.

### ReplayCache

| ID | Failure mode | Effect | Cause | Control | S | O | D | Mutation-checked | AP | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| R1 | Two threads call `check_and_add` with the same `(signer, nonce)` concurrently | Before its fix: both told "not a replay"; the same proof accepted twice. | Check-then-add with no lock (TOCTOU) | A `threading.Lock` around the whole check-and-add step; `tests/test_replay_race.py`, forcing a deterministic interleaving via a test-only hook (`_between_check_and_add`) | 9 | 1 | 1 | **yes** -- `tests/test_replay_race.py` fails with the lock removed (both calls return `True`) and passes with it restored. | Low | 9 |
| R2 | Eviction happens too early (forgets a still-relevant nonce) or too late (never frees memory) | Early: a legitimate narrow-window replay check is skipped. Late: unbounded memory. | Off-by-one in the `when <= now` comparison | `check_and_add`'s eviction logic, `tests/test_clock_jump.py::test_replay_cache_eviction_is_never_triggered_by_a_backward_jump`, existing replay-cache vectors | 9 | 1 | 1 | **yes** -- disabling the eviction sweep (making it a no-op) made the named test fail. | Low | 9 |
| R3 | A flood of proofs with distinct nonces (no reuse) within any `MAX_PROOF_LIFETIME` window grows the cache | Memory grows proportionally to call volume, bounded only by the 300s proof-lifetime cap | No cap on distinct entries, only on reuse of the same one | `MAX_PROOF_LIFETIME` bounds how long any one entry can possibly matter; no control on the flood itself | 6 | 3 | 3 | n/a (S<9) | Low | 54 |
| R4 | Process restarts; its replay-cache memory is gone | A proof "replayed" before restart succeeds again right after | No persistence | None | 9 | 2 | 8 | **n/a** -- there is nothing to mutate; this is already honestly scored "no control." | High | 144 |

**What:** `R3` and `R4` both need a new feature, not a bug fix -- a rate/budget policy hook
for R3, a shared/persistent replay store for R4.
**Where:** `docs/ROADMAP.md` lists "Rate limits per agent and per root" (covers R3) and
"Shared replay store" (covers R4, and explicitly names restart-survival, not just
cross-replica sharing, as the more pressing half of R4).

### Trust anchors

| ID | Failure mode | Effect | Cause | Control | S | O | D | Mutation-checked | AP | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| A1 | Root signed by a key whose `not_after` has passed is accepted | A revoked/rotated-out key still works | `k.live(now)` boundary wrong | vectors `anchor_key_expired`/`anchor_key_expires_exactly_now`, `tests/test_anchors_identity.py` | 10 | 1 | 1 | **yes** -- making `AnchorKey.live` always return `True` made `test_a_key_is_trusted_until_not_after` and `test_an_expired_key_is_never_used_to_accept` both fail. | Low | 10 |
| A2 | Key-rotation overlap mishandled (old key dies too early, or stays trusted too long) | Either a legitimate root briefly fails, or an expired key is still honoured | Rotation window logic wrong | `tests/test_anchors_identity.py::test_rotation_with_an_overlap`, `::test_after_the_old_key_expires_only_the_new_one_works` | 9 | 1 | 1 | **yes** -- the same `live()` mutation above made `test_after_the_old_key_expires_only_the_new_one_works` fail, confirming the "old key stays trusted too long" half of this row. `test_rotation_with_an_overlap` itself keeps passing under this mutation, which is correct and expected: that test only asserts both keys work *during* the overlap, before either expires, so it never exercises the expiry boundary at all -- it is simply not the right test for this specific mutation, not a gap. | Low | 9 |
| A3 | `max_scope` bypassed | A root grants more than its anchor allows | `set(scope) <= anchor.max_scope` check missing/wrong | vectors `anchor_max_scope_exceeded`/`anchor_max_scope_star_is_not_a_wildcard` | 9 | 1 | 1 | **yes** | Low | 9 |
| A4 | Empty/malformed trust-anchor config | **Fails safe**: nothing verifies at all (an operational outage, not a security hole) | Deployer misconfiguration | `load_trust_anchors` validates at startup (`AnchorConfigError`), vectors `anchor_keys_is_empty`/`anchor_keys_is_not_a_list`/`anchor_is_a_number` | 3 | 3 | 2 | n/a (S<9) | Low | 18 |
| A5 | `max_scope` (or the anchor set) configured too wide by the deployer | A root can grant more than was actually intended (still bounded by narrowing below it, but the root grant itself is over-wide) | **Deployer's own policy choice, not a code bug** | None at the code level -- this is a legitimate choice | 7 | 4 | 6 | n/a -- there is no code control to mutate; the only possible action is documentation (see "Operational footguns" below) | **Medium** | 168 |

**What:** The planned IDs `RM4` ("empty anchor list") and `RM5` ("max_scope too wide") are
not used.
**Why:** Both failure modes belong structurally to trust-anchor configuration, not to
resource exhaustion, so they are carried instead as `A4` and `A5` above -- the same failure
mode is never scored twice under two different components.
**What we did:** The numbering simply skips `RM4` and `RM5` rather than being renumbered,
so IDs already cited elsewhere (tests, the roadmap) never have to change.

### MCP binding

| ID | Failure mode | Effect | Cause | Control | S | O | D | Mutation-checked | AP | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| M1 | Access-token source resolution picks the wrong token (explicit arg vs. guard default vs. header) | `ath` bound to the wrong token | Precedence order wrong | Documented precedence in `docs/design-notes.md`, `tests/test_mcp_http.py` (6 tests), `tests/test_mcp_binding.py` | 8 | 1 | 1 | n/a (S<9) | Low | 8 |
| M2 | `_lenient_peek` (best-effort audit-only token read) gets reused for a real security decision | A forged/unverified claim influences `scope`/`identity_check` | A future change wires the audit-only peek into the verification path | `tests/test_lenient_peek_is_audit_only.py`: a structural test that parses both bindings' source with `ast` and confirms every call to `_lenient_peek`, in either file, is textually inside `_refusal_record` (which only builds a log dict) and nowhere near the functions that decide whether a call proceeds | 9 | 1 | 1 | **yes** -- adding a second caller of `_lenient_peek` outside `_refusal_record`, in a scratch copy, made the test fail with the exact function name it found; restoring the file made it pass again. | Low | 9 |
| M3 | Refused-call audit record leaks an argument or token | Confidentiality leak into logs | Record built from the wrong source | `tests/test_mcp_binding.py`'s refused-call JSON-safety test | 8 | 1 | 1 | n/a (S<9) | Low | 8 |
| M4 | The in-process test stand-in `ctx` diverges from real transport header handling, hiding a bug | A header-handling bug ships because the in-process test can't see it | The in-process MCP client cannot set real HTTP headers | `tests/test_mcp_http.py` exercises the real HTTP path end to end specifically to close this gap | 7 | 2 | 2 | n/a (S<9) | Low | 28 |
| M5 | `ProvenanceGuard.require` applied to a function missing `ctx: Context` | Decoration-time `TypeError`, loud and immediate, never a silent skip | N/A -- this is the control working correctly | `require()`'s own `len(ctx_params) != 1` check | 2 | 1 | 1 | n/a (S<9) | Low | 2 |

### gRPC binding

| ID | Failure mode | Effect | Cause | Control | S | O | D | Mutation-checked | AP | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| G1 | Duplicate/case-variant/mixed `-bin`+text metadata key resolved by silently picking one | A spoofed second value is used instead of refusing | Metadata-key handling trusts the first/last match | `_extract_metadata`'s duplicate check, `tests/test_grpc_failure_modes.py` | 9 | 1 | 1 | **yes** -- disabling the duplicate check made both `test_duplicate_provenance_metadata_same_key_is_refused` and `test_both_text_and_bin_versions_of_the_key_is_refused` fail. | Low | 9 |
| G2 | Missing provenance metadata treated as "no provenance required" | An unauthenticated call succeeds | Missing-metadata path not refused | `_extract_metadata`'s `bin_matches != 1` check, `test_no_provenance_metadata_at_all_is_unauthenticated` | 10 | 1 | 1 | **yes** | Low | 10 |
| G3 | A streaming call bypasses verification and reaches the real handler | Unverified call executes | Streaming not detected/refused before dispatch | `intercept_service`'s streaming detection + synthetic `UNIMPLEMENTED` handler, `EchoServicer`'s streaming methods assert if ever reached | 10 | 1 | 1 | **yes** -- disabling the streaming check made both `test_client_streaming_call_is_refused_as_unimplemented` and `test_server_streaming_call_is_refused_as_unimplemented` fail. | Low | 10 |
| G4 | An unknown field added to the request after signing is ignored by the digest | `proof_not_bound` fails to catch post-signing tampering | Digest computed over parsed fields instead of raw bytes | Raw-bytes digest is structural, not incidental (`docs/decisions/0001-...`), `test_unknown_field_added_after_signing_breaks_proof_not_bound` | 9 | 1 | 2 | **not yet** -- the protection here is architectural (the digest is always computed from the raw wire bytes before anything is parsed), not a single `if`/`raise` that can be commented out to demonstrate the gap the way the other rows' controls can. | Low | 18 |
| G5 | Compression changes the digest | Legitimate compressed calls refused (availability only; not a security hole either way) | Digesting post- vs. pre-decompression bytes inconsistently | gRPC decompresses before our interceptor ever sees bytes (confirmed by prototyping), `test_compressed_call_verifies_the_same_as_uncompressed` | 4 | 1 | 1 | n/a (S<9) | Low | 4 |
| G6 | gRPC's own metadata-size limit rejects an oversized chain before our interceptor runs | **No audit record at all** for this attempt -- a real, acknowledged visibility gap, not an accept | Transport-level rejection happens below our code | None (structural: see `docs/decisions/0002-...`); tests confirm the *rejection itself* is clean, but explicitly confirm the *absence* of any audit trail | 5 | 5 | 8 | n/a (S<9) | Low | 200 |
| G7 | Deadline-exceeded / client cancellation mid-call corrupts the replay cache or audit log | A nonce becomes reusable, or the log gets a partial/duplicate entry | Verification and cache-add not atomic with respect to cancellation | `tests/test_grpc_failure_modes.py`'s deadline and cancellation tests, now synchronized on an `Event` the slow handler sets when it starts (removing the earlier sleep-based timing guesswork); each run clean 30/30 times | 7 | 1 | 1 | n/a (S<9) | Low | 7 |
| G8 | Unknown method / wrong service name leaks a verification detail before confirming the method exists | Information disclosure about which methods exist | Metadata examined before checking the method is real | `continuation(...)` returning `None` is passed straight through, untouched, before any metadata extraction; tests confirm `UNIMPLEMENTED` with no audit record | 6 | 1 | 1 | n/a (S<9) | Low | 6 |

**What:** `G6` is flagged explicitly as having no monitoring or system response at the
application layer -- the transport's own rejection is the only signal, and nothing in this
project surfaces it.
**What we did:** Nothing yet; this needs a new integration, not a bug fix. `docs/ROADMAP.md`
lists "Transport-level attempt visibility" -- wiring the server's own gRPC stats (available
from the library, not from us) into whatever metrics the deployer already uses.

### Audit log

| ID | Failure mode | Effect | Cause | Control | S | O | D | Mutation-checked | AP | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| AU1 | Building/writing an audit record raises (bad field, broken handler, full disk) | Before its fix: the exception propagated out of the audit step, replacing the intended refusal with a raw, uncontrolled exception on the refused-call path, or denying an otherwise-legitimate call entirely on the accepted-call path. | `json.dumps(record, ...)` evaluated as a bare argument expression, before any of logging's own internal error-swallowing applies | `verify.safe_audit_write` wraps the whole step; on failure it retries with a minimal fallback record (`event`+`error` only), and never propagates; `tests/test_audit_log_resilience.py` (confirmed to fail without the fix) | 8 | 2 | 1 | n/a (S<9, outside this file's mutation-check scope) | Low | 16 |

**What D=1 covers:** The case the tests directly exercise -- one audit-write failure,
caught and recovered by the fallback.
**What it doesn't cover:** A narrower sub-case the current code already has to handle: if
the fallback write itself also fails, that second failure is swallowed silently
(`safe_audit_write`'s own code: `except Exception: pass` with nothing after it). For that
specific sub-case there is no test and no runtime signal at all -- its own detection score
is 8-10 ("no control"), not 1, even though it sits inside a row whose main case is well
covered.
**What we did:** No code change is proposed for this. A deployer who needs to know about
total audit-write loss, not just recover from a single failure, is exactly the gap that
`docs/ROADMAP.md`'s "Audit-on-failure fail-closed policy option" is for -- an opt-in mode
that refuses the call itself if its audit record could not be written, including on a
double failure, for deployers who need that trade-off. Today's default (lose the record,
never the call, including silently on a double failure) stays the default either way.

| AU2 | Concurrent audit writes interleave into an invalid-JSON log line | Forensic/audit-trail corruption (not a security bypass) | Multiple threads logging at once | `tests/test_audit_log_concurrency.py`: 50 threads x 20 records each through `safe_audit_write`, confirming every line still parses as one complete, independent JSON object and none are lost or duplicated | 4 | 2 | 1 | n/a (S<9) | Low | 8 |
| AU3 | Refused-call record's shape diverges from the accepted-call record's (missing field, inconsistent schema) | Harder/impossible to correlate accept/refuse records later | The two record-builders drift apart over time | `_refusal_record`/`audit_record()` shape asserted by `tests/test_mcp_binding.py`, `test_audit_log_has_no_args_or_tokens` in both binding test files | 5 | 1 | 2 | n/a (S<9) | Low | 10 |
| AU4 | A deployer who wants "no audit record written, no call allowed" (fail-closed on the audit pipeline itself) has no such option today | A compliance requirement some deployers have is unmet | Not implemented (a deliberate choice: today's design fails *open* on audit, never losing the call over a logging problem) | None -- by design | 5 | 2 | n/a | n/a (S<9) | Low | n/a |

### Dependencies

| ID | Failure mode | Effect | Cause | Control | S | O | D | Mutation-checked | AP | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| DEP1 | PyJWT changes its own `aud`/time-check behaviour on an upgrade | A proof's audience or time check runs twice, with different semantics than ours, under a different error | We disable PyJWT's own checks (`verify_aud/exp/iat/nbf: False`) and do them ourselves | Weekly CI installs the newest `PyJWT` and runs the full suite; every proof-verifying test indirectly exercises this | 7 | 2 | 5 | n/a (S<9) | Low | 70 |
| DEP2 | PyNaCl/libsodium's point-validation becomes more lenient on an upgrade | A previously-invalid key becomes acceptable | A library behaviour change, not our code | Weekly CI + 15 `cnf_*`/anchor-key vectors, which would run against the newer library version and fail if it ever accepted a key it should not | 9 | 1 | 2 | **n/a** -- the control here is an upstream library's own validation plus a weekly CI run against it, not a line of this project's code; there is nothing of ours to mutate, only an upgrade to simulate, which is out of scope for this pass. D is capped at 2 for the same reason as the `n/a` rows above: real, but not yet demonstrated the way the `yes` rows were. | Low | 18 |
| DEP3 | `rfc8785` regresses to silently rounding an out-of-range integer-valued float | A digest mismatch across implementations that should agree | A library regression of the exact bug our own pre-check exists for | Our own `_reject_unsafe_numbers` runs regardless of the library's behaviour; I-JSON vectors | 8 | 1 | 1 | n/a (S<9) | Low | 8 |
| DEP4 | `grpcio` changes its default metadata-size limits on an upgrade | The numbers in `docs/decisions/0002-...` go stale, even though `RECOMMENDED_*_OPTIONS` are explicit values we set ourselves | A library default changes; our tests use explicit options, not the library's defaults, so behaviour doesn't silently change, only the documentation's claim about *why* | `tests/test_grpc_failure_modes.py`'s metadata-size tests pin behaviour; nothing pins the *documented* default numbers themselves | 5 | 3 | 5 | n/a (S<9) | Low | 75 |
| DEP5 | The `mcp` package's own transport layer has an unrelated bug our guard trusts | A header or framing bug upstream affects us without our code changing at all | Trusting an external library's correctness | `tests/test_mcp_http.py` exercises the real HTTP path end to end, weekly CI | 7 | 2 | 4 | n/a (S<9) | Low | 56 |

### Resource exhaustion and misconfiguration

| ID | Failure mode | Effect | Cause | Control | S | O | D | Mutation-checked | AP | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| RM1 | A deeply nested `args` dict crashes the digest step instead of being refused cleanly | Before its fix: one request failed with an uncaught `RecursionError` instead of a clean refusal. Bounded to one request in any real server framework, not a process-wide crash. | `_reject_unsafe_numbers` recurses per nesting level with no guard | `args_digest` catches `RecursionError` and raises `ValueError` (the existing `malformed` path), `tests/test_deep_nesting.py` | 5 | 2 | 1 | n/a (S<9) | Low | 10 |

**Why O=2, not higher:** This row's exploitability depends on who can even reach the
vulnerable code. `args_digest`/`precomputed_args_digest` is called at `verify.py` lines
399-403, inside the "Invocation proof" section (comment at line 387) -- which runs strictly
*after* the entire chain-walk loop (lines 341-385: every link's signature, narrowing, and
identity checks) and *after* the proof's own signature has already been verified
(`_decode(proof, signer_key, PROOF_TYP)`, line 388). So reaching this code at all requires
a proof validly signed by a real delegated key from a chain that already passed every other
check -- not a bare, unauthenticated request.
**What we did:** `tests/test_deep_nesting.py`'s
`test_args_digest_is_reached_only_after_the_chain_and_proof_signature_are_verified` proves
this directly: it sends a deeply nested `args` dict (large enough to exhaust the recursion
limit if ever processed) alongside a chain whose proof is signed by the *wrong* key, and
confirms the call is refused as `bad_signature` -- the digest step, and the bomb inside it,
is never reached. This confirms the row's scoring (this is a legitimate-but-malicious
*caller*'s problem, not an unauthenticated attacker's) rather than changing it.

| RM2 | Many concurrent calls overwhelm the server's own thread pool | Legitimate calls time out or queue | Ordinary load; not something the verifier itself controls | None at this layer -- a framework/deployment responsibility (`docs/threat-model.md`'s existing out-of-scope table) | 5 | 4 | 8 | n/a (S<9) | Low | 160 |
| RM3 | A client never sets a deadline and holds a connection open indefinitely | A server thread/stream pinned per slow client | No deadline enforced by us; that is the caller's/deployer's choice | `tests/test_grpc_failure_modes.py` confirms OUR code behaves correctly *when* a deadline or cancellation does occur; nothing forces one to exist | 5 | 3 | 5 | n/a (S<9) | Low | 75 |
| RM6 | `require_token_binding=False` (the default) leaves an accepted proof usable if its matching access token is later stolen separately | A real, but explicit and documented, residual risk when binding is off | Intentional default, not a bug | `token_binding_ignored_without_token` vector confirms behaviour matches the documented design | 6 | 5 | 1 | n/a (S<9) | Low | 30 |

**Where:** `A4` (trust-anchor misconfiguration) is listed under Trust anchors above; `RM4`
and `RM5` are not used -- see the note under Trust anchors.

#### Operational footguns (A5, RM6)

Both of these are legitimate deployer choices, not bugs, and no code change can "fix" a
deployer's own decision -- but both deserve to be stated plainly rather than left implicit
in a design-decisions list, since each is a real, documented residual risk a deployer can
walk into without realizing it:

- **A5 -- `max_scope` width.** Setting a trust anchor's `max_scope` wider than the root
  actually needs does not break anything mechanically (narrowing below it still works), but
  it means the root link itself can grant more than was intended, and everything delegated
  from it inherits that ceiling. Set `max_scope` to the narrowest set of tool names the
  anchor's root link genuinely needs, not to "everything this deployment might ever use."
- **RM6 -- `require_token_binding` off by default.** With it off (the default), an
  Invocation Proof that is otherwise perfectly valid stays valid even if the access token it
  was meant to be bound to is later stolen and replayed separately with a *different*
  proof -- the two are never checked together unless an access token is actually supplied
  to `verify_invocation`/`ProvenanceGuard`. If the deployment already hands a bearer access
  token to the tool server for any other reason, turn `require_token_binding=True` on; the
  only cost is refusing a call that has no access token to bind to at all.

### Test tooling itself

| ID | Failure mode | Effect | Cause | Control | S | O | D | Mutation-checked | AP | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| H1 | A vector file, `vectors/schema.json`, or the harness itself is silently corrupted or deleted by a future regeneration | A rule looks "tested" when the test that would prove it no longer runs correctly | `gen_vectors.py`'s cleanup logic, or a harness bug | `tests/test_json_vectors.py::test_manifest_matches_the_vector_files` (every vector file's hash is pinned), `schema.json` is loaded at module level so its absence fails the whole test file immediately, `tests/test_run_external.py` (8 tests) for the harness itself | 3 | 1 | 1 | n/a (S<9) | Low | 3 |
| H2 | `vectors/VERSION` drifts from `CHANGELOG.md`, or from the vector set actually changing without a version bump, or the file itself becomes malformed | The published version number stops meaning anything, or a consumer's semver parser chokes on it | No test checked `VERSION`'s own well-formedness | `tests/test_vectors_version.py` asserts the file is well-formed semver with no stray whitespace beyond a single trailing newline | 3 | 3 | 1 | n/a (S<9) | Low | 9 |

## 6. Optimisation

### Fixes

- **R1** -- `ReplayCache.check_and_add` now holds its own lock around the whole
  check-and-add step, closing the concurrent-replay race.
- **AU1** -- `verify.safe_audit_write` (shared by both bindings) wraps building and writing
  an audit record; any failure falls back to a minimal `event`+`error` record, never
  propagates, never changes the verification result.
- **RM1** -- `records.args_digest` now catches `RecursionError` from its own I-JSON walk
  (and from `rfc8785.dumps`) and raises `ValueError`, which the existing call site already
  turns into a clean `malformed` refusal.
- **CLK2** -- `ReplayCache.check_and_add` now evicts on elapsed monotonic time, never on
  the wall-clock `now` argument alone, closing the forward-then-backward replay gap. See
  Clock behaviour above.

### New tests, no code change

- **CLK1** -- confirms the existing design already handles a backward clock jump safely.
- **M2** -- a structural test (AST-based) confirming `_lenient_peek` is never called from
  anywhere but the refusal-record builder, in either binding.
- **AU2** -- a concurrent-logging test confirming many threads' audit lines each stay valid,
  independent JSON.
- **H2** -- confirms `vectors/VERSION` is well-formed semver.
- **RM1 (ordering)** -- a new test confirms `args_digest` is only ever reached after a
  chain's signature and narrowing have already been verified.
- **V1's residual args-type gap** -- `test_verify_invocation_refuses_non_json_safe_args_cleanly`,
  see "Fail-closed against every dependency exception type" under Verifier core above.

### Not actioned (deliberately left for a decision, not fixed)

- **A5 / RM6**: documentation only, now written (see "Operational footguns" above);
  nothing to fix in code, since both are legitimate deployer choices.

### Needs a new feature (v0.2, tracked in `docs/ROADMAP.md`, nothing built here)

- **R3** (unbounded flood of distinct nonces): "Rate limits per agent and per root."
- **R4** (restart loses replay memory): "Shared replay store" (extended to name
  restart-survival explicitly, not just cross-replica sharing).
- **G6** (gRPC transport-level rejections invisible to the audit log): "Transport-level
  attempt visibility."
- **AU4** ("no audit record, no call" as an opt-in policy, including on the AU1 double-
  failure sub-case): "Audit-on-failure fail-closed policy option."

## 7. Results documentation

### Row count and AP distribution

| Component | Rows | IDs |
|---|---|---|
| Verifier core | 18 | V1-V18 |
| Clock behaviour | 2 | CLK1, CLK2 |
| ReplayCache | 4 | R1-R4 |
| Trust anchors | 5 | A1-A5 |
| MCP binding | 5 | M1-M5 |
| gRPC binding | 8 | G1-G8 |
| Audit log | 4 | AU1-AU4 |
| Dependencies | 5 | DEP1-DEP5 |
| Resource exhaustion/misconfiguration | 4 | RM1, RM2, RM3, RM6 (RM4/RM5 never used, see Trust anchors) |
| Test tooling | 2 | H1, H2 |
| **Total** | **57** | |

| AP | Count | IDs |
|---|---|---|
| High | 1 | `R4` |
| Medium | 2 | `A5`, `CLK2` |
| Low | 54 | everything else |
| **Total** | **57** | |

**What (M2):** Medium to Low, once its structural test existed and was confirmed by
mutation testing (D dropped from 5 to 1).
**What (CLK2):** Medium, and stays Medium even after its fix (D=1, mutation-confirmed) --
under the AP rule, `O >= 3` keeps an `S >= 9` row at Medium regardless of D, because O
measures how realistic the clock manipulation itself is, not whether it is caught once it
happens. See CLK2's own row.

### Rows with neither a monitoring signal nor a system response

- **G6**: a transport-level metadata-size rejection has no application-level monitoring and
  no audit record. System response (refuse the call) is correct and automatic; the
  *visibility* gap is the finding.
- **R3**: a flood of distinct-nonce proofs has no alerting; the only "response" is the
  300-second proof-lifetime bound limiting how long any single entry can matter, not a cap
  on the flood itself.
- **AU4**: by design, a failed audit write has no system response beyond "the call proceeds
  anyway" -- which is itself the documented, current default, not an oversight. The AU1
  double-failure sub-case (see Audit log above) is a narrower instance of the same gap.

Every other row either has a genuine runtime response (fail closed with a specific error
code, an audit record, a clean refusal) or is explicitly marked "no control" in its D score
and carried through to its AP honestly rather than assumed fixed.

## Gaps found and closed during the v0.1 analysis

For traceability, independent of the rating tables above, which describe the system as it
stands now rather than what changed to get there:

**Code fixes**, each with a before/after test demonstrating the bug and its fix:

- `ReplayCache.check_and_add` gained a lock (R1). `tests/test_replay_race.py` forces the
  exact concurrent interleaving deterministically via a test-only hook
  (`_between_check_and_add`), and was mutation-checked: it fails with the lock removed and
  passes with it restored.
- `verify.safe_audit_write` was added and wired into both bindings (AU1).
  `tests/test_audit_log_resilience.py` was confirmed to fail before the fix existed.
- `records.args_digest` now catches `RecursionError` (RM1). `tests/test_deep_nesting.py`
  was confirmed to fail before the fix existed.
- `ReplayCache.check_and_add` now evicts on elapsed monotonic time, never on wall-clock
  `now` alone (CLK2). The previously `xfail(strict=True)` test
  (`test_forward_then_backward_jump_lets_a_replay_through`) was flipped to assert and pass
  on the correct (refused) behaviour, renamed
  `test_forward_then_backward_jump_no_longer_lets_a_replay_through`; it fails again with
  the fix reverted and passes once restored (confirmed via `tools/mutation_pass.py`'s
  `CLK2` entry). Two further tests were added for each jump direction alone
  (`test_backward_jump_alone_never_evicts_an_entry_that_still_has_time_left`,
  `test_forward_jump_alone_with_real_time_elapsed_still_evicts_correctly`), and one
  existing test (`tests/test_vectors.py::test_replay_cache_forgets_entries_after_their_forget_time`)
  was updated to inject a fake monotonic clock, since eviction no longer tracks the
  wall-clock `now` argument it previously simulated time passing with.

**New tests, no code change**: `tests/test_clock_jump.py` (CLK1),
`tests/test_lenient_peek_is_audit_only.py` (M2),
`tests/test_audit_log_concurrency.py` (AU2), `tests/test_vectors_version.py` (H2), and the
ordering test inside `tests/test_deep_nesting.py` (RM1's evidence).

### Mutation checks

**What a mutation check is:** deliberately break or remove one specific control in a
scratch copy of the code, run the test that is supposed to catch that break, and confirm it
fails -- then restore the code and confirm the same test passes again. A test that merely
runs without ever being shown to fail this way has not actually been shown to depend on the
control it claims to prove.

**Why it matters:** reading a line of code and assuming the test next to it would catch a
regression is not the same as demonstrating it. Three rows in this file (`V1`, `V5`, `G4`)
turned out, once actually tried, not to depend on the control originally cited at all --
each is protected instead by a separate, independent control, which is itself a useful
finding, not a false claim of coverage.

**Which controls were checked:** every S>=9 row with a removable, single-point control was
tried (27 rows total). 21 came back **yes** (the named test fails when the control is
removed, passes when restored); 3 (`V1`, `V5`, `G4`) came back **not yet** (for `V1` and
`V5`, the mutation revealed a second, independent control catching the attack anyway; for
`G4`, whose protection is architectural, not a single `if`/`raise`, there was no
single-point mutation to try at all); 3 (`V2`, `DEP2`, and the already-no-control row `R4`)
are **n/a**, since there is nothing of this project's own code to mutate without writing
custom cryptography or simulating a library upgrade.

Of the 21 **yes** rows, 15 are run by the repeatable script at `tools/mutation_pass.py`
(`A3`, `CLK2`, `G1`, `G2`, `G3`, `R2`, `V3`, `V6`, `V7`, `V8`, `V9`, `V10`, `V13`, `V14`,
`V17`). The other 6 (`R1`, `A1`, `A2`, `M2`, `V11`, `V12`) were verified by a row-specific
check, not by `tools/mutation_pass.py` -- each row's own "Mutation-checked" cell says what
was actually done. `tools/mutation_pass.py` runs manually; it is not wired into CI.

`tests/test_dfmea_mutation_counts.py` recomputes the 27/21/3/3 split above directly from
this file's own Mutation-checked column, so these numbers cannot quietly drift from what
the rows themselves say.

One early run of this pass gave false "survived" results for several rows (`V6`, `V8`,
`V9`, `V10`, `A1`/`A2`) because of stale compiled bytecode surviving between a rapid
mutate-test-restore cycle; disabling bytecode caching for every subprocess in the pass and
rerunning from a clean cache resolved it, and the counts above reflect the corrected run.
`R2`'s entry in `tools/mutation_pass.py` targets
`test_forward_jump_alone_with_real_time_elapsed_still_evicts_correctly`, since eviction
ever happening at all is what R2's row is about.

**V1 exception-escape check**: prompted by V1's mutation finding an uncaught `TypeError`
possible only by mutating code (not reachable via any real input), every dependency call
site inside `verify_invocation` (PyJWT, PyNaCl/`cryptography`, `rfc8785`, `json`) was
checked for whether a real caller could trigger something other than `VerificationError`.
The property holds everywhere checked; see "Fail-closed against every dependency exception
type" under Verifier core above for the detail. The one residual item that round left
unimplemented -- a regression test for non-JSON-safe `args` values, since the existing fuzz
coverage for this property never varies the `args` parameter's own Python type -- is now
`test_verify_invocation_refuses_non_json_safe_args_cleanly` in `tests/test_vectors.py`.

**Wording**: informal references to who was reviewing what and when have been removed from
the tables above and consolidated into this section, so the document reads as a description
of the system rather than a transcript of how it was produced.

## Keeping this honest

This document's ratings, citations and prose are judgment, not test output -- see the top
of this file for exactly what a test does and does not check. Before relying on an old
copy: re-check that each "current control" citation still names a real test (`pytest
--collect-only` the specific test, or grep the vector name in `vectors/`), and that each
S/O/D rating still matches the current code, not a historical state. The cheapest
protection against this kind of drift -- not built here -- would be a test that greps this
file's cited test names and fails if one no longer exists.
