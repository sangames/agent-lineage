# Threat model (v0.1)

Plain words first. Terms are defined once, the first time they appear.

## What we are protecting

An agent calls a tool (for example `read_issue`) on a server. We want the server to be able to
answer one question, with proof: **did a real person allow this, and did they allow exactly this?**

The answer is a chain of signed permission slips:

- A **slip** (Delegation Record) says "I, X, let Y use these tools until this time." Each slip is
  signed by its **issuer** -- whoever is handing over power -- and can hand over less than its
  issuer received, never more. A chain's opening slip is signed by its **root issuer**; the
  server must already trust that name as a trust anchor (see below) before anything built on it
  is accepted.
- A **request** (Invocation Proof) is signed by the last agent for one single call. It names the
  tool, the exact arguments, the server it is meant for, and carries a one-time number.
- The **shopkeeper** (verifier) checks all of it and says no if anything is off.

## What we trust (assumptions)

If one of these is false, the guarantees below do not hold.

1. **Trust anchors are right.** The server's list of "root" public keys (a trust anchor is a key
   you already decided to trust, like a root certificate) is correct and was not tampered with.
2. **Private keys stay private.** Whoever holds an agent's private key *is* that agent.
3. **The server's clock is roughly right** (we allow 5 seconds of difference).
4. **The code that calls the verifier is not bypassed.** We check slips; we cannot stop a server
   that simply forgets to call the check. This can go wrong at three different moments:
   *build time* (the developer wires `ProvenanceGuard` or the gRPC interceptor into the server's
   own request path and configures its trust anchors -- a step this project cannot do for them);
   *test time* (the developer's own tests should show that an unsigned or wrong call is actually
   refused by their running server, not just by this project's own test suite); and *runtime, in
   production* (the check must run on every call, before the tool itself runs, every time the
   server is deployed or redeployed). v0.1 cannot detect a tool server that was built, tested or
   deployed without the check ever wired in -- that is the deploying developer's own
   responsibility. A deployment checklist and a self-test a server can run against itself are
   planned for v0.2 (`docs/ROADMAP.md`).
5. **The transport is protected** (TLS, or a local channel only your user can reach). See the
   "out of scope" section.

## Covered

| Attack (plain words) | Covered? | How | Error code / vector |
|---|---|---|---|
| **Spoofing a slip.** Someone forges a slip, or signs with the wrong key. | Yes | Every slip and the request must verify against the key handed down the chain, starting from a trust anchor. | `bad_signature`, `wrong_signer`, `unknown_root`; `wrong_signer_link`, `root_key_swapped` |
| **Algorithm tricks** (`alg: none`, other algorithms). | Yes | Only EdDSA (Ed25519) is accepted; anything else is refused before signature checking. | `malformed`; `alg_none_rejected` |
| **Spoofing through a sloppy or weak key.** The same key written two ways (`-` vs `+`, with or without `=`), a key of the wrong size, or a "weak" key such as all zeros. | Yes | The key a slip hands over (`cnf`) and the server's trust anchors must be unpadded base64url of exactly 32 bytes, checked strictly, and a key that libsodium accepts (see JWT attacks below). | `malformed`; `cnf_*` and `trust_anchor_*` vectors |
| **Deputy elevation (confused deputy).** A trusted agent is tricked into using power it was never given, such as calling `delete_repo`. | Yes | The called tool must be in the last slip's scope. Each hop can only narrow scope, and expiry and `max_depth` can only shrink. | `tool_not_in_scope`, `scope_widened`, `expiry_widened`; `tool_not_in_scope`, `scope_widened_two_hops_down` |
| **The string-scope attack.** A slip whose scope is one string, `"read_issue_delete_repo"`. As a string, "is `delete_repo` allowed?" becomes a substring test and says yes. | Yes | `scope` must be a list of strings, matched by exact name. `"*"` is not a wildcard. | `malformed`; `scope_string_substring_attack`, `star_scope_is_not_a_wildcard` |
| **Argument injection / tool swap.** A valid request for `id=7` is reused as `id=8`, or for a different tool. | Yes | The request is signed over the tool name and a fingerprint of the arguments exactly as sent on the wire. | `proof_not_bound`; `proof_not_bound_to_args` |
| **Chain tampering.** A slip from another chain is spliced in, a slip is dropped, an agent appears twice, or the order is changed. | Yes | Each slip carries the fingerprint of the one above it; the request carries the fingerprint of the last one; the same agent id may not repeat. | `broken_link`, `wrong_signer`; `link_spliced_from_another_chain`, `dropped_middle_link`, `same_agent_twice` |
| **Replay on the same server.** The same signed request is sent twice. | Yes, within one running verifier | A one-time number (nonce) per request; the verifier remembers the ones it has accepted. | `replayed`; `replayed_proof` |
| **Cross-server replay.** A request captured at server A is sent to server B. | Yes | The request names its server (`aud`, "audience"); a different server refuses it. | `wrong_audience`; `cross_server_replay` |
| **Stolen request used with the wrong login.** Someone copies a signed request and sends it with a different access token. | Yes, **only if you turn it on** | Optional token binding (`ath`, as in DPoP, RFC 9449): the request carries a fingerprint of the access token it travels with. Give the verifier the token (or let the guard read the `Authorization: Bearer` header); set `require_token_binding` to make it mandatory. Off by default. | `proof_not_bound`; `token_binding_*` vectors |
| **Expired or not-yet-valid slips.** | Yes | Time checks on every slip and the request, with 5 seconds of allowed clock difference. | `expired`, `not_yet_valid` |
| **Oversized chains.** | Yes | Server limit (`max_depth`, default 5) plus an optional limit inside a slip. | `depth_exceeded` |
| **Garbage input** (missing fields, wrong types such as `exp: true`, `scope` as a string, a root `iss` (issuer) that is a list, a `nonce` that is a number). | Yes | One claim-type table per token type, checked right after decoding: every claim has an exact type, and the first mismatch is `malformed`. A fuzz test guards against crashes (see below). | `malformed`; `root_iss_is_a_list`, `nonce_is_a_number`, `nonce_is_empty` |
| **Header tricks.** A token header that changes how a key is chosen or how the token is read (`jwk`, `jku`, `x5u`, `kid`, `crit`, ...). | Yes | The header may hold only `alg` and `typ`; any other field is refused before the signature is looked at. | `malformed`; `header_has_jwk_on_proof`, `header_has_crit_on_proof`, `header_has_kid_on_link`, `header_has_x5u_on_link` |
| **Two spellings of one token.** The last character of a base64url segment can often change without changing the bytes it decodes to. Slip and request fingerprints hash the token *text*, so two spellings must not both be valid. | Yes | Every token segment must be canonical unpadded base64url (only `A-Z a-z 0-9 - _`, no padding, and the exact canonical spelling). | `malformed`; `token_signature_alias_spelling_*` |
| **Injection via an identifier or tool name.** SQL text, path traversal, prompt-injection text, regex/glob metacharacters, CRLF, a NUL byte, zero-width or full-width Unicode, a trailing space, or a very long name, used as an agent id, server id or tool name. | Yes | `iss`, `sub`, `aud`, `tool` and every `scope` entry must match a fixed character grammar (see `vectors/README.md`); anything outside it is refused on its characters alone, before any other rule even looks at it. | `malformed`; `agent_id_*`, `tool_id_*`, `scope_entry_*` vectors, plus a fuzz property over the same corpus |
| **A proof that outlives its purpose, or is backdated.** A proof signed to stay valid for hours or days, or one that claims `nbf`/`iat` in the future. | Yes | A proof's `exp - iat` may not exceed 300 seconds; `nbf`, where present, is checked the same way as `iat`. | `not_yet_valid`, `malformed`; `link_nbf_in_future`, `proof_nbf_in_future`, `proof_lifetime_too_long` |
| **A replay-cache collision from joined keys.** Signer `"a:b"`, nonce `"c"` treated as the same entry as signer `"a"`, nonce `"b:c"`. | Yes | The replay cache key is a `(signer, nonce)` pair, never a joined string. | `replayed`; `test_replay_cache_keys_are_tuples_not_joined_strings` |

## JWT attacks

These are the well-known attacks on signed tokens. Every one is a vector in `vectors/` and is refused.
"Result" is the fixed error code the verifier gives.

| Attack (plain words) | Result | How it is stopped | Vector(s) |
|---|---|---|---|
| **`alg: none`.** The token says "no signature needed". | `malformed` | Only `EdDSA` is accepted. | `alg_none_rejected` |
| **Algorithm confusion.** The token says `HS256` and is "signed" with the server's *public* key as the shared secret, which everyone knows. Also `RS256` and `ES256` headers. | `malformed` | The algorithm is fixed to EdDSA before any signature is looked at, so a public key can never be used as a secret. | `alg_hs256_root_signed_with_public_key`, `alg_hs256_proof_signed_with_public_key`, `alg_rs256_header`, `alg_es256_header` |
| **Signature stripped or cut.** | `malformed` (empty or missing), `bad_signature` (cut short) | An empty signature segment is not canonical base64url; a short one fails verification. | `signature_empty_on_proof`, `signature_missing_on_proof`, `signature_truncated_on_proof` |
| **One kind of token passed off as another.** A proof where a slip belongs, a slip as the proof, or a plain JWT with no `typ`. | `malformed` | The `typ` header must be exactly the type expected at that position. | `proof_placed_in_a_chain_slot`, `delegation_used_as_the_proof`, `plain_jwt_without_typ` |
| **Header tricks** (`jwk`, `jku`, `x5u`, `kid`, `crit`). | `malformed` | Only `alg` and `typ` are allowed in the header. | `header_has_*` vectors |
| **Repeated JSON keys.** `scope` written twice: one parser keeps the first, another the last, so two systems disagree about what was allowed. | `malformed` | The JSON is parsed with a hook that refuses any repeated key, at any depth, even when written with an escape (`"sc\u006fpe"`). | `duplicate_key_scope_in_root_payload`, `duplicate_key_typ_in_proof_header` |
| **Weak public keys.** All zeros, the identity point, other small-order points, non-canonical spellings, and mixed-order points. Some of these can make one signature "verify" for many messages. | `malformed` | `crypto_core_ed25519_is_valid_point` from libsodium (through PyNaCl) refuses them, for `cnf` and for trust anchors. We hold no list and write no curve code. This is **stricter than plain RFC 8032**, which accepts mixed-order keys. | `cnf_is_the_all_zero_key`, `cnf_is_the_identity_point`, `cnf_zero_key_with_sign_bit`, `cnf_small_order_8`, `cnf_small_order_spelled_as_p`, `cnf_y_not_below_p`, `cnf_has_a_torsion_component`, `trust_anchor_is_the_all_zero_key`, `trust_anchor_is_not_base64url` |
| **A signature written two ways (S >= L).** The same signature with its number S shifted up by the group order L. | `bad_signature` | The `cryptography` library (OpenSSL) enforces the RFC 8032 rule. We do not re-implement it; a test and a vector fail if a library upgrade ever stops enforcing it. | `signature_s_not_reduced` |
| **Two spellings of one token.** | `malformed` | Strict canonical base64url in every segment. | `token_signature_alias_spelling_*` |
| **Oversized input.** A huge token or chain meant to burn CPU or memory. | `malformed` | 8 KB per token and 64 KB for the whole chain, checked before any parsing. | `token_larger_than_8kb`, `chain_larger_than_64kb` (and `chain_just_under_64kb` shows a big, legal chain still passes) |
| **Look-alike tool names.** `delete_repo` written with a Cyrillic "е". | `malformed` | Every `tool` claim and `scope` entry must match an ASCII grammar, checked before any name is compared, so a non-ASCII look-alike is refused on its characters alone. An ASCII case variant passes the grammar and is then `tool_not_in_scope`. | `homoglyph_tool_name_refused`, `tool_name_case_variant_not_in_scope`, `homoglyph_control_real_tool_ok` |

A non-ASCII look-alike cannot be granted by mistake either: a slip that lists `dеlete_repo` is
refused as `malformed`. What this does **not** do: if a slip really grants an ASCII name that only
looks like another (`l` for `1`, say), the verifier accepts it, because that is what the slip says.
Showing scopes to humans in a way that exposes such characters is a user-interface job, not a
verifier job.

## Partly covered, or covered only under conditions

| Attack | Covered? | What is missing |
|---|---|---|
| Replay across **several server processes**, or after a **restart** | Partly | The nonce notebook lives in memory in one process. Requests live 60 seconds by default, so the window is short, but it exists. Use a shared store for production. |
| **Token binding** not switched on | No, by default | If the verifier is given no access token (the MCP guard also reads an `Authorization: Bearer` header), `ath` is ignored. |
| **A stolen agent private key** | Limited damage only | The thief can do whatever that agent's slips allow until they expire. Short lifetimes and narrow scope reduce the damage. There is no revocation in v0.1. |
| **Over-delegation** (a hop passes on its whole scope) | No | It is legal, so it passes. A warning is on the roadmap. |
| **Agent fooled into delegating to a bad agent** (for example by a poisoned prompt) | Limited, not preventable by signatures | The delegation is real: a trusted agent signed it, so every signature and rule passes. What limits the damage: the **scope** (a hop can only narrow), the **depth** limit and `max_depth`, the anchor's **`max_scope`** (a ceiling on what the root may grant), and the optional **`identity_check`** hook, which refuses a delegate that is not on your allow-list (vector `fooled_delegation_unknown_agent`). What lets you find out afterwards: the **audit log**, one structured record per accepted call with the root, every agent in the chain, the tool, the audience, the nonce and the time. On the roadmap: human approval for risky delegations, and lineage anomaly alerts. |
| **A broken trust-anchor entry** | Yes, two ways | `load_trust_anchors` checks every entry at startup and raises (`ProvenanceGuard` calls it), so a typo such as `max_scopes` stops the server instead of silently switching a limit off. If an entry is used without that check, the verifier refuses the chain as `malformed`. |
| **Trust-anchor key rotation and expiry** | Yes | An anchor may list several keys, each with an optional `not_after`. A key at or past its `not_after` is never used to accept anything; a root signed by it is `unknown_root`. Overlap works: list the old key (with an end date) and the new key together. |
| **Rogue agent inside the chain.** A legitimately delegated agent, partway down the chain, tries to do something it was not meant to. | Blocked, limited, or not yet, depending on WHAT it tries | **Blocked:** *inventing a sub-agent not on the allow-list* ("rogue_agent_invents_subagent" — already covered by `fooled_delegation_unknown_agent`: `wrong_signer`; also `sybil_helpers_not_on_allow_list` for more than one made-up name); *exceeding max_depth* ("rogue_agent_exceeds_max_depth" — already covered by `depth_exceeded`, the server's own limit, and `max_depth_claim_exceeded`, a record's own limit); widening its own scope or expiry for the agent it delegates to (`scope_widened`, `expiry_widened`). **Limited:** using the real scope it legitimately holds, for its own purposes, until that scope's slip expires — signatures cannot tell a rogue *use* of a real grant from a legitimate one; short TTLs and the audit log (every accepted call's root, chain and tool, logged as it happens) bound and surface the damage. **Not yet:** once a rogue agent is *discovered*, there is no way to revoke the slips it already holds before they expire (see "A compromised trust anchor" below, and `ROADMAP.md`). |
| **Collusion and fake helper agents (Sybil).** Several agents, or several fake identities, work together to get more than any one of them was granted. | Blocked for the forms below; not covered for two others | **Blocked:** any number of made-up "helper" identities, none on the allow-list, each refused on its own (`sybil_helpers_not_on_allow_list`: `wrong_signer`, however many are tried); a fake root (`unknown_root`); merging (pooling) the scopes of two unrelated chains into one link, by splicing a `prev` that only checks out for one of them — the ordinary subset-of-the-parent rule already refuses this, whichever chain is claimed (`chain_merge_scope_pooling`: `scope_widened`); hiding a hop by dropping a link from the middle of a chain (`dropped_middle_link`: `wrong_signer`, because the proof's signer no longer matches). **Not covered:** *fan-out* (one agent legitimately delegates the SAME scope to several real, allow-listed agents, who then act in ways that are individually fine but collectively go beyond what the delegator intended); and real, honestly-delegated agents sharing data with each other **outside** the chain (an information-flow problem a delegation-chain verifier cannot see, since nothing about it is signed or checked here). Both are v0.2 ideas; see `ROADMAP.md` item 13. |

## Gaps found and closed during the v0.1 analysis

| Gap that was listed here | Fix | How we know |
|---|---|---|
| A root `iss` that is a list or an object raised a raw `TypeError` instead of `malformed`. | The root `iss` must be a string before it is used as a lookup key, and every claim now has a checked type. | Vector `root_iss_is_a_list`; the fuzz tests. |
| `nonce` was not type-checked: a number or a list was accepted. | `nonce` must be a non-empty string. | Vectors `nonce_is_a_number`, `nonce_is_empty`; the fuzz tests. |

**A fuzz test guards against crashes.** `tests/test_fuzz.py` (the `hypothesis` library) signs thousands
of random and corrupted tokens with the real keys, so they get past the signature and into the
other checks, and asserts two things: the verifier only ever returns or raises `VerificationError`
(never `TypeError`, `KeyError` and so on), and it never accepts a corrupted chain. Each property runs
2,000 examples with a fixed seed. When the verifier does say yes, a separate check re-reads the
tokens and confirms the chain rules really hold. This is evidence, not proof: it finds bugs, it
cannot show there are none.

## Out of scope (on purpose)

| Topic | Why we do not cover it |
|---|---|
| **Prompt injection** (hidden instructions in data that hijack the agent) | **Permanent boundary.** We **limit the damage, not prevent it.** A hijacked agent can still do everything its slips allow. What we guarantee is that it cannot do *more*: no tool outside scope, no changed arguments, no second use of the same request. Keep scopes small. |
| **Context and memory poisoning** (bad data planted in what an agent remembers or retrieves) | **Planned for v0.2** (`docs/ROADMAP.md`, "Data provenance"). We sign who may do what, not whether the data an agent read is true. |
| **Local socket and transport hijacking** (another process on the machine takes over the connection, or traffic is read or changed on the wire) | **Permanent boundary.** The signatures protect the *content* of slips and requests from being forged or changed, but a hijacker who sits in the connection can still read, drop or delay messages, and can reuse a request inside its short life if nothing else stops them. Use TLS, or sockets that only your user can open, and turn on token binding. |
| **Whether the human understood what they signed** | **Permanent boundary.** We prove a signature exists, not that the person read it. |
| **A compromised trust anchor** | **Planned for v0.2** (`docs/ROADMAP.md`, "Revocation"). If the root key is stolen, everything below it is untrustworthy. Rotation with `not_after` limits how long an old key is trusted, but there is no revocation in v0.1. |
| **Rate limiting per agent or per root** | **Planned for v0.2** (`docs/ROADMAP.md`, "Rate limits per agent and per root"). The verifier does not count calls; a server can use the audit record (root, caller, time) to do it. |
| **Rate limiting across servers** | **Permanent boundary** (`docs/ROADMAP.md`'s "Not a goal" section). Each server limits its own callers; there is no state shared between servers. |
| **New token formats** | **Permanent boundary** (`docs/design-notes.md`). Not what this project does. |
| **Registries and capability discovery** | **Permanent boundary** (`docs/design-notes.md`). Not what this project does. |
| **Reputation scoring** | **Idea, not a promise** (`docs/ROADMAP.md`, "Decentralised reputation layer" -- explicitly called the most speculative item there). |
| **TypeScript** | **Planned for v0.2** (`docs/ROADMAP.md`, "TypeScript port"). |

## How to read the table

- "Covered" means: a test or vector in this repository makes the verifier refuse the attack, and
  you can find it by the name in the last column.
- Every refusal the verifier chooses is one of 14 fixed error codes, so other implementations can run
  the same vectors (`vectors/`) and compare.
- If you find an attack that is not here, that is a bug in this document. Please tell the maintainer.
