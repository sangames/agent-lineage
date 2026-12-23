# Threat coverage: how the vectors and rules map to public threat lists

This file answers: *for each well-known list of agent and AI threats, which items does this project stop, which does it only limit, which are not its job, and which are real holes?* It complements `threat-model.md` (our own list) and maps the **original 107 vectors** in `vectors/` (the `0.1.0` set). The 34 vectors added since are not mapped to these lists yet; see "Vectors not yet mapped" below and the roadmap.

**How to read the status column**

- **covered**: a vector or test in this repository makes the verifier refuse the attack.
- **partly**: some of the threat is refused, and the rest is limited or left to the deployer. The notes say which part.
- **out of scope**: it is not about signed delegation, so we do not claim it (reason given).
- **gap**: it is in scope and we do not handle it yet. Every gap has an ID (G1 to G6) and a proposal in the last section.

The mapping is **my own judgement**, made from each list's published names and short descriptions. The list authors have not reviewed it, and a reader may disagree with a row. Where I could not confirm something from an official page, the sources section says so.

## Sources (fetched 2026-12-16)

| Framework | What was used | Version | Official page |
|---|---|---|---|
| STRIDE | The six category names and definitions. STRIDE has no numbered IDs, so none are used. | n/a | https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats |
| OWASP Top 10 for Agentic Applications | IDs ASI01 to ASI10 and names, from the list page; each ID links to its own page | 2026 edition, published 2025-12-09 | https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ and https://genai.owasp.org/top-10-for-agentic-applications-2026/ |
| OWASP MCP Top 10 | IDs MCP01:2025 to MCP10:2025 and names. The page says this is a **beta** release in pilot testing, so IDs may change. | beta (2025 IDs) | https://owasp.org/www-project-mcp-top-10/ |
| MITRE ATLAS | Technique and mitigation IDs and names, read from MITRE's own data file. | Release 2026.11 (data format 6.2.0, dated 2026-11-27) | https://atlas.mitre.org and https://github.com/mitre-atlas/atlas-data (`dist/v6/ATLAS-2026.11.yaml`) |

What I could **not** verify, so did not use: the longer text of each ASI risk (the list page shows only a one-line summary and I did not read each risk's full page), and any ID not shown above. OWASP also published an earlier guide, "Agentic AI - Threats and Mitigations" (threat codes T1 to T15). I did **not** fetch or verify it, so no T-codes appear here; the 2026 Top 10 above is the list I could confirm. ATLAS has 469 entries in this release (technique and sub-technique entries, mitigations, case studies and more); a delegation verifier is relevant to a small slice, so only that slice is mapped, and the rest (model theft, training-data poisoning and so on) is not about this project.

## What we check, and which threats it addresses

Each vector belongs to exactly one group. The group letter is used below.

| Group | What it attacks | Rules it tests | STRIDE | ASI | MCP | ATLAS | Vectors |
|---|---|---|---|---|---|---|---|
| A | Forged or altered tokens (algorithm, signature, header, duplicate keys) | EdDSA only; header may hold only `alg` and `typ`; canonical base64url; no repeated JSON keys; typed claims | Spoofing, Tampering | ASI03, ASI07 | MCP07 | AML.T0073 | 20 |
| B | Wrong kind of token in the wrong place | Token `typ` must match its place (delegation vs proof) | Spoofing, Tampering | ASI03 | MCP07 | AML.T0073 | 2 |
| C | Bad or weak public keys (cnf and trust anchors) | Public keys must pass libsodium `crypto_core_ed25519_is_valid_point` | Spoofing, Tampering | ASI03 | MCP07 | AML.T0073 | 15 |
| D | Trust anchors: unknown root, rotation, expiry, max_scope, bad config | Roots come only from trust anchors; keys expire and rotate; `max_scope` caps the root | Spoofing, Elevation of privilege | ASI03 | MCP02, MCP07 | AML.T0073, AML.M0027, AML.M0037 | 24 |
| E | Chain structure: splice, dropped link, loops, wrong signer | Each link signed by the previous delegate; `prev` hash chain; no agent twice | Spoofing, Tampering | ASI03, ASI07 | MCP07 | AML.T0073, AML.T0118 | 8 |
| F | Narrowing rules: scope, expiry, depth, tool names | Scope, expiry and `max_depth` only narrow; tool names match exactly | Elevation of privilege | ASI02, ASI03, ASI08 | MCP02 | AML.T0053, AML.M0027, AML.M0028, AML.M0037 | 15 |
| G | Time: expired, not yet valid, bad time types | Links and proofs must be inside their time window (5 s skew) | Elevation of privilege, Spoofing | ASI03 | MCP01 | AML.T0091.000 | 3 |
| H | Binding and replay: arguments, chain, audience, nonce, access token | Proof binds tool, exact arguments, chain digest, audience, nonce; optional access-token binding (`ath`) | Tampering, Spoofing | ASI02, ASI07 | MCP01, MCP07 | AML.T0091.000, AML.T0118 | 13 |
| I | Size limits | 8192 characters per token, 65536 for the chain | Denial of service | ASI08 | - | AML.T0029 | 3 |
| J | Identity check: a delegate we do not know | `identity_check` hook (fails closed) | Spoofing, Elevation of privilege | ASI03, ASI10 | MCP07 | AML.T0073, AML.M0026 | 3 |
| K | Control: a valid chain is accepted | Positive control | - | - | - | - | 1 |

Total: 107 vectors.

### Vectors not yet mapped to public threat lists (planned)

The 30 vectors added in `0.2.0` (the identifier grammar and its injection-hardening line,
`nbf`, the proof-lifetime cap, and collusion coverage) and the 4 added in `0.3.0` (a token
whose `exp` is not later than its `iat` or `nbf`) are not in the groups above. They are
all exercised by `tests/test_json_vectors.py` and counted in the top-level `README.md` same
as every other vector; they are simply not yet classified against STRIDE/ASI/MCP/ATLAS. A
full mapping is tracked in `docs/ROADMAP.md`, not done here.
`tests/test_claims.py::test_every_vector_id_is_mapped_or_listed_as_unmapped` fails if a
vector id in `vectors/` is ever in neither this list nor a group above, so this file cannot
silently drift out of date again as more vectors are added.

`agent_id_contains_space`, `agent_id_crlf`, `agent_id_empty_string`, `agent_id_nul_byte`,
`agent_id_path_traversal`, `agent_id_prompt_injection_text`, `agent_id_sql_injection`,
`agent_id_too_long`, `agent_id_trailing_space`, `agent_id_zero_width_space`,
`args_float_beyond_safe_range`, `args_integer_beyond_safe_range`, `args_is_not_an_object`,
`args_safe_integer_ok`, `chain_merge_scope_pooling`, `link_nbf_in_future`,
`proof_audience_crlf`, `proof_lifetime_exactly_300_ok`, `proof_lifetime_too_long`,
`proof_nbf_in_future`, `scope_entry_100kb_name`, `scope_entry_sql_injection`,
`scope_slash_double_slash_is_a_different_string`, `scope_slash_prefix_does_not_grant_sibling`,
`scope_slash_traversal_is_a_different_string`, `sybil_helpers_not_on_allow_list`,
`tool_id_full_width_unicode`, `tool_id_regex_metacharacters`,
`tool_leading_slash_matched_exactly`, `tool_name_case_variant_not_in_scope`,
`link_exp_not_after_iat`, `link_exp_not_after_nbf`, `proof_exp_not_after_iat`,
`proof_exp_not_after_nbf`

<details><summary>Vector names by group</summary>

**A. Forged or altered tokens (algorithm, signature, header, duplicate keys)** (20): `alg_es256_header`, `alg_hs256_proof_signed_with_public_key`, `alg_hs256_root_signed_with_public_key`, `alg_none_rejected`, `alg_rs256_header`, `bad_signature_proof`, `duplicate_key_scope_in_root_payload`, `duplicate_key_typ_in_proof_header`, `header_has_crit_on_proof`, `header_has_jwk_on_proof`, `header_has_kid_on_link`, `header_has_x5u_on_link`, `malformed_garbage`, `plain_jwt_without_typ`, `signature_empty_on_proof`, `signature_missing_on_proof`, `signature_s_not_reduced`, `signature_truncated_on_proof`, `token_signature_alias_spelling_link`, `token_signature_alias_spelling_proof`

**B. Wrong kind of token in the wrong place** (2): `delegation_used_as_the_proof`, `proof_placed_in_a_chain_slot`

**C. Bad or weak public keys (cnf and trust anchors)** (15): `anchor_key_entry_is_a_weak_key`, `cnf_bad_base64_character`, `cnf_has_a_torsion_component`, `cnf_has_padding`, `cnf_is_a_number`, `cnf_is_the_all_zero_key`, `cnf_is_the_identity_point`, `cnf_small_order_8`, `cnf_small_order_spelled_as_p`, `cnf_uses_plus_or_slash`, `cnf_wrong_length`, `cnf_y_not_below_p`, `cnf_zero_key_with_sign_bit`, `trust_anchor_is_not_base64url`, `trust_anchor_is_the_all_zero_key`

**D. Trust anchors: unknown root, rotation, expiry, max_scope, bad config** (24): `anchor_all_keys_expired_root_signed_by_stranger`, `anchor_is_a_number`, `anchor_key_entry_unknown_field`, `anchor_key_expired`, `anchor_key_expires_exactly_now`, `anchor_key_not_yet_expired`, `anchor_keys_is_empty`, `anchor_keys_is_not_a_list`, `anchor_live_key_root_signed_by_stranger`, `anchor_max_scope_exceeded`, `anchor_max_scope_is_a_string`, `anchor_max_scope_ok`, `anchor_max_scope_star_is_not_a_wildcard`, `anchor_not_after_is_a_string`, `anchor_not_after_is_boolean`, `anchor_object_form_ok`, `anchor_rotation_new_key_signs_root`, `anchor_rotation_old_expired_new_signs_root`, `anchor_rotation_old_key_still_valid`, `anchor_rotation_root_signed_by_expired_old_key`, `anchor_unknown_field`, `root_iss_is_a_list`, `root_key_swapped`, `unknown_root`

**E. Chain structure: splice, dropped link, loops, wrong signer** (8): `broken_link_issuer_mismatch`, `broken_link_spliced_chain`, `delegating_back_to_the_root`, `dropped_middle_link`, `empty_chain`, `link_spliced_from_another_chain`, `same_agent_twice`, `wrong_signer_link`

**F. Narrowing rules: scope, expiry, depth, tool names** (15): `depth_exceeded`, `expiry_widened`, `homoglyph_control_real_tool_ok`, `homoglyph_tool_name_refused`, `max_depth_claim_boolean`, `max_depth_claim_dropped`, `max_depth_claim_exceeded`, `max_depth_claim_ok`, `max_depth_claim_raised`, `scope_list_with_non_string`, `scope_string_substring_attack`, `scope_widened`, `scope_widened_two_hops_down`, `star_scope_is_not_a_wildcard`, `tool_not_in_scope`

**G. Time: expired, not yet valid, bad time types** (3): `exp_is_boolean`, `expired_link`, `not_yet_valid`

**H. Binding and replay: arguments, chain, audience, nonce, access token** (13): `cross_server_replay`, `nonce_is_a_number`, `nonce_is_empty`, `proof_missing_audience`, `proof_not_bound_to_args`, `proof_not_bound_to_chain`, `replayed_proof`, `token_binding_ath_for_another_token`, `token_binding_ath_missing`, `token_binding_ath_not_a_string`, `token_binding_ignored_without_token`, `token_binding_ok`, `token_binding_required_but_no_token`

**I. Size limits** (3): `chain_just_under_64kb`, `chain_larger_than_64kb`, `token_larger_than_8kb`

**J. Identity check: a delegate we do not know** (3): `fooled_delegation_unknown_agent`, `identity_allow_list_known_name_wrong_key`, `identity_allow_list_ok`

**K. Control: a valid chain is accepted** (1): `valid_chain`

</details>

## STRIDE

| Letter | Name | Status | Evidence | Notes |
|---|---|---|---|---|
| S | Spoofing | **covered** | `alg_none_rejected`, `alg_hs256_root_signed_with_public_key`, `root_key_swapped`, `wrong_signer_link`, `cnf_is_the_all_zero_key`, `unknown_root` | Forged signatures, algorithm confusion, swapped roots, weak keys, a stranger as delegate (with `identity_check`). |
| T | Tampering | **covered** | `proof_not_bound_to_args`, `proof_not_bound_to_chain`, `link_spliced_from_another_chain`, `dropped_middle_link`, `bad_signature_proof` | Altered arguments, spliced or shortened chains, edited tokens. Tampering on the wire is the transport's job (see out-of-scope table in `threat-model.md`). |
| R | Repudiation | **partly** | `valid_chain` plus the audit-record tests, `tests/test_mcp_binding.py::test_a_refused_call_writes_a_refused_record_not_an_accepted_one` | Signed slips and a signed proof make "I never allowed that" hard to say, and both accepted and refused calls our own code evaluates are logged (gap G2 below is resolved). What is still missing: the log itself is not signed or immutable. |
| I | Information disclosure | **partly** | audit-record tests (no arguments, no tokens in the record) | Tokens are signed, not encrypted: anyone who sees one can read agent ids and scopes. We offer no confidentiality; that is the transport's job. |
| D | Denial of service | **partly** | `token_larger_than_8kb`, `chain_larger_than_64kb`, `depth_exceeded` | Size and depth limits stop cheap oversized input. The replay cache now evicts each entry once its own proof expires, so it no longer grows without bound under long-lived reuse (gap G1 below is narrowed, not resolved: a flood of distinct, never-reused nonces inside their own lifetime window still grows it). There is still no rate limit (gap G4; roadmap, and across servers it is a stated non-goal). |
| E | Elevation of privilege | **covered** | `scope_widened_two_hops_down`, `expiry_widened`, `max_depth_claim_raised`, `anchor_max_scope_exceeded`, `tool_not_in_scope`, `delegating_back_to_the_root` | Every widening of scope, expiry or depth is refused. |

Coverage: 6 items: 3 covered, 3 partly, 0 out of scope, 0 gap.

## OWASP Top 10 for Agentic Applications (2026)

| ID | Name | Status | Evidence | Notes |
|---|---|---|---|---|
| [ASI01](https://genai.owasp.org/agentic-applications-2026/asi01-agent-goal-hijack/) | Agent Goal Hijack | **out of scope** | - | Prompt injection changes what the agent *wants*. We cannot see that. We limit the damage to what its slips allow (`threat-model.md`). |
| [ASI02](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/) | Tool Misuse and Exploitation | **partly** | `tool_not_in_scope`, `proof_not_bound_to_args`, `homoglyph_tool_name_refused` | A tool outside the scope, or called with other arguments than were signed, is refused. Misuse of a tool the slip really allows is not stopped. |
| [ASI03](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/) | Identity and Privilege Abuse | **partly** | `scope_widened`, `unknown_root`, `same_agent_twice`, `fooled_delegation_unknown_agent`, `anchor_rotation_root_signed_by_expired_old_key` | This is the core of the project: forged identity, escalation down a chain, expired keys. Open item: no revocation of a stolen key before it expires (gap G3). |
| [ASI04](https://genai.owasp.org/agentic-applications-2026/asi04-agentic-supply-chain-vulnerabilities/) | Agentic Supply Chain Vulnerabilities | **out of scope** | - | Poisoned tools, plugins or dependencies. Not a delegation question. |
| [ASI05](https://genai.owasp.org/agentic-applications-2026/asi05-unexpected-code-execution-rce/) | Unexpected Code Execution (RCE) | **out of scope** | - | Not a delegation question. |
| [ASI06](https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/) | Memory & Context Poisoning | **out of scope** | - | We sign who may act, not whether the data behind the action is true. On the roadmap as provenance. |
| [ASI07](https://genai.owasp.org/agentic-applications-2026/asi07-insecure-inter-agent-communication/) | Insecure Inter-Agent Communication | **partly** | `cross_server_replay`, `replayed_proof`, `token_binding_ath_for_another_token`, `proof_not_bound_to_chain` | Slips and requests cannot be forged, replayed on another server, or moved to another chain. No confidentiality, and no defence for the channel itself. |
| [ASI08](https://genai.owasp.org/agentic-applications-2026/asi08-cascading-failures/) | Cascading Failures | **partly** | `depth_exceeded`, `max_depth_claim_exceeded`, `expired_link` | Depth limits, short lifetimes and narrowing limit how far one bad delegation spreads. There is no circuit breaker or rate limit (gap G4). |
| [ASI09](https://genai.owasp.org/agentic-applications-2026/asi09-human-agent-trust-exploitation/) | Human-Agent Trust Exploitation | **out of scope** | - | Whether a person understood what they approved. Roadmap: human approval for risky delegations (gap G5). |
| [ASI10](https://genai.owasp.org/agentic-applications-2026/asi10-rogue-agents/) | Rogue Agents | **partly** | `fooled_delegation_unknown_agent`, `identity_allow_list_known_name_wrong_key` | An allow-list refuses agents we do not know, and narrowing limits what a rogue agent holds. A known agent that turns bad is not detected (anomaly alerts, roadmap, gap G6) and cannot be revoked yet (G3). |

Coverage: 10 items: 0 covered, 5 partly, 5 out of scope, 0 gap.

## OWASP MCP Top 10 (beta)

| ID | Name | Status | Evidence | Notes |
|---|---|---|---|---|
| [MCP01:2025](https://owasp.org/www-project-mcp-top-10/) | Token Mismanagement & Secret Exposure | **partly** | `token_binding_ath_for_another_token`, `token_binding_required_but_no_token`, `expired_link` | Short lifetimes (proofs default to 60 s) and optional token binding shrink the use of a stolen token; the audit record never holds tokens. Storing and handling secrets is not our job. |
| [MCP02:2025](https://owasp.org/www-project-mcp-top-10/) | Privilege Escalation via Scope Creep | **covered** | `scope_widened`, `scope_widened_two_hops_down`, `anchor_max_scope_exceeded`, `max_depth_claim_raised` | Scope, depth and expiry can only shrink, and a root is capped by `max_scope`. |
| [MCP03:2025](https://owasp.org/www-project-mcp-top-10/) | Tool Poisoning | **out of scope** | - | About the tools' own content. |
| [MCP04:2025](https://owasp.org/www-project-mcp-top-10/) | Software Supply Chain Attacks & Dependency Tampering | **out of scope** | - | About dependencies. |
| [MCP05:2025](https://owasp.org/www-project-mcp-top-10/) | Command Injection & Execution | **out of scope** | - | About what the tool does with its input. |
| [MCP06:2025](https://owasp.org/www-project-mcp-top-10/) | Prompt Injection via Contextual Payloads | **out of scope** | - | Damage limited to the slips' scope; not prevented. |
| [MCP07:2025](https://owasp.org/www-project-mcp-top-10/) | Insufficient Authentication & Authorization | **covered** | `unknown_root`, `wrong_signer_link`, `proof_not_bound_to_args`, `tool_not_in_scope`, `identity_allow_list_ok` | The whole verifier: who signed, who may do what, for this call, on this server. |
| [MCP08:2025](https://owasp.org/www-project-mcp-top-10/) | Lack of Audit and Telemetry | **partly** | audit-record tests in `tests/test_anchors_identity.py` and `tests/test_mcp_binding.py` | Every accepted *or refused* call our own code evaluates writes one structured record (root, chain, tool, audience and time; plus caller and nonce if accepted, or the error code if refused) -- gap G2 below is resolved. What is still missing: the log itself is not tamper-proof. |
| [MCP09:2025](https://owasp.org/www-project-mcp-top-10/) | Shadow MCP Servers | **out of scope** | - | Governance of which servers exist. (A proof is bound to one `aud`, so a stolen proof does not work on another server: `cross_server_replay`.) |
| [MCP10:2025](https://owasp.org/www-project-mcp-top-10/) | Context Injection & Over-Sharing | **out of scope** | - | About what enters the model's context. |

Coverage: 10 items: 2 covered, 2 partly, 6 out of scope, 0 gap.

## MITRE ATLAS (release 2026.11, selected entries)

### Techniques

| ID | Name | Status | Evidence | Notes |
|---|---|---|---|---|
| [AML.T0073](https://atlas.mitre.org/techniques/AML.T0073) | Impersonation | **partly** | `wrong_signer_link`, `fooled_delegation_unknown_agent`, `identity_allow_list_known_name_wrong_key` | A cryptographic stand-in for a trusted agent is refused. Fake personas that fool a human or a model are out of scope. |
| [AML.T0091.000](https://atlas.mitre.org/techniques/AML.T0091.000) | Application Access Token | **partly** | `token_binding_ath_for_another_token`, `token_binding_required_but_no_token` | With token binding on, a proof made for another access token is refused. A stolen agent key still works until expiry (G3). |
| [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) | AI Agent Tool Invocation | **partly** | `tool_not_in_scope`, `proof_not_bound_to_args` | An adversary with access to an agent can invoke only what its slips allow, with the arguments signed. |
| [AML.T0101](https://atlas.mitre.org/techniques/AML.T0101) | Data Destruction via AI Agent Tool Invocation | **partly** | `tool_not_in_scope` | Limited by scope: a destructive tool not in the scope is refused. |
| [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086) | Exfiltration via AI Agent Tool Invocation | **partly** | `tool_not_in_scope` | Limited by scope, as above. |
| [AML.T0118](https://atlas.mitre.org/techniques/AML.T0118) | Autonomous AI Agent Communication | **partly** | `cross_server_replay`, `proof_not_bound_to_chain` | Agent-to-agent calls are signed and bound; the channel itself is out of scope. |
| [AML.T0029](https://atlas.mitre.org/techniques/AML.T0029) | Denial of AI Service | **partly** | `token_larger_than_8kb`, `chain_larger_than_64kb` | Size limits only; see STRIDE D. |
| [AML.T0034.002](https://atlas.mitre.org/techniques/AML.T0034.002) | Agentic Resource Consumption | **gap** | - | No rate limit or budget. Roadmap: a policy hook (gap G4). |
| [AML.T0051](https://atlas.mitre.org/techniques/AML.T0051) | LLM Prompt Injection | **out of scope** | - | See ASI01. |
| [AML.T0080](https://atlas.mitre.org/techniques/AML.T0080) | AI Agent Context Poisoning | **out of scope** | - | See ASI06. |
| [AML.T0110](https://atlas.mitre.org/techniques/AML.T0110) | AI Agent Tool Poisoning | **out of scope** | - | See MCP03. |
| [AML.T0010.005](https://atlas.mitre.org/techniques/AML.T0010.005) | AI Agent Tool (supply chain compromise) | **out of scope** | - | See ASI04. |
| [AML.T0055](https://atlas.mitre.org/techniques/AML.T0055) | Unsecured Credentials | **out of scope** | - | How keys and tokens are stored. |
| [AML.T0098](https://atlas.mitre.org/techniques/AML.T0098) | AI Agent Tool Credential Harvesting | **out of scope** | - | How credentials are stored and exposed. |
| [AML.T0081](https://atlas.mitre.org/techniques/AML.T0081) | Modify AI Agent Configuration | **out of scope** | - | Includes tampering with our trust-anchor config. A compromised anchor is out of scope (`threat-model.md`). |

Coverage: 15 items: 0 covered, 7 partly, 7 out of scope, 1 gap.

### Mitigations

| ID | Name | Status | Evidence | Notes |
|---|---|---|---|---|
| [AML.M0027](https://atlas.mitre.org/mitigations/AML.M0027) | Manage User-Delegated AI Agent Access | **covered** | `scope_widened_two_hops_down`, `anchor_max_scope_exceeded`, `expiry_widened` | The user's grant is the upper bound; nothing below can exceed it. |
| [AML.M0028](https://atlas.mitre.org/mitigations/AML.M0028) | Enforce Access Controls for AI Agent Tools | **covered** | `tool_not_in_scope`, `proof_not_bound_to_args` | The guard runs outside the model, before the tool body. |
| [AML.M0037](https://atlas.mitre.org/mitigations/AML.M0037) | AI Agent Authority Expansion Controls | **covered** | `scope_widened`, `max_depth_claim_raised`, `expiry_widened` | An agent cannot acquire more authority than it was granted. |
| [AML.M0026](https://atlas.mitre.org/mitigations/AML.M0026) | Manage AI Agent Service Access | **partly** | `identity_allow_list_ok`, `fooled_delegation_unknown_agent` | `identity_check` and `max_scope` limit which workflows an agent may join; deciding the workflows is the deployer's job. |
| [AML.M0024](https://atlas.mitre.org/mitigations/AML.M0024) | AI Telemetry Logging and Monitoring | **partly** | audit-record tests | Accepted and refused calls our own code evaluates are logged (gap G2, resolved). The log is not tamper-evident. |
| [AML.M0029](https://atlas.mitre.org/mitigations/AML.M0029) | Human In-the-Loop for AI Agent Actions | **gap** | - | Roadmap: human approval for risky delegations (gap G5). |
| [AML.M0038](https://atlas.mitre.org/mitigations/AML.M0038) | AI Agent Scope Drift Detection | **gap** | - | Roadmap: lineage anomaly alerts (gap G6). |
| [AML.M0030](https://atlas.mitre.org/mitigations/AML.M0030) | Restrict AI Agent Tool Invocation on Untrusted Data | **out of scope** | - | About the data an agent reads. |

Coverage: 8 items: 3 covered, 2 partly, 1 out of scope, 2 gap.

## Summary

| Framework | Items | Covered | Partly | Out of scope | Gap |
|---|---|---|---|---|---|
| STRIDE | 6 | 3 | 3 | 0 | 0 |
| OWASP Agentic Top 10 (2026) | 10 | 0 | 5 | 5 | 0 |
| OWASP MCP Top 10 (beta) | 10 | 2 | 2 | 6 | 0 |
| MITRE ATLAS techniques (selected) | 15 | 0 | 7 | 7 | 1 |
| MITRE ATLAS mitigations (selected) | 8 | 3 | 2 | 1 | 2 |

The two ATLAS rows list only the entries I chose (see Sources), so their totals are not ATLAS's totals.

## In-scope gaps and proposed vectors

G1 and G2 below, proposed when this file was first written, have since been built; their
rows now describe what shipped and what, if anything, is still open. Everything else here
is still unbuilt. Each proposal says how it would be tested and what decision it needs,
because some change a fixed rule or add behaviour.

### Gaps in the threat lists above

| ID | Gap | Seen in | Proposal | Decision needed |
|---|---|---|---|---|
| G1 | **Resolved.** `ReplayCache` now evicts each entry once its own proof's `exp` (plus skew) has passed, so it no longer grows without bound under reused or long-lived nonces. What remains: a flood of proofs with distinct, never-reused nonces, all inside their own short lifetime window, still grows the cache before eviction catches up -- tracked as `docs/dfmea.md` row `R3`, not a gap in this verifier's own rules. | STRIDE D, AML.T0029 | R3's proposal: a rate/budget policy hook (`docs/ROADMAP.md`, "Rate limits per agent and per root"). | Roadmap; decide the policy-hook shape. |
| G2 | **Resolved.** Both bindings write a `"refused"` audit record (error code, best-effort chain ids, no arguments or tokens) for every call our own verification refuses (a gRPC streaming call is refused without being verified, and writes no record): `tests/test_mcp_binding.py::test_a_refused_call_writes_a_refused_record_not_an_accepted_one`, `tests/test_grpc_binding.py::test_audit_log_has_no_args_or_tokens`. What remains: the log itself is still not signed or tamper-evident, and a transport-level rejection (before our code ever runs, e.g. gRPC's own metadata-size limit) still writes no record at all -- that is a separate, structural gap, `docs/dfmea.md` row `G6`. | STRIDE R, MCP08, AML.M0024 | Tamper-evidence: not proposed yet. The transport-level visibility gap: `docs/ROADMAP.md`, "Transport-level attempt visibility". | Open: is a tamper-evident log in scope? |
| G3 | No revocation. A stolen agent key works until its slip expires. | ASI03, ASI10, AML.T0091.000 | No vector until a revocation format exists. Planned name: `revoked_link_is_refused`. A new rule would probably need a 15th error code, so it is a design decision. | Roadmap item; decide the format first. |
| G4 | No rate limit or budget. | STRIDE D, ASI08, AML.T0034.002 | A policy hook; behaviour is the server's, so a vector is not the right tool. Across servers it is a stated non-goal. | Roadmap. |
| G5 | No human approval for risky delegations. | ASI09, AML.M0029 | Not a verifier rule. Roadmap. | Roadmap. |
| G6 | No anomaly alerts on the audit log. | ASI10, AML.M0038 | Not a verifier rule; builds on the audit log. Roadmap. | Roadmap. |

### Extra vectors I found while reading the code

These are not gaps in the lists, but cases where another implementation could plausibly disagree with us, which is what the vectors are for. All are expressible as JSON vectors.

| Proposed vector | What it pins down | Expected |
|---|---|---|
| `iat_at_skew_limit_ok`, `iat_just_past_skew_limit` | The 5-second clock skew boundary (we have a boundary vector for anchor expiry, none for `exp` or `iat`). | `ok`, then `not_yet_valid` |
| `agent_id_homoglyph_with_allow_list` | **Settled by the identifier grammar.** A delegate named with a non-ASCII look-alike letter (Greek omicron in `orch`) is refused on its characters, with or without `identity_check`. `agent_id_zero_width_space` pins the same rule for another non-ASCII character. | `malformed` |
| `audience_case_differs`, `audience_trailing_space` | `aud` is compared exactly. | `wrong_audience` |
| `args_non_ascii_digest`, `args_float_one_point_zero`, `args_key_order_does_not_matter` | The arguments digest is RFC 8785 JCS over I-JSON-safe input (`args_digest` in `records.py`). Large numbers are pinned by `args_safe_integer_ok`, `args_integer_beyond_safe_range` and `args_float_beyond_safe_range`; no vector pins non-ASCII text, `1.0` or key order yet. | `ok` |
| `scope_is_an_empty_list` | A link with no tools at all. | `tool_not_in_scope` |
| `unknown_claim_is_ignored` | Extra claims are ignored (a fixed rule). A strict implementation might refuse. | `ok` |
| `link_nbf_in_future`, `proof_nbf_in_future` | **Built.** `nbf` is enforced, the same way as `iat` (`_time_ok` in `verify.py`). | `not_yet_valid` |
| `proof_lifetime_too_long`, `proof_lifetime_exactly_300_ok` | **Built.** A proof's `exp - iat` is capped at 300 seconds (`MAX_PROOF_LIFETIME` in `verify.py`). | `malformed`, then `ok` |

## Transport bindings: MCP and gRPC

Everything above is about the verifier's own rules, which do not change by transport. Two
bindings carry the same Delegation Record chain and Invocation Proof over a real wire:
MCP (`src/agent_lineage/mcp_binding.py`, `tests/test_mcp_binding.py`,
`tests/test_mcp_http.py`) and gRPC (`src/agent_lineage/grpc_binding.py`,
`tests/test_grpc_binding.py`, `tests/test_grpc_failure_modes.py`; decision records in
`docs/decisions/`). Neither adds a rule or an error code; both map the same 14 outcomes onto
their transport's own error shape (an MCP tool error, or a gRPC status) and run the same
attacks (replay, wrong audience, widened scope, tampered arguments, confused deputy) to
confirm the same verifier gives the same answer regardless of transport
(`test_mcp_proof_does_not_verify_on_grpc`, `test_grpc_proof_does_not_verify_on_mcp`).

This changes a few rows above and in the gap list, because gRPC gives this project cases
MCP did not:

- **ASI07 (Insecure Inter-Agent Communication) / AML.T0118**: gRPC's transport-level
  metadata-size limits reject an oversized chain *before* our code runs at all --
  `docs/decisions/0002-grpc-metadata-size-limits.md` and
  `tests/test_grpc_failure_modes.py`'s metadata-size tests. This is a transport doing part
  of STRIDE D's job for us on this binding specifically, which MCP (a request body, not
  wire-level metadata) does not do.
- **MCP08:2025 (Lack of Audit and Telemetry) / AML.M0024, building on the now-resolved gap
  G2**: the gRPC binding's audit record is tested the same way as MCP's
  (`test_audit_log_has_no_args_or_tokens`), and it surfaces one wrinkle G2's original fix did
  not cover: a transport-level rejection (an oversized metadata block, an unknown method, a
  rejected non-lowercase header) never reaches our interceptor, so it never reaches the
  audit log either -- there is no "refused" record for those, only for a call our own
  verifier actually evaluated and refused. See
  `docs/decisions/0002-grpc-metadata-size-limits.md`'s consequences section.
- **MCP01:2025 (Token Mismanagement) / AML.T0091.000**: gRPC's own transport-level metadata
  key rules (keys must be lowercase ASCII) reject a case-variant provenance key before it is
  ever sent, independent of our own case-insensitive duplicate check in
  `grpc_binding._extract_metadata` -- `test_different_casing_of_the_key_is_rejected_by_grpc_itself_before_it_ever_sends`.
  Our own check still exists as defence in depth for a less strict client library.

## Keeping this file honest

This file is drafted with Claude Code and reviewed by the maintainer; it is not generated
from the code by a script, and its prose and groupings are judgment, not test output, so
they can drift. Two tests in `tests/test_claims.py` now cover part of that:
`test_every_vector_id_is_mapped_or_listed_as_unmapped` (every real vector appears somewhere
in this file) and `test_threat_coverage_group_counts_match_the_vectors` (each group's
listed count matches how many ids it actually lists). Neither test confirms that every id
*named* in a group is itself a real vector file -- that direction is still unchecked.
