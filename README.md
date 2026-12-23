# agent-lineage

[![CI](https://github.com/sangames/agent-lineage/actions/workflows/ci.yml/badge.svg)](https://github.com/sangames/agent-lineage/actions/workflows/ci.yml)
[![CodeQL](https://github.com/sangames/agent-lineage/actions/workflows/codeql.yml/badge.svg)](https://github.com/sangames/agent-lineage/actions/workflows/codeql.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

agent-lineage is a checker and a test suite for the permission slips AI agents pass to each
other. Put in front of a tool, it lets a call through only when every agent in the chain was
really allowed to ask for it.

**141 attack vectors, 1413 tests, 14 error codes.**

*Early release (v0.1): interfaces may change in later versions. Requires Python 3.10+.*

*Built with Claude Code (AI-assisted). The maintainer reviewed the plans and the results
before each commit.*

## The problem

When one AI agent asks another agent, or a tool, to act on its behalf, something has to prove
the request is real and allowed. This project calls that proof a permission slip: a signed note saying
"I allow you to do X, and nothing more."

Example: an agent allowed to *read* support tickets delegates work to a second agent, meant
only to read tickets too. A bug, or text inside a ticket that tricks it, makes that second
agent try to delete a code repository instead. Every agent in the chain has a real, unforged
identity -- but nobody checked whether "delete a repository" was ever on its permission slip.

Many systems check only identity: is this really agent B? agent-lineage also checks
permission: is B allowed to do this action? Signatures show who signed each slip; the slips
say what each agent was allowed.

**agent-lineage is a checker plus a test suite for the harder question: "was this specific
action actually on its slip?"**

## Goals

- **v0.1 (today).** Check, using signatures, that each permission slip in a chain is real,
  and was **only ever narrowed, never widened**, as it passed from agent to agent
  (`verify.py`: each link's `scope` must be a subset of its parent's, else `scope_widened`).
  For example, a slip granting `post_comment` and `read_issue` can be narrowed to
  `read_issue` alone, but a slip that only ever held `read_issue` can never grow one that
  also allows `delete_repo` (`vectors/scope_widened.json`).
- **v0.1 (today).** Give anyone building this kind of checker a public, language-neutral set
  of attack cases: a JSON vector format (`vectors/schema.json`) plus a documented
  command-line contract (`tools/run_external.py` -- vector JSON in on stdin, one line out
  per call on stdout), shown working end to end in both Python (`tools/reference_runner.py`,
  141/141) and Java (`examples/java-runner`, no frameworks). `vectors/README.md` also shows
  the shape in Go and Rust, as illustrations only, never run by this project.
- **v0.1 (today).** Ship one working reference checker that passes all of its own attack
  cases, so the cases can be run, and seen to work.

## What is specific here

1. At the moment of each call, agent-lineage checks that the chain was never widened (tool
   scope, expiry and depth), that the proof was signed for this exact tool, these exact
   arguments and this server, and that it has not been used before.
2. Every refusal is one of 14 fixed reasons, so another implementation can be compared line
   by line.
3. The 141 attack cases are plain JSON files with a documented command-line contract, so a
   checker in any language can run them.
4. The limits are stated openly (see "What this does not do").

All 141 vectors run against this project's Python checker; the 107 vectors of the `0.1.0` set
are mapped to public threat lists, and the 34 added since are not mapped, meaning
[`docs/threat-coverage.md`](docs/threat-coverage.md) lists them by name without classifying
them against STRIDE, the OWASP Agentic and MCP Top 10s or MITRE ATLAS.

That file sorts the original 107 into 11 attack families (forged tokens, wrong token type in
the wrong place, weak keys, trust-anchor handling, chain structure, narrowing rules, timing,
binding and replay, size limits, identity checks, and a positive control), each family's
vector count recomputed from the vectors themselves rather than hand-typed
(`tests/test_claims.py`). Grouping them this way makes it possible to see which attack
families matter most to a given deployment, instead of treating every case the same.

## Not goals

- **Permanent boundary.** Does not judge an agent's intent -- it checks its signed
  permission.
- **Planned for v0.2.** Does not, today, limit the *damage* a fooled-but-permitted agent can
  do within its own scope -- v0.2 plans argument limits (what a granted tool may be called
  with), rate limits per agent and per root, human approval for risky delegations, and
  lineage anomaly alerts (`docs/ROADMAP.md`). These reduce the damage a fooled agent can do;
  they do not judge intent.
- **Permanent boundary.** Does not replace network security: who can reach the server at
  all (firewalls, which addresses it listens on) and whether the connection itself is
  encrypted (TLS) are still the deployer's job.
- **Permanent boundary.** Does not decide whether an AI agent's output is a good idea.
- **Idea for v0.2** (`docs/ROADMAP.md`, "Collusion and fake helper agents" -- an idea,
  not a promise). Does not stop agents that are allowed in a chain from quietly passing
  information to each other outside it.

## Is this an AI agent?

No. The checker (called the verifier) is ordinary, deterministic code: given the same
input and the same clock, it always produces the same answer, and no AI model is involved in
that decision. agent-lineage checks the paperwork of AI agents; it is not one itself. The
demo in this repository has no AI model in it either, anywhere.

## Where it fits

```mermaid
flowchart LR
    user([user]) -- "issues slip #1" --> agent([agent])
    agent -- "issues narrower slip #2" --> subagent([sub-agent])
    subagent -- "signed request" --> verifier{{"verifier checks slip #1, slip #2,<br/>and the request"}}
    verifier -- "before the tool runs" --> tool[["tool server"]]
```

Each arrow between agents is one delegation step: an agent issuing a narrower slip to the
next agent down the chain. The verifier sits at the tool server.

What is guaranteed depends on how it is wired in:

- **MCP tool wrapped with `@guard.require`:** the check runs before the tool body, and a
  refused call never reaches the body
  (`tests/test_mcp_binding.py::test_missing_provenance_is_rejected`,
  `tests/test_mcp_binding.py::test_confused_deputy_out_of_scope_tool`).
- **Unary gRPC method on a server with `ProvenanceInterceptor` installed:** the same, before
  the method handler
  (`tests/test_grpc_binding.py::test_tampered_args_after_signing_is_proof_not_bound`,
  `tests/test_grpc_binding.py::test_widened_scope_confused_deputy_is_refused`). Streaming
  calls are refused without being verified.
- **A tool left unwrapped** is not checked.
- **A handler can also call `guard.check` directly.** Its body is then already running, so it
  is the handler's own code that must not act until `check` returns.

This is meant to run in the request path on every call, not only in the demo below. Scenes
(a) and (b) of the demo show an honest chain accepted, then a confused deputy refused.

## When to use it

- You run an MCP or gRPC tool server. Without a check like this, your server cannot tell
  whether the agent calling `delete_repo` was ever allowed to. It runs the call.
- You build agents that delegate work to other agents, and want a tested way to issue and
  narrow permission slips as work moves down that chain.
- You are writing your own checker, in any language, and want a public, adversarial set of
  test cases to run it against -- not just your own guesses about what might go wrong.

## Try it in 2 minutes

```bash
git clone https://github.com/sangames/agent-lineage.git
cd agent-lineage

python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate

python -m pip install -e .      # base install: the library only
```

With the base install you can issue a slip, delegate it, and verify it, in plain Python:

<!-- readme-example:start -->
```python
from agent_lineage import issue_delegation, issue_proof, verify_invocation
from agent_lineage.keys import generate, public_b64

user, agent = generate(), generate()          # two Ed25519 keypairs

# user issues agent a slip: "you may read issue #7, and nothing else"
slip = issue_delegation(user, issuer="user", delegate="agent", delegate_key=agent,
                        scope=["read_issue"])

# agent signs a proof: "I am using that slip to call read_issue(id=7), right now"
proof = issue_proof(agent, caller="agent", audience="tool-server", tool="read_issue",
                    args={"id": 7}, chain=[slip])

# the verifier checks the slip and the proof; run the tool only if this returns
verify_invocation([slip], proof, tool="read_issue", args={"id": 7},
                  audience="tool-server", trust_anchors={"user": public_b64(user)})
print("ok: the chain and the proof both check out")
```
<!-- readme-example:end -->

The demo needs more than the base install: **no scene runs without extras.** Scenes (a) to
(e) need `mcp` and `grpcio` (the `dev` or `demo` extra); scene (f) needs the `demo` extra.

```bash
python -m pip install -e '.[dev]'

python -m agent_lineage.demo      # the six-scene walkthrough below: deterministic, offline

python -m pip install -e '.[demo]'   # optional: adds scene (f)
python -m agent_lineage.demo --require-all

python -m pytest -q               # 1413 tests; one needs a JDK and is skipped without one
```

<details>
<summary>What is inside a slip</summary>

A slip is a JWS compact token: three base64url parts joined by dots -- `header.payload.signature`.
An Ed25519 signature is 64 bytes, which is always 86 characters of unpadded base64url. From a
real slip, issued by the code above:

<!-- readme-example-slip-anatomy:start -->
```python
from agent_lineage import issue_delegation
from agent_lineage.keys import generate

user, agent = generate(), generate()
slip = issue_delegation(user, issuer="user", delegate="agent", delegate_key=agent,
                        scope=["read_issue"], now=1700000000)
header_b64, payload_b64, sig_b64 = slip.split(".")
print(f"{header_b64}\n.\n{payload_b64[:40]}...\n.\n{sig_b64}")
print("signature length:", len(sig_b64), "characters")
```
<!-- readme-example-slip-anatomy:end -->

```
eyJhbGciOiJFZERTQSIsInR5cCI6ImFsLWRlbGVnYXRpb24rand0In0
.
eyJpc3MiOiJ1c2VyIiwic3ViIjoiYWdlbnQiLCJjbmYiOiJBWlBYc...
.
m6CnX8tFegh5xz8UtRsNfVCYYk5qVRiNM23z6lvPtiQ70kjtcwPVND6qSi_womYrTjA4yPher1ZQvtc2loqOBw
```

- Part 1 (header, decoded): `{"alg": "EdDSA", "typ": "al-delegation+jwt"}`.
- Part 2 (payload, decoded, truncated above): `{"iss": "user", "sub": "agent", "cnf":
  "<agent's public key>", "scope": ["read_issue"], "iat": ..., "exp": ...}`.
- Part 3: the 86-character signature, over parts 1 and 2 together.

</details>

Each "scene" below is a short, fully scripted mini-story: fixed identities, a fixed chain,
one or more tool calls, and a fixed expected outcome -- deterministic and offline, so the
same thing happens every run.

The full demo (`src/agent_lineage/demo/`) runs six scripted scenes:

- (a) an honest chain
- (b) a confused deputy
- (c) a proof mutated step by step
- (d) a rogue agent, and a refused scope-pooling attempt
- (e) the same checks again, over a real HTTP connection and a real gRPC connection
- (f) (optional, needs `pip install -e '.[demo]'`) the same guard wrapped around a real
  official MCP reference server

It exits 0 only if every expected acceptance and every expected refusal actually happened.
Scene (f) is optional and never a failure on its own; pass `--require-all` (as CI's `demo`
job does) to make a missing or broken setup for it fail loudly instead.

```bash
# the 141 attack vectors against a second, Java implementation of this project's own test
# runner, written here (no frameworks, needs JDK 17+):
# 109 pass, 9 of them via a generic refusal, 32 not expressible
cd examples/java-runner && javac Runner.java
python ../../tools/run_external.py --cmd "java -cp . Runner" \
    --vectors ../../vectors --expectations expectations.json
```

`python -m agent_lineage.demo`'s first few lines, from a real run:

<!-- demo-sample:start -->
```
agent-lineage demo -- deterministic, offline, no network beyond 127.0.0.1

=== (a) An honest chain ===
root 'user' delegates to 'orch', who delegates a narrower slip to 'worker'.
worker calls read_issue(id=7), the one tool its own slip actually grants.
  [ok] (a) honest chain, in-scope call is accepted

=== (b) Confused deputy ===
Something (a prompt injection, a bug) makes 'worker' try delete_repo -- a tool its
own slip never granted, even though orch's own slip would allow it.
    refused: Error executing tool delete_repo: agent-lineage: tool_not_in_scope: delete_repo
```
<!-- demo-sample:end -->

## Glossary

<details>
<summary>Terms used on this page</summary>

- **slip** (delegation record): a signed note saying who may act, and the one thing they are
  allowed to do -- narrower than the slip before it.
- **issuer**: whoever signs and hands over a slip (the `iss` field) -- the one letting go of
  power, who can hand over less than they received, never more.
- **chain**: the ordered list of slips from the original user down to the agent making the
  call.
- **scope**: the one specific thing a slip allows (a tool name, for example) -- it can only
  get narrower at each step down the chain, never wider.
- **proof** (invocation proof): the signed request itself -- "I am using this chain to call
  this tool, with these exact arguments, right now."
- **audience**: which tool server a proof is made for -- a proof made for one server is
  refused by any other.
- **nonce**: a random, single-use number inside a proof, so the same proof cannot be
  replayed to make the same call happen twice.
- **verifier**: the code that checks a chain and a proof before letting a tool run, and
  refuses with one fixed reason if anything is wrong.
- **trust anchor**: the public key(s) a verifier is willing to accept as the root of a chain
  -- who may issue the very first slip.
- **root issuer**: the issuer of a chain's opening slip -- the server must already trust that
  name as a trust anchor before anything built on it is accepted.
- **replay**: reusing a proof that already succeeded once, to try to make the same call
  happen twice.

</details>

## How this project knows it works

- **The attack vectors** ([`vectors/`](vectors/)) -- a fixed, published set of adversarial
  cases, one JSON file per case, run against this project's own reference checker and open
  for any other implementation to run against itself too.
- **The property tests** ([`tests/test_fuzz.py`](tests/test_fuzz.py)) -- randomly generated
  inputs, not just the fixed cases above, checking that the verifier only ever refuses with
  one of its fixed error codes and never crashes on attacker-controlled input.
- **The failure-mode analysis** ([`docs/dfmea.md`](docs/dfmea.md)). In its own words: "This
  is a row-by-row look at how agent-lineage's verifier, its two transport bindings, and the
  tooling around them could fail -- not just a list of what they are meant to do." "57 rows
  are rated for severity, occurrence and detection, then given an Action Priority
  (High/Medium/Low)." "Four real bugs were found and fixed (see "Gaps found and closed during
  the v0.1 analysis")". "One gap (`R4`, the replay cache's amnesia on restart) is a real, open
  risk, not an oversight".
- **Mutation checks** -- several of the project's own safety nets (the secret scanner's
  allowlist, the private-key guard behind it, the fuzz harness itself) are proven by
  deliberately breaking something on purpose and confirming the check actually catches it,
  not just trusted to.
- **A human review step**: every change is reviewed by the maintainer before it is
  committed -- see "Built with Claude Code" above, and the commit history itself.

## What this does

- Verifies a chain of signed delegations (JWS compact, EdDSA/Ed25519 only -- `alg: none`
  and every other algorithm is rejected) and a signed invocation proof bound to the tool
  name, the arguments exactly as sent, the chain, a nonce, and the audience.
- Scope, expiry, and `max_depth` can only narrow down a chain, never widen.
- Fails closed with one of 14 fixed error codes, a closed set defined in `errors.py`
  (below). No uncaught exception from attacker-controlled input is currently known to
  escape this project's own code. Evidence: the 2,000-example property tests per property
  (see `docs/claims.md`), not a proof of absence -- two prior cases (both `RecursionError`,
  both fixed) are tracked in `docs/dfmea.md`, rows `V16` and `RM1`. What is fuzzed: token
  claims, headers, token text and chain contents. What is not: `args` values are never
  randomly generated (every fuzzed proof is signed over `{"id": 7}`, and one property
  presents four other fixed values), nor is the type of `chain` itself. Those have named
  tests instead (`tests/test_vectors.py`, `tests/test_direct_caller_inputs.py`).
- Ships bindings for two transports: MCP (the tool-call `_meta`) and gRPC (a server
  interceptor). Each logs one structured record for every call this project's verifier
  accepts or refuses: root, chain, tool, audience, time, and (for a refusal) the error code. It never
  logs a token or an argument. A gRPC streaming call is refused as `UNIMPLEMENTED` without
  being verified, and writes no record. If writing a record and its fallback both fail, no
  record is written and the call's result is unchanged (`docs/dfmea.md` row `AU4`). A call
  gRPC's own metadata-size limit rejects never reaches
  this project's code, and leaves no record in that log at all (see
  `docs/decisions/0002-grpc-metadata-size-limits.md` and `docs/dfmea.md` row `G6`).
- Supplies 141 attack vectors, in a transport- and language-neutral JSON format
  (`vectors/schema.json`), plus a harness (`tools/run_external.py`) any implementation in
  any language can run itself through.

## What this does not do

- **Restart loses replay memory.** The replay cache lives in one process's memory; a proof
  "replayed" just before a restart can succeed again right after. A shared, persistent
  replay store is on the roadmap.
- **A fooled agent making an allowed call is still allowed.** Signatures prove who signed
  what, not whether an agent's own intent was manipulated (a prompt injection, for example).
  Concretely: an agent holding a slip that grants `read_issue` and `post_comment` reads a
  ticket whose text carries a hidden instruction, and is tricked into calling `read_issue`
  on a different, private ticket, then `post_comment` to paste that private ticket's
  contents as a public comment -- both calls are inside what the slip allows, so v0.1
  accepts them; this project does not second-guess a call the chain really does grant.
  Limiting what a granted tool may be called with, not just which tool, is a separate
  planned v0.2 item, "argument limits" (`docs/ROADMAP.md`). v0.1 also does not track where
  the data behind a call came from -- whether an argument or a decision was shaped by an
  earlier tool result or memory write is invisible to the verifier. Signed data provenance
  for exactly that is a planned v0.2 item too (`docs/ROADMAP.md`, "Data provenance").
- **The transport itself is the deployer's job.** TLS, which sockets a process may open, and
  confidentiality of the token on the wire are all out of scope; this project checks what a
  slip and a proof say, not how safely they travelled to get here.
- **No revocation yet.** The only brake on a stolen delegate key is a short lifetime, not a
  way to say "this key is no longer good" before it expires.
- **Not independently audited.** Early release (v0.1): interfaces may change in later versions. The code is
  AI-assisted (Claude Code) and maintainer-reviewed, not externally audited.
- **Changed in 0.1.1:** an MCP call that sends `"arguments": null` is now refused as `malformed`.
  Leave the key out, or send `{}`.
- **Key management is not included.** The key helpers in `keys.py` exist for tests and the
  demo. In production, keep signing keys in a proper key management service or hardware
  module, and protect them like any other credential.
- **Collusion between agents already in the chain** is out of scope (see "Not goals" above);
  tracked on the roadmap (`docs/ROADMAP.md`, "Collusion and fake helper agents").
- See `docs/threat-model.md` for the full list, including what each boundary means in
  practice, and `docs/ROADMAP.md` for what is planned (not promised) past this.

<details>
<summary>Edge cases: the MCP and gRPC bindings, and two chain rules</summary>

- **gRPC uses up the nonce first.** A call is logged as accepted and its nonce used before the
  request is decoded, so a request that then fails to decode cannot be retried with that proof.
- **gRPC does not read an `Authorization: Bearer` header** for token binding; the MCP guard does.
- **The MCP guard finds no token** in a non-Bearer or empty `Authorization` header, and reads only
  the first such header. With `require_token_binding` off and no `access_token` set, `ath` is
  then not checked.
- **Unknown gRPC methods** get `UNIMPLEMENTED` and no audit record.
- **One public key may appear under two agent names** in a chain; the no-repeat rule is on names.
- **`identity_check` is not called on the root issuer**, only on each delegate.

</details>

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

## Using the checker

See "What your server gets back" below for what a tool or handler receives on success, what
a refused caller sees, and what the audit log records.

The snippets on this page are tested. `tests/test_readme_example.py` runs the Python blocks
and checks their output (the printed lines, the verified caller, the 86-character signature).
The gRPC blocks need a compiled `.proto` service, so `tests/test_grpc_readme_example.py`
parses them instead (`ast`) and checks that the imported names still exist, that keyword
arguments match the real signatures (`inspect.signature`), and that the error members used
are real. `tests/test_demo.py` checks that the demo sample is an exact prefix of real output.

### MCP

<!-- readme-example-mcp:start -->
```python
import asyncio
from mcp import Client
from mcp.server.mcpserver import Context, MCPServer

from agent_lineage import issue_delegation, issue_proof
from agent_lineage.keys import generate, public_b64
from agent_lineage.mcp_binding import ProvenanceGuard, provenance_meta

async def main():
    user, agent = generate(), generate()
    guard = ProvenanceGuard(trust_anchors={"user": public_b64(user)}, audience="issues-server")
    server = MCPServer("issues")

    @server.tool()
    @guard.require
    async def read_issue(id: int, ctx: Context) -> str:
        return f"issue {id}"

    @server.tool()
    @guard.require
    async def delete_repo(name: str, ctx: Context) -> str:
        return "deleted"

    # client side: issue the slip, sign the proof, attach both to the call
    slip = issue_delegation(user, issuer="user", delegate="agent", delegate_key=agent,
                            scope=["read_issue"])
    proof = issue_proof(agent, caller="agent", audience="issues-server", tool="read_issue",
                        args={"id": 7}, chain=[slip])

    async with Client(server) as c:
        r = await c.call_tool("read_issue", {"id": 7}, meta=provenance_meta([slip], proof))
        print("ok:", r.content[0].text)

        # refused: this slip never granted delete_repo
        bad_proof = issue_proof(agent, caller="agent", audience="issues-server",
                                tool="delete_repo", args={"name": "prod"}, chain=[slip])
        r2 = await c.call_tool("delete_repo", {"name": "prod"},
                               meta=provenance_meta([slip], bad_proof))
        print("refused:", r2.is_error, r2.content[0].text)  # tool_not_in_scope

asyncio.run(main())
```
<!-- readme-example-mcp:end -->

**Client side: an ordinary MCP client does not do any of this on its own.** Nothing in the MCP
protocol or its official client issues a slip, signs a proof, or attaches `_meta`
automatically -- the calling code must call `issue_delegation`, `issue_proof` and
`provenance_meta` itself, every time, exactly as shown above.

### gRPC

Same verifier, same 14 codes, carried in call metadata instead of `_meta`; the interceptor
checks before the method handler runs (`grpc_binding.py`). A real example needs a compiled
`.proto` service, so this block is checked without being run (see the top of this section).

<!-- readme-example-grpc:start -->
```python
from agent_lineage.grpc_binding import (ProvenanceInterceptor, RECOMMENDED_SERVER_OPTIONS,
                                        issue_grpc_proof, provenance_metadata)

# server side: one interceptor, shared by every method on the server
interceptor = ProvenanceInterceptor(trust_anchors={"user": public_b64(user)},
                                    audience="issues-server")
server = grpc.server(pool, interceptors=[interceptor], options=RECOMMENDED_SERVER_OPTIONS)

# client side: sign over the request's exact serialized bytes, then attach the metadata
proof = issue_grpc_proof(agent, caller="agent", audience="issues-server", method=METHOD,
                         raw_request=request.SerializeToString(), chain=[slip])
stub.SomeMethod(request, metadata=provenance_metadata([slip], proof))
```
<!-- readme-example-grpc:end -->

**Client side: the same as MCP** -- see the note above.

### What your server gets back

**On success:**

- Both bindings compute a `Verified` (`root`, `chain`, `caller`, `tool`, `audience`,
  `nonce`, `time`) and log it, but neither hands it to your code automatically.
- For MCP, call `guard.check(ctx, tool, args)` yourself, inside the tool body, instead of
  relying only on `@guard.require`, and read `.caller`/`.chain`/`.root` off the result.
- Using both on the same tool makes the second check refuse the call as `replayed`, since
  the first one already consumed the proof's nonce.
- **The gRPC interceptor has no equivalent at all today: a handler cannot read the
  verified caller under any circumstance** (`docs/ROADMAP.md`, "Pass `Verified` through to
  the handler").

**On refusal:**

- MCP returns `is_error=True` with text `"agent-lineage: <code>: <detail>"` -- the error
  code is always present as plain text, never a separate field.
- gRPC aborts with status `UNAUTHENTICATED` or `PERMISSION_DENIED` (only two buckets) and
  the same `"agent-lineage: <code>: <detail>"` as its details string.
- **v0.1 has no way to reduce or generalize this: whatever a `VerificationError` says is
  exactly what the caller sees, on both transports, always.**
- Every message `verify.py` can raise was reviewed: each is built from structural facts (a
  field name, a length limit, a link index) or from identifiers the caller's own request
  already named (a tool name, a claimed root id, a claimed audience, an argument's key).
- `tests/test_json_vectors.py::test_refusal_detail_never_contains_a_token_or_the_call_arguments`
  checks, over all 141 vectors, that no full token and none of a call's own argument
  values ever appear in one.
- Three call sites pass an exception's own text through: `_decode` in `verify.py` (a
  residual `jwt.PyJWTError`), `AnchorConfigError` in `anchors.py` (a bad key in trust-anchor
  config), and `verify_invocation`'s `args: ...` refusal (from `rfc8785`, and from the key
  paths `_reject_unsafe_numbers` builds in `records.py`).
- The `args: ...` text can name argument **keys**, at whatever length the caller sent. It
  does not repeat argument **values** (`tests/test_direct_caller_inputs.py`).
- The first two were read and found structural (e.g. `"an Ed25519 public key is 32 bytes"`,
  never the key's own bytes). That is **reviewed, not tested**: a future PyJWT or
  `cryptography` upgrade could reword one without anything here catching it.

<!-- readme-example-mcp-return-value:start -->
```python
import asyncio
from mcp import Client
from mcp.server.mcpserver import Context, MCPServer

from agent_lineage import issue_delegation, issue_proof
from agent_lineage.keys import generate, public_b64
from agent_lineage.mcp_binding import ProvenanceGuard, provenance_meta

async def main():
    user, agent = generate(), generate()
    guard = ProvenanceGuard(trust_anchors={"user": public_b64(user)}, audience="issues-server")
    server = MCPServer("issues")

    @server.tool()
    async def read_issue(id: int, ctx: Context) -> str:
        verified = guard.check(ctx, "read_issue", {"id": id})  # not @guard.require: the result is needed
        return f"issue {id} for {verified.caller}"

    slip = issue_delegation(user, issuer="user", delegate="agent", delegate_key=agent,
                            scope=["read_issue"])
    proof = issue_proof(agent, caller="agent", audience="issues-server", tool="read_issue",
                        args={"id": 7}, chain=[slip])

    async with Client(server) as c:
        r = await c.call_tool("read_issue", {"id": 7}, meta=provenance_meta([slip], proof))
        print("got:", r.content[0].text)

asyncio.run(main())
```
<!-- readme-example-mcp-return-value:end -->

<!-- readme-example-grpc-refusal:start -->
```python
import grpc

try:
    stub.SomeMethod(request, metadata=provenance_metadata([slip], proof))
except grpc.RpcError as e:
    print("refused:", e.code(), e.details())  # e.g. PERMISSION_DENIED, "agent-lineage: tool_not_in_scope"
```
<!-- readme-example-grpc-refusal:end -->

**The audit log** (`agent_lineage.audit`, one JSON line per call) records `root, chain,
caller, tool, aud, nonce, time` on success; `error, root, chain, tool, aud, time` on
refusal -- no `caller`, no `nonce` on a refusal, and its `root`/`chain` there are only an
unverified, best-effort peek at the token text, unlike the verified pair in a success
record. Never arguments, never tokens, either way.

## How a server knows who to trust

A server is handed `trust_anchors`: the only root names it accepts, each with one or more
public keys and an optional `max_scope` ceiling on what the root link may ever grant
(`anchors.py`). A key rotates by adding a new one and letting the old one's `not_after`
pass; a root whose only keys have all expired is refused as `unknown_root`.

An operator configures `trust_anchors` once, at server startup, usually via
`load_trust_anchors` (`anchors.py`) -- not per call. Whoever controls that configuration
decides who the server trusts as a root, i.e. who may sign a chain's root slip:

<!-- readme-example-trust-anchors:start -->
```python
from agent_lineage.anchors import load_trust_anchors
from agent_lineage.keys import generate, public_b64

user = generate()
trust_anchors = load_trust_anchors({"user": {"keys": [{"key": public_b64(user)}]}})
print("root names:", list(trust_anchors))
```
<!-- readme-example-trust-anchors:end -->

Trusting a root's signature is not the same as trusting every name under it. An optional
`identity_check(sub, cnf) -> bool` hook, called for every link, can refuse a delegate you
don't recognise even with a perfectly valid signature (`identity.py` ships one example: a
fixed allow-list). Without this hook, any name a root is willing to delegate to is accepted.

`audience` is the third piece: a proof is signed for one specific server; any other server
refuses it as `wrong_audience`, regardless of how valid the chain is.

**Scope:** all of this is the server's side -- see "Using the checker" above for what the
client must still do itself.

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

## More

- [`docs/write-your-own-checker.md`](docs/write-your-own-checker.md) -- if you are
  implementing a verifier in another language: the vector format, the command-line
  contract, and how to run `tools/run_external.py` against your own program.
- [`docs/threat-model.md`](docs/threat-model.md) -- what is, and is not, covered, with known
  gaps stated plainly.
- [`docs/threat-coverage.md`](docs/threat-coverage.md) -- the same vectors and rules mapped
  against STRIDE, the OWASP Agentic and MCP Top 10s, and MITRE ATLAS. It maps the original
  `0.1.0` set (see "What is specific here"); mapping the rest is tracked in
  [`docs/ROADMAP.md`](docs/ROADMAP.md).
- [`docs/dfmea.md`](docs/dfmea.md) -- a failure-mode-and-effects analysis of the verifier
  itself (57 rows), including which controls are mutation-tested, not just read and assumed
  to work.
- [`docs/decisions/`](docs/decisions/) -- short decision records for choices in the gRPC
  binding that are not obvious from the code alone.
- [`docs/ROADMAP.md`](docs/ROADMAP.md) -- ideas for what comes after this, not promises.
- [`docs/claims.md`](docs/claims.md) -- lists the main claims on this page with their
  evidence; `tests/test_claims.py` checks the evidence exists and the numbers match.
- [`SECURITY.md`](SECURITY.md) -- how to report a vulnerability, and the disclosure
  timeline.

## Third-party notices

Demo scene (f) (optional) places this project's guard, in a small purpose-built proxy, in front of the
unmodified official MCP server `mcp-server-git` 2026.12.18, locally: one accepted and one
refused call. This project does not modify its code and makes no claim here about its security. It is
[`mcp-server-git`](https://pypi.org/project/mcp-server-git/2026.12.18/) on PyPI, from
[`modelcontextprotocol/servers`](https://github.com/modelcontextprotocol/servers/tree/main/src/git),
licensed under the MIT License -- see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)
for the full license text. It is an optional dependency, under the `demo` extra, not
installed by default.

## If you maintain a delegation verifier

If you maintain a delegation verifier, either open an issue asking for this suite to be run
against it, or run it yourself -- the vectors and the harness are both public. A run by this
project is done locally, against the implementation's own public code, and a weakness found
is reported to the maintainer privately first, before anything is said publicly.

## Versions

`pyproject.toml`'s package version and `vectors/VERSION` (the attack-vector format's own
version) are independent on purpose, like a schema version and the library that reads it --
see `CHANGELOG.md`. "v0.2" in `docs/ROADMAP.md` names this project's *next* release, not
`vectors/VERSION`; where the two share leading digits, that is a coincidence, not a link
between them.

## Maintainer

Saminathan Sangameswaran · [LinkedIn](https://www.linkedin.com/in/saminathans/)

Report a weakness in this project through GitHub private vulnerability reporting (**Report a
vulnerability** on the repository's Security tab).

To have the suite run against another verifier, open an issue or send a message on LinkedIn;
any weakness found is shared with that verifier's maintainers privately first.

## License

Copyright 2026 Saminathan Sangameswaran. Licensed under Apache-2.0, see [`LICENSE`](LICENSE).
