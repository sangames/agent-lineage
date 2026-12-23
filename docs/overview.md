# Overview

[Back to the README](../README.md)

What agent-lineage is for, what makes up this release, and what it is not.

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
4. The limits are stated openly (see [the limits](limits.md)).

All 141 vectors run against this project's Python checker; the 107 vectors of the `0.1.0` set
are mapped to public threat lists, and the 34 added since are not mapped, meaning
[`docs/threat-coverage.md`](threat-coverage.md) lists them by name without classifying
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

## Where the verifier sits

Each arrow between agents is one delegation step: an agent issuing a narrower slip to the
next agent down the chain. The verifier sits at the tool server.

The animation in the README is [`assets/chain.svg`](assets/chain.svg), an illustration of demo
scene (b), not recorded output; `tests/test_chain_illustration.py` checks both outcomes on the
same slips. It is also saved as a still of the refusal
([`chain.png`](assets/chain.png)), an [MP4](assets/chain.mp4) and a [GIF](assets/chain.gif). The
earlier diagram's Mermaid source, kept as text:

```text
flowchart LR
    user([user]) -- "issues slip #1" --> agent([agent])
    agent -- "issues narrower slip #2" --> subagent([sub-agent])
    subagent -- "signed request" --> verifier{{"verifier checks slip #1, slip #2,<br/>and the request"}}
    verifier -- "before the tool runs" --> tool[["tool server"]]
```

## When to use it

- You run an MCP or gRPC tool server. Without a check like this, your server cannot tell
  whether the agent calling `delete_repo` was ever allowed to. It runs the call.
- You build agents that delegate work to other agents, and want a tested way to issue and
  narrow permission slips as work moves down that chain.
- You are writing your own checker, in any language, and want a public, adversarial set of
  test cases to run it against -- not just your own guesses about what might go wrong.

## What this does

- Verifies a chain of signed delegations (JWS compact, EdDSA/Ed25519 only -- `alg: none`
  and every other algorithm is rejected) and a signed invocation proof bound to the tool
  name, the arguments exactly as sent, the chain, a nonce, and the audience.
- Scope, expiry, and `max_depth` can only narrow down a chain, never widen.
- Fails closed with one of 14 fixed error codes, a closed set defined in `errors.py`
  ([the table](errors-and-transports.md#the-14-error-codes)). No uncaught exception from attacker-controlled input is currently known to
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

## Versions

`pyproject.toml`'s package version and `vectors/VERSION` (the attack-vector format's own
version) are independent on purpose, like a schema version and the library that reads it --
see `CHANGELOG.md`. "v0.2" in `docs/ROADMAP.md` names this project's *next* release, not
`vectors/VERSION`; where the two share leading digits, that is a coincidence, not a link
between them.

## More

- [`docs/write-your-own-checker.md`](write-your-own-checker.md) -- if you are
  implementing a verifier in another language: the vector format, the command-line
  contract, and how to run `tools/run_external.py` against your own program.
- [`docs/threat-model.md`](threat-model.md) -- what is, and is not, covered, with known
  gaps stated plainly.
- [`docs/threat-coverage.md`](threat-coverage.md) -- the same vectors and rules mapped
  against STRIDE, the OWASP Agentic and MCP Top 10s, and MITRE ATLAS. It maps the original
  `0.1.0` set (see "What is specific here"); mapping the rest is tracked in
  [`docs/ROADMAP.md`](ROADMAP.md).
- [`docs/dfmea.md`](dfmea.md) -- a failure-mode-and-effects analysis of the verifier
  itself (57 rows), including which controls are mutation-tested, not just read and assumed
  to work.
- [`docs/decisions/`](decisions/) -- short decision records for choices in the gRPC
  binding that are not obvious from the code alone.
- [`docs/ROADMAP.md`](ROADMAP.md) -- ideas for what comes after this, not promises.
- [`docs/claims.md`](claims.md) -- lists the main claims in this project's docs with their
  evidence; `tests/test_claims.py` checks the evidence exists and the numbers match.
- [`SECURITY.md`](../SECURITY.md) -- how to report a vulnerability, and the disclosure
  timeline.
- [Glossary](glossary.md), [slip and proof anatomy](anatomy.md), [error codes and transports](errors-and-transports.md)
  and [the demo](demo.md).
