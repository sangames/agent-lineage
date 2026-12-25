# agent-lineage

[![CI](https://github.com/sangames/agent-lineage/actions/workflows/ci.yml/badge.svg)](https://github.com/sangames/agent-lineage/actions/workflows/ci.yml)
[![CodeQL](https://github.com/sangames/agent-lineage/actions/workflows/codeql.yml/badge.svg)](https://github.com/sangames/agent-lineage/actions/workflows/codeql.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

agent-lineage is a checker and a test suite for the permission slips AI agents pass to each
other. Put in front of a tool, it lets a call through only when every agent in the chain was
really allowed to ask for it.

**What is different:** every call carries a signed proof bound to the tool, its exact arguments
and the server it is for. A public attack suite of 141 vectors tests this, and every refusal is
one of a closed set of 14 error codes. More in [the overview](docs/overview.md).

*Early release (v0.1): interfaces may change in later versions. Not independently audited.
Built with Claude Code (AI-assisted); the maintainer reviewed the plans and the results before
each commit. Requires Python 3.10+.*

**141 attack vectors, 1422 tests, 14 error codes.**

![Animation: user gives agent orch a slip for read_issue and delete_repo, orch gives sub-agent worker a narrower slip for read_issue only; worker's signed request for delete_repo is REFUSED as tool_not_in_scope and never reaches the tool server, while a request for read_issue is ALLOWED and does.](docs/assets/chain.svg)

Proof it runs, recorded in a terminal:

![Terminal recording: an in-scope call is accepted, an out-of-scope call is refused as tool_not_in_scope, and a reused proof is refused as replayed.](docs/assets/demo.gif)

The replay step runs [`examples/replay_check.py`](examples/replay_check.py); the other demo scenes are in [docs/demo.md](docs/demo.md).

## The problem

An agent that may only *read* support tickets hands work to a second agent. A bug, or text
inside a ticket, makes that second agent try to delete a code repository. Every agent has a
real identity, but nobody checked whether "delete a repository" was ever on its permission
slip. agent-lineage checks exactly that.

In the diagram above, each arrow between agents is one delegation step: an agent issuing a narrower slip to the
next agent down the chain. The verifier sits at the tool server.

## Try it in 2 minutes

```bash
python -m pip install agent-lineage   # library only, from PyPI
```

The demo and the attack vectors are not in that package: they need the clone.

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

python -m agent_lineage.demo      # the six-scene walkthrough: deterministic, offline

python -m pip install -e '.[demo]'   # optional: adds scene (f)
python -m agent_lineage.demo --require-all

python -m pytest -q               # 1422 tests; one needs a JDK and is skipped without one
```

What each scene does, with sample output: [docs/demo.md](docs/demo.md).

## What is guaranteed

- MCP tool wrapped with `@guard.require`: a refused call never reaches the tool body.
- Unary gRPC method behind `ProvenanceInterceptor`: the same; streaming calls are refused.
- A tool left unwrapped is not checked.
- A handler calling `guard.check` itself must not act until it returns.

The full text, with the tests that show it: [what is guaranteed](docs/usage.md#what-is-guaranteed).

## Main limits

- A restart loses replay memory, so a proof can succeed again just after one.
- A fooled agent making a call its slip allows is still allowed.
- There is no revocation yet; a short lifetime is the only brake on a stolen delegate key.
- TLS and who can reach the server are the deployer's job.
- Key management is not included.

All limits, including binding edge cases: [docs/limits.md](docs/limits.md).

## Read next

1. [Threat model](docs/threat-model.md)
2. [Attack vectors](vectors/README.md)
3. [DFMEA and how this project knows it works](docs/how-we-know.md)
4. [Design notes](docs/design-notes.md)
5. [Usage guide](docs/usage.md)
6. [Limits](docs/limits.md)

Write-up: "agent-lineage: an attack suite for signed AI agent delegation, and what it can and can't prove" (LinkedIn article, 25 Dec 2026): https://www.linkedin.com/pulse/agent-lineage-attack-suite-signed-ai-agent-delegation-saminathan-s-i0u3f

Choice of algorithm and standards:
[Why JWS, EdDSA, and nothing else](docs/how-we-know.md#why-jws-eddsa-and-nothing-else).

## Maintainer

Saminathan Sangameswaran · [LinkedIn](https://www.linkedin.com/in/saminathans/)

Report a weakness in this project through GitHub private vulnerability reporting (**Report a
vulnerability** on the repository's Security tab).

To have the suite run against another verifier, open an issue or send a message on LinkedIn;
any weakness found is shared with that verifier's maintainers privately first.

## License

Copyright 2026 Saminathan Sangameswaran. Licensed under Apache-2.0, see [`LICENSE`](LICENSE).
