# agent-lineage: notes for Claude Code

## What this project is

This is defensive security work: an open conformance test suite that checks whether verifiers correctly REFUSE invalid delegation tokens. We only run tests locally against open-source libraries installed on this machine, never against live services or other people's systems. Test inputs come from published test sets (e.g. ed25519-speccheck). Any weakness found in another project is reported privately to its maintainers first (responsible disclosure).

An attack test pack plus a reference verifier for signed agent delegation chains.
Analogy we use everywhere: **permission slips**. A user signs a slip for an agent, that agent
signs a narrower slip for another agent, and the last agent signs a request for one tool call.
The verifier is the shopkeeper who checks every slip and says no if anything is wrong.
We do NOT invent a new format. Our value is the adversarial tests that any implementation can run.

See `CLAUDE.local.md` (not in the public repo) for personal working notes.

## Commands
- Activate the virtual environment: `source .venv/bin/activate`
- Install: `pip install -e '.[dev]'`
- Run all tests: `pytest -q`

## Layout
- `src/agent_lineage/records.py`: makes the signed slips (Delegation Record) and the signed request (Invocation Proof).
- `src/agent_lineage/verify.py`: the checker. Fails closed with one of 14 fixed error codes (`errors.py`).
- `src/agent_lineage/mcp_binding.py`: MCP connection. Slips travel in the tool call's `_meta` under `agent-lineage/provenance`; `ProvenanceGuard.require` checks them before the tool runs.
- `tests/test_vectors.py`: 63 Python tests, every error code plus the newer rules (replay-cache tuple keys and eviction, I-JSON `args_digest`). `tests/test_mcp_binding.py`: 29 tests (real in-process MCP server; header handling uses a stand-in ctx because the in-process client cannot set HTTP headers; includes refused-call audit logging and its JSON-safety test). `tests/test_fuzz.py`: 73 tests (hypothesis, 2,000 examples per property; includes an injection-corpus property over iss/sub/aud/tool/scope). `tests/test_jwt_attacks.py`: 36 tests (weak keys, size limits, S >= L, algorithm confusion). `tests/test_mcp_http.py`: 6 tests (the Bearer header over real HTTP). `tests/test_anchors_identity.py`: 56 tests (anchor rotation, expiry, `max_scope`, the identity hook, the audit record).
- `vectors/*.json`: 137 language-neutral attack cases (format in `vectors/README.md`). `tests/test_json_vectors.py` (278 tests) runs them and validates each against `vectors/schema.json`. `tests/test_run_external.py`: 8 tests for the harness itself (crash/timeout/oversized-output safety, no shell, expectations-file overrides).
- `docs/threat-model.md` (what is and is not covered, with known gaps) and `docs/ROADMAP.md` (v0.2 ideas).
- `src/agent_lineage/anchors.py` (trust anchors, `load_trust_anchors`) and `src/agent_lineage/identity.py` (`static_allow_list`).
- `tools/gen_vectors.py`: regenerates `vectors/` byte for byte, including `vectors/MANIFEST.sha256`. Test keys come from seeds, so they are NOT secret; only public keys and tokens are written. `vectors/VERSION` + `CHANGELOG.md` track the format; once a vector is published it never changes again (a new rule gets a new vector).
- `vectors/schema.json`: the vector format as a JSON Schema (2020-12); `tests/test_json_vectors.py` validates every vector against it.
- `tools/run_external.py`: language-neutral harness (any program, no shell, a timeout and an output cap per vector, an optional `--expectations` file). `tools/reference_runner.py` is the protocol wrapped around our own Python verifier (137/137).
- `examples/java-runner`: a minimal Java (JDK 17+, no frameworks) implementation of a chunk of the rules, run through the harness (105 pass, 32 `not_expressible` with reasons in its `expectations.json`; see its own README).

`docs/claims.md` lists the main claims made about this project in public-facing docs, each
with its evidence; `tests/test_claims.py` checks that the evidence exists and that the
numbers match, not that every claim in prose has been enumerated there.

See `docs/design-notes.md` for the fixed design decisions (the verifier and binding
behavior that is not obvious from the code alone).
