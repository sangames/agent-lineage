# The demo

[Back to the README](../README.md)

A walk through what the verifier allows and refuses, and a second implementation of the test runner.

## About the recording

The GIF in the README shows scenes (a) and (b) of the demo, trimmed with `sed` and paced for
reading, then [`examples/replay_check.py`](../examples/replay_check.py), which needs only the
base install. Its text is in [`assets/demo.cast`](assets/demo.cast), so it can be searched. To
regenerate the GIF from that file, with [agg](https://github.com/asciinema/agg), from the
repository root:

```bash
agg --font-size 15 --idle-time-limit 10 --last-frame-duration 4 docs/assets/demo.cast docs/assets/demo.gif
```

## Run it

Install the extras first (see [Try it in 2 minutes](../README.md#try-it-in-2-minutes)), then:

```bash
python -m agent_lineage.demo
python -m agent_lineage.demo --require-all   # fails if scene (f) cannot run
```

## The scenes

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

## Sample output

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

## The Java test runner

```bash
# the 141 attack vectors against a second, Java implementation of this project's own test
# runner, written here (no frameworks, needs JDK 17+):
# 109 pass, 9 of them via a generic refusal, 32 not expressible
cd examples/java-runner && javac Runner.java
python ../../tools/run_external.py --cmd "java -cp . Runner" \
    --vectors ../../vectors --expectations expectations.json
```

## Third-party notices

Demo scene (f) (optional) places this project's guard, in a small purpose-built proxy, in front of the
unmodified official MCP server `mcp-server-git` 2026.12.18, locally: one accepted and one
refused call. This project does not modify its code and makes no claim here about its security. It is
[`mcp-server-git`](https://pypi.org/project/mcp-server-git/2026.12.18/) on PyPI, from
[`modelcontextprotocol/servers`](https://github.com/modelcontextprotocol/servers/tree/main/src/git),
licensed under the MIT License -- see [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md)
for the full license text. It is an optional dependency, under the `demo` extra, not
installed by default.
