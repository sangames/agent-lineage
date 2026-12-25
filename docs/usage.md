# Usage guide

[Back to the README](../README.md)

How to wire the checker into an MCP or gRPC server, what it returns and what it logs.

## What is guaranteed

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

This is meant to run in the request path on every call, not only in the demo. Scenes
(a) and (b) of [the demo](demo.md) show an honest chain accepted, then a confused deputy refused.

## Using the checker

See [What your server gets back](#what-your-server-gets-back) below for what a tool or handler receives on success, what
a refused caller sees, and what the audit log records.

The snippets in the README, in this guide and in [anatomy.md](anatomy.md) are tested. `tests/test_readme_example.py` runs the Python blocks
and checks their output (the printed lines, the verified caller, the 86-character signature).
The gRPC blocks need a compiled `.proto` service, so `tests/test_grpc_readme_example.py`
parses them instead (`ast`) and checks that the imported names still exist, that keyword
arguments match the real signatures (`inspect.signature`), and that the error members used
are real. `tests/test_demo.py` checks that the demo sample in [demo.md](demo.md) is an exact prefix of real output.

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

        # refused: this slip does not allow delete_repo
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

**Scope:** all of this is the server's side -- see [Using the checker](#using-the-checker) above for what the
client must still do itself.
