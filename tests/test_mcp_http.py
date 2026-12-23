"""The `Authorization: Bearer` header path over REAL HTTP.

The in-process MCP client cannot set HTTP headers, so tests/test_mcp_binding.py checks the header
logic with a stand-in ctx. Here nothing is stood in for: a guarded MCP server runs on streamable
HTTP on 127.0.0.1 (in this process, under uvicorn) and the official MCP `Client` calls it over a
real TCP connection, with the header set on the HTTP client the transport uses.
(We did NOT need the raw-httpx fallback: the official client route works.)

The rule under test: the guard reads the access token from the header, so a token counts as
"given", and the proof's `ath` must then match it.

Port 0, not a "free port" probe: we ask uvicorn's own listening socket for port 0 (meaning "the
OS picks one") and then read back which port it actually bound, from the live socket, after it
is already listening. An earlier version probed a free port with a throwaway socket, then closed
it and started uvicorn on that same port number; closing and reopening left a gap in which
another process (including a concurrent run of this very test) could take the port first, so the
server failed to bind. That showed up as a rare, unreproducible failure under load. Binding port
0 all the way through removes the gap: nothing is ever "free" because it is never released.
"""
import asyncio
import contextlib

import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
from mcp.server.mcpserver import Context, MCPServer

from agent_lineage import issue_proof
from agent_lineage.mcp_binding import provenance_meta
from test_mcp_binding import AUD, build_world, text

pytestmark = pytest.mark.anyio
TOKEN = "real-http-access-token"


@pytest.fixture
def anyio_backend():
    return "asyncio"


@contextlib.asynccontextmanager
async def serving(server):
    """Run the MCP server on 127.0.0.1, port 0 (the OS picks it); always shut it down."""
    config = uvicorn.Config(server.streamable_http_app(), host="127.0.0.1", port=0,
                            log_level="warning", lifespan="on")
    uv = uvicorn.Server(config)
    task = asyncio.ensure_future(uv.serve())

    async def _wait_until_started():  # asyncio.wait_for, not asyncio.timeout: Python 3.10
        while not uv.started:         # has no asyncio.timeout (added in 3.11); wait_for is
            if task.done():           # supported on every version this project targets.
                task.result()
                raise RuntimeError("server stopped before it started")
            await asyncio.sleep(0.01)

    try:
        await asyncio.wait_for(_wait_until_started(), timeout=10)  # wait for "started", not a guessed sleep
        port = uv.servers[0].sockets[0].getsockname()[1]  # the port the OS actually gave us
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        uv.should_exit = True
        try:
            await asyncio.wait_for(task, timeout=10)
        except asyncio.TimeoutError:  # not `TimeoutError`: on 3.10 they are different classes
            uv.force_exit = True
            await task


async def call(w, url, *, bearer=None, ath_for=None, tool="read_issue", args=None):
    """Call over HTTP. `bearer`: the token sent in the header (None = no header).
    `ath_for`: the token the proof is bound to (None = the proof has no ath)."""
    args = {"id": 7} if args is None else args
    proof = issue_proof(w["worker"], caller="worker", audience=AUD, tool=tool, args=args,
                        chain=w["chain"], access_token=ath_for)
    headers = {"Authorization": f"Bearer {bearer}"} if bearer is not None else None
    http = create_mcp_http_client(headers=headers)
    async with http:
        async with Client(streamable_http_client(url, http_client=http)) as c:
            return await asyncio.wait_for(
                c.call_tool(tool, args, meta=provenance_meta(w["chain"], proof)), timeout=20)


async def test_right_token_with_matching_ath_is_ok():
    w = build_world()
    async with serving(w["server"]) as url:
        r = await call(w, url, bearer=TOKEN, ath_for=TOKEN)
    assert not r.is_error and text(r) == "issue 7"
    assert w["ran"] == [("read_issue", 7)]


async def test_wrong_token_in_the_header_is_proof_not_bound():
    w = build_world()
    async with serving(w["server"]) as url:
        r = await call(w, url, bearer="some-other-token", ath_for=TOKEN)
    assert r.is_error and "proof_not_bound" in text(r)
    assert w["ran"] == []


async def test_header_sent_but_proof_has_no_ath_is_proof_not_bound():
    """A token in the header counts as given, so a proof without `ath` is refused."""
    w = build_world()
    async with serving(w["server"]) as url:
        r = await call(w, url, bearer=TOKEN, ath_for=None)
    assert r.is_error and "proof_not_bound" in text(r)
    assert w["ran"] == []


async def test_no_header_with_require_token_binding_is_proof_not_bound():
    w = build_world(require_token_binding=True)
    async with serving(w["server"]) as url:
        r = await call(w, url, bearer=None, ath_for=TOKEN)
    assert r.is_error and "proof_not_bound" in text(r)
    assert w["ran"] == []


async def test_no_header_without_require_token_binding_is_ok():
    w = build_world()
    async with serving(w["server"]) as url:
        r = await call(w, url, bearer=None, ath_for=None)
    assert not r.is_error and text(r) == "issue 7"
    assert w["ran"] == [("read_issue", 7)]


async def test_a_refused_call_does_not_hurt_the_next_one_on_the_same_server():
    """The server stays up and a bad call does not poison the replay cache for a good one."""
    w = build_world()
    async with serving(w["server"]) as url:
        bad = await call(w, url, bearer="wrong", ath_for=TOKEN)
        good = await call(w, url, bearer=TOKEN, ath_for=TOKEN)
    assert bad.is_error and not good.is_error
    assert w["ran"] == [("read_issue", 7)]


async def test_explicit_null_arguments_from_a_raw_client_are_refused():
    """The official client leaves `arguments` out when there are none; another client may send
    `null`. Send one real request by hand, to see that the guard receives it as sent."""
    w = build_world()
    ran = []

    server = MCPServer("issues")

    @server.tool(name="read_issue")  # a no-argument tool under a name the chain grants
    @w["guard"].require(name="read_issue")
    async def read_issue(ctx: Context) -> str:
        ran.append(True)
        return "pong"

    proof = issue_proof(w["worker"], caller="worker", audience=AUD, tool="read_issue", args={},
                        chain=w["chain"])
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "read_issue", "arguments": None,
                       "_meta": provenance_meta(w["chain"], proof)}}
    headers = {"Accept": "application/json, text/event-stream"}
    async with serving(server) as url:
        async with create_mcp_http_client() as raw:  # no MCP client: the body goes as written
            hello = await raw.post(url, headers=headers, timeout=20, json={
                "jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "raw", "version": "0"}}})
            headers["mcp-session-id"] = hello.headers["mcp-session-id"]
            headers["mcp-protocol-version"] = "2025-06-18"
            await raw.post(url, headers=headers, timeout=20,
                           json={"jsonrpc": "2.0", "method": "notifications/initialized"})
            reply = await raw.post(url, json=body, headers=headers, timeout=20)
    assert "malformed" in reply.text
    assert ran == []
