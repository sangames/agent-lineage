"""Scene (e): the same checks, run over real localhost transports instead of a bare
function call -- a real MCP server on streamable HTTP, and a real gRPC server.
Scene (f): the same guard, in a proxy we wrote, placed in front of a real, unmodified,
official MCP reference server (mcp-server-git) -- see scene_f_official_server's docstring."""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent import futures

import grpc
import uvicorn
from mcp import Client, ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
from mcp.server.mcpserver import Context, MCPServer

from agent_lineage import issue_delegation, issue_proof
from agent_lineage.grpc_binding import (RECOMMENDED_SERVER_OPTIONS, ProvenanceInterceptor,
                                        issue_grpc_proof, provenance_metadata)
from agent_lineage.keys import generate, public_b64
from agent_lineage.mcp_binding import META_KEY, ProvenanceGuard, provenance_meta

from . import AUD, NOW, check, observe, say, skip


@contextlib.asynccontextmanager
async def _serving_mcp(server):
    config = uvicorn.Config(server.streamable_http_app(), host="127.0.0.1", port=0,
                            log_level="warning", lifespan="on")
    uv = uvicorn.Server(config)
    task = asyncio.ensure_future(uv.serve())

    async def _wait_until_started():
        while not uv.started:
            if task.done():
                task.result()
                raise RuntimeError("server stopped before it started")
            await asyncio.sleep(0.01)

    try:
        await asyncio.wait_for(_wait_until_started(), timeout=10)
        port = uv.servers[0].sockets[0].getsockname()[1]
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        uv.should_exit = True
        try:
            await asyncio.wait_for(task, timeout=10)
        except asyncio.TimeoutError:
            uv.force_exit = True
            await task


async def scene_e_mcp():
    say("\n=== (e), part 1: the same checks over real HTTP ===")
    user, worker = generate(), generate()
    l0 = issue_delegation(user, issuer="user", delegate="worker", delegate_key=worker,
                          scope=["read_issue"], now=NOW)
    chain = [l0]
    guard = ProvenanceGuard(trust_anchors={"user": public_b64(user)}, audience=AUD,
                            require_token_binding=True, clock=lambda: NOW)
    server = MCPServer("demo-http")

    @server.tool()
    @guard.require
    async def read_issue(id: int, ctx: Context) -> str:
        return f"issue {id}"

    token = "demo-access-token"  # demo-only shortcut: a placeholder bearer token, not a real credential
    async with _serving_mcp(server) as url:
        good_proof = issue_proof(worker, caller="worker", audience=AUD, tool="read_issue",
                                 args={"id": 7}, chain=chain, access_token=token, now=NOW)
        http = create_mcp_http_client(headers={"Authorization": f"Bearer {token}"})
        async with http:
            async with Client(streamable_http_client(url, http_client=http)) as c:
                r = await asyncio.wait_for(c.call_tool(
                    "read_issue", {"id": 7}, meta=provenance_meta(chain, good_proof)), timeout=20)
        say("    right bearer token, matching proof: " +
            ("accepted" if not r.is_error else f"unexpectedly refused: {r.content[0].text}"))
        check("(e.1) MCP over HTTP, right token accepted", not r.is_error)

        bad_proof = issue_proof(worker, caller="worker", audience=AUD, tool="read_issue",
                                args={"id": 7}, chain=chain, nonce="demo-http-2", now=NOW)
        http2 = create_mcp_http_client(headers={"Authorization": f"Bearer {token}"})
        async with http2:
            async with Client(streamable_http_client(url, http_client=http2)) as c:
                r2 = await asyncio.wait_for(c.call_tool(
                    "read_issue", {"id": 7}, meta=provenance_meta(chain, bad_proof)), timeout=20)
        say("    header present, but the proof has no matching 'ath': refused")
        say(f"    server said: {r2.content[0].text}")
        check("(e.2) MCP over HTTP, header without matching ath refused",
              r2.is_error and "proof_not_bound" in r2.content[0].text)


def _grpc_generic_handler(behavior):
    class _Handler(grpc.GenericRpcHandler):
        def service(self, handler_call_details):
            return grpc.unary_unary_rpc_method_handler(
                behavior, request_deserializer=lambda b: b, response_serializer=lambda b: b)
    return _Handler()


def scene_e_grpc():
    say("\n=== (e), part 2: the same checks over gRPC ===")
    method = "/agent_lineage_demo.Echo/Say"
    user, worker = generate(), generate()
    l0 = issue_delegation(user, issuer="user", delegate="worker", delegate_key=worker,
                          scope=[method], now=NOW)
    chain = [l0]
    interceptor = ProvenanceInterceptor(trust_anchors={"user": public_b64(user)}, audience=AUD,
                                        clock=lambda: NOW)
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2), interceptors=[interceptor],
                         options=list(RECOMMENDED_SERVER_OPTIONS))
    server.add_generic_rpc_handlers((_grpc_generic_handler(lambda req, ctx: req),))
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()
    try:
        # demo-only shortcut: a plaintext channel on localhost; a real deployment would use TLS
        channel = grpc.insecure_channel(f"127.0.0.1:{port}", options=list(RECOMMENDED_SERVER_OPTIONS))
        call = channel.unary_unary(method, request_serializer=lambda b: b,
                                   response_deserializer=lambda b: b)
        raw = b"hello"
        good_proof = issue_grpc_proof(worker, caller="worker", audience=AUD, method=method,
                                      raw_request=raw, chain=chain, now=NOW)
        reply = call(raw, metadata=provenance_metadata(chain, good_proof))
        say(f"    correctly-bound call: accepted, echoed back {reply!r}")
        check("(e.3) gRPC, valid call accepted", reply == raw)

        bad_proof = issue_grpc_proof(worker, caller="worker", audience="some-other-server",
                                     method=method, raw_request=raw, chain=chain, now=NOW)
        try:
            call(raw, metadata=provenance_metadata(chain, bad_proof))
        except grpc.RpcError as exc:
            say("    a proof made for a different server: refused")
            say(f"    server said: {exc.details()}")
            check("(e.4) gRPC, wrong-audience proof refused",
                  exc.code() == grpc.StatusCode.UNAUTHENTICATED and "wrong_audience" in exc.details())
        else:
            check("(e.4) gRPC, wrong-audience proof refused", False)
    finally:
        server.stop(None).wait(timeout=10)


class _TapWriteStream:
    """Wraps the real stdio write-stream to the unmodified downstream server, recording the
    JSON text of every message before it is sent, unchanged, on to that server. Lets scene (f)
    prove our `_meta` provenance field never reaches it, instead of just asserting we didn't
    mean to send it."""

    def __init__(self, inner, sink: list[str]):
        self._inner = inner
        self._sink = sink

    async def send(self, item):
        message = getattr(item, "message", item)
        try:
            self._sink.append(message.model_dump_json())
        except Exception:
            self._sink.append(str(message))
        await self._inner.send(item)

    def __getattr__(self, name):
        return getattr(self._inner, name)

    async def __aenter__(self):
        await self._inner.__aenter__()
        return self

    async def __aexit__(self, *exc):
        return await self._inner.__aexit__(*exc)


def _hash_tree(path: str) -> str:
    digest = hashlib.sha256()
    for root, dirs, files in os.walk(path):
        dirs.sort()
        files.sort()
        for name in files:
            full = os.path.join(root, name)
            digest.update(full.encode())
            with open(full, "rb") as f:
                digest.update(f.read())
    return digest.hexdigest()


def _init_throwaway_repo(repo: str) -> None:
    """Creates the demo's throwaway git repo, isolated from the real user's global/system git
    config: GIT_CONFIG_GLOBAL and GIT_CONFIG_SYSTEM point at an empty file, commit.gpgsign is
    forced off, and init gets an empty --template, so none of this demo run depends on, or is
    broken by, whatever hooks, templates or signing settings happen to be configured outside
    it (a global `commit.gpgsign = true` with no usable key would otherwise make `git commit`
    fail here -- not just in this user's real repos)."""
    empty_config = os.path.join(tempfile.gettempdir(),
                                f"agent-lineage-demo-empty-gitconfig-{os.getpid()}")
    open(empty_config, "w").close()
    env = dict(os.environ)
    env.pop("GIT_TEMPLATE_DIR", None)
    env["GIT_CONFIG_GLOBAL"] = empty_config
    env["GIT_CONFIG_SYSTEM"] = empty_config
    try:
        for cmd in (["git", "init", "-q", "--template=", repo],
                   ["git", "-C", repo, "config", "user.email", "demo@example.invalid"],
                   ["git", "-C", repo, "config", "user.name", "agent-lineage demo"]):
            subprocess.run(cmd, check=True, capture_output=True, env=env)
        with open(os.path.join(repo, "README.txt"), "w") as f:
            f.write("a throwaway repo, created only for this demo run.\n")
        subprocess.run(["git", "-C", repo, "add", "."], check=True, capture_output=True, env=env)
        subprocess.run(["git", "-c", "commit.gpgsign=false", "-C", repo, "commit", "-q", "-m",
                        "init"], check=True, capture_output=True, env=env)
    finally:
        os.remove(empty_config)


async def scene_f_official_server(require_all: bool = False):
    """Our guard, in a small proxy we wrote, placed in front of a real, unmodified copy of
    the official MCP reference server `mcp-server-git` (modelcontextprotocol/servers, MIT) --
    optional (`pip install -e '.[demo]'`), since it is a third-party package, not ours.

    The proxy is an ordinary `ProvenanceGuard`-guarded in-process `MCPServer`, exactly like
    scene (b) and (e): the demo's agent calls it with the provenance in the tool call's
    `_meta` under `agent-lineage/provenance`. Only if the guard accepts does the proxy's tool
    body run at all, and that body forwards the call to the real `mcp-server-git` subprocess
    with a plain `(name, arguments)` call that never carries `_meta` -- we do not modify
    mcp-server-git's own code at all; we sit in front of it, the way a user would.

    This is a small purpose-built proxy, not a generic argument-forwarding one: its one real argument
    (which repo to operate on) is fixed in the proxy's own code, not taken from the caller, the
    same way a real wrapper would not let a caller point mcp-server-git at an arbitrary path."""
    say("\n=== (f) Official MCP reference server, wrapped from outside ===")
    label = "(f) official mcp-server-git, wrapped from outside"
    try:
        import mcp_server_git  # noqa: F401
    except ImportError:
        skip(label, require_all,
             "mcp-server-git is not installed here (optional: pip install -e '.[demo]')")
        return
    if shutil.which("git") is None:
        skip(label, require_all, "the 'git' binary is not installed here")
        return

    repo = tempfile.mkdtemp(prefix="agent-lineage-demo-git-")
    try:
        try:
            _init_throwaway_repo(repo)
        except Exception as exc:
            skip(label, require_all,
                f"could not set up a throwaway git repo for this demo ({exc})")
            return
        before = _hash_tree(repo)

        user, worker = generate(), generate()
        l0 = issue_delegation(user, issuer="user", delegate="worker", delegate_key=worker,
                              scope=["git_status"], now=NOW)
        chain = [l0]
        guard = ProvenanceGuard(trust_anchors={"user": public_b64(user)}, audience=AUD,
                                clock=lambda: NOW)

        forwarded: list[str] = []
        sent_downstream: list[str] = []
        params = StdioServerParameters(command=sys.executable,
                                       args=["-m", "mcp_server_git", "--repository", repo])
        stack = contextlib.AsyncExitStack()
        try:
            read, write = await stack.enter_async_context(stdio_client(params))
            real = await stack.enter_async_context(
                ClientSession(read, _TapWriteStream(write, sent_downstream)))
            await real.initialize()
        except Exception as exc:
            await stack.aclose()
            skip(label, require_all,
                f"could not start or connect to the real mcp-server-git server ({exc})")
            return

        async with stack:
            async def _forward(tool: str, args: dict) -> str:
                # demo-only shortcut: the tool name is forwarded as sent, but the arguments
                # are not -- see scene_f_official_server's docstring for why.
                forwarded.append(tool)  # never reached for a call the guard refuses
                result = await real.call_tool(tool, args)
                return result.content[0].text if result.content else ""

            proxy = MCPServer("demo-git-proxy")

            @proxy.tool(name="git_status")
            @guard.require(name="git_status")
            async def git_status_proxy(ctx: Context) -> str:
                return await _forward("git_status", {"repo_path": repo})

            @proxy.tool(name="git_log")
            @guard.require(name="git_log")
            async def git_log_proxy(ctx: Context) -> str:
                return await _forward("git_log", {"repo_path": repo})

            say("    the proof travels in the tools/call request's _meta, under")
            say(f"    {META_KEY!r} -- from the demo's agent to our proxy only; the proxy")
            say("    strips it before forwarding to the real git server below.")

            ok_proof = issue_proof(worker, caller="worker", audience=AUD, tool="git_status",
                                   args={}, chain=chain, now=NOW)
            async with Client(proxy) as c:
                r1 = await c.call_tool("git_status", {},
                                       meta=provenance_meta(chain, ok_proof))
            say("    git_status (granted): " +
                ("accepted" if not r1.is_error else f"unexpectedly refused: {r1.content[0].text}"))
            check("(f.1) proxied call to the real git server accepted", not r1.is_error)

            bad_proof = issue_proof(worker, caller="worker", audience=AUD, tool="git_log",
                                    args={}, chain=chain, now=NOW)
            async with Client(proxy) as c:
                r2 = await c.call_tool("git_log", {},
                                       meta=provenance_meta(chain, bad_proof))
            say(f"    git_log (never granted): refused: {r2.content[0].text}")
            check("(f.2) tool outside scope refused before reaching the real server",
                  r2.is_error and "tool_not_in_scope" in r2.content[0].text)
            check("(f.3) the refused call was never forwarded to the real server",
                  forwarded == ["git_status"])

        after = _hash_tree(repo)
        check("(f.4) the real repository is byte-for-byte unchanged", before == after)
        # Informational, not a pass/fail check: this holds by construction (the proxy only
        # ever builds its own (name, arguments) call to the real server, never our _meta), so
        # it cannot meaningfully fail -- see the TapWriteStream docstring above for what it
        # does prove (that construction is actually what runs, byte for byte, on the wire).
        observe("(f.5) the unmodified server never received our provenance field",
                not any(META_KEY in m for m in sent_downstream))
    finally:
        shutil.rmtree(repo, ignore_errors=True)
