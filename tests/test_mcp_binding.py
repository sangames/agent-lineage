"""MCP binding tests: a real in-process MCP server and client (official Python SDK).
The provenance travels in the tools/call `_meta`; the guard must fail closed."""
import json
import logging

import jwt
import pytest
from mcp import Client
from mcp.server.mcpserver import Context, MCPServer

from agent_lineage import issue_delegation, issue_proof
from agent_lineage.keys import generate, public_b64
from agent_lineage.mcp_binding import META_KEY, ProvenanceGuard, provenance_meta

pytestmark = pytest.mark.anyio
AUD = "issues-server"


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def world():
    return build_world()


def build_world(**guard_kw):
    """user -> orchestrator -> worker. Worker may call only read_issue."""
    user, orch, worker = generate(), generate(), generate()
    l0 = issue_delegation(user, issuer="user", delegate="orch", delegate_key=orch,
                          scope=["read_issue", "post_comment"])
    l1 = issue_delegation(orch, issuer="orch", delegate="worker", delegate_key=worker,
                          scope=["read_issue"], ttl=1800, prev=l0)
    ran = []
    guard = ProvenanceGuard(trust_anchors={"user": public_b64(user)}, audience=AUD, **guard_kw)
    server = MCPServer("issues")

    @server.tool()
    @guard.require
    async def read_issue(id: int, ctx: Context) -> str:
        ran.append(("read_issue", id))
        return f"issue {id}"

    @server.tool()
    @guard.require
    async def delete_repo(name: str, ctx: Context) -> str:
        ran.append(("delete_repo", name))
        return "deleted"

    return dict(server=server, worker=worker, chain=[l0, l1], ran=ran, guard=guard)


def meta_for(w, tool, args, audience=AUD, **kw):
    proof = issue_proof(w["worker"], caller="worker", audience=audience, tool=tool, args=args, chain=w["chain"], **kw)
    return provenance_meta(w["chain"], proof)


def text(result):
    return result.content[0].text


async def test_valid_call_runs_tool(world):
    async with Client(world["server"]) as c:
        r = await c.call_tool("read_issue", {"id": 7}, meta=meta_for(world, "read_issue", {"id": 7}))
    assert not r.is_error and text(r) == "issue 7"
    assert world["ran"] == [("read_issue", 7)]


async def test_missing_provenance_is_rejected(world):
    async with Client(world["server"]) as c:
        r = await c.call_tool("read_issue", {"id": 7})
    assert r.is_error and "malformed" in text(r)
    assert world["ran"] == []


async def test_confused_deputy_out_of_scope_tool(world):
    """An injected instruction makes the worker call delete_repo. It signs a valid proof,
    but its final slip does not allow delete_repo, so the server refuses."""
    args = {"name": "prod"}
    async with Client(world["server"]) as c:
        r = await c.call_tool("delete_repo", args, meta=meta_for(world, "delete_repo", args))
    assert r.is_error and "tool_not_in_scope" in text(r)
    assert world["ran"] == []


async def test_proof_reused_for_another_tool(world):
    """A proof signed for read_issue is attached to a delete_repo call."""
    async with Client(world["server"]) as c:
        r = await c.call_tool("delete_repo", {"name": "prod"},
                              meta=meta_for(world, "read_issue", {"name": "prod"}))
    assert r.is_error and "proof_not_bound" in text(r)
    assert world["ran"] == []


async def test_arguments_tampered_in_transit(world):
    async with Client(world["server"]) as c:
        r = await c.call_tool("read_issue", {"id": 8}, meta=meta_for(world, "read_issue", {"id": 7}))
    assert r.is_error and "proof_not_bound" in text(r)


async def test_replayed_call(world):
    meta = meta_for(world, "read_issue", {"id": 7})
    async with Client(world["server"]) as c:
        first = await c.call_tool("read_issue", {"id": 7}, meta=meta)
        second = await c.call_tool("read_issue", {"id": 7}, meta=meta)
    assert not first.is_error
    assert second.is_error and "replayed" in text(second)
    assert world["ran"] == [("read_issue", 7)]


async def test_proof_made_for_another_server(world):
    """Cross-server replay: a proof captured at another server is sent here."""
    meta = meta_for(world, "read_issue", {"id": 7}, audience="other-server")
    async with Client(world["server"]) as c:
        r = await c.call_tool("read_issue", {"id": 7}, meta=meta)
    assert r.is_error and "wrong_audience" in text(r)
    assert world["ran"] == []


async def test_garbage_meta_is_rejected(world):
    async with Client(world["server"]) as c:
        r = await c.call_tool("read_issue", {"id": 7}, meta={META_KEY: {"chain": "nope", "proof": 1}})
    assert r.is_error and "malformed" in text(r)


def test_guard_requires_ctx_parameter():
    guard = ProvenanceGuard(trust_anchors={}, audience=AUD)
    with pytest.raises(TypeError):
        @guard.require
        async def no_ctx(id: int) -> str:
            return ""


# ---- token binding through the guard -------------------------------------------------------
# The in-process MCP client cannot set HTTP headers (Client has no `headers` argument and the
# in-memory transport has no request object, so ctx.headers is None). So: the explicit token and
# require_token_binding are tested through the real in-process server; the Authorization header is
# tested below with a stand-in ctx that carries headers.

async def test_guard_with_matching_access_token(tok="tok-1"):
    w = build_world(access_token=tok)
    meta = meta_for(w, "read_issue", {"id": 7}, access_token=tok)
    async with Client(w["server"]) as c:
        r = await c.call_tool("read_issue", {"id": 7}, meta=meta)
    assert not r.is_error and w["ran"] == [("read_issue", 7)]


async def test_guard_with_wrong_access_token():
    w = build_world(access_token="tok-1")
    meta = meta_for(w, "read_issue", {"id": 7}, access_token="tok-2")
    async with Client(w["server"]) as c:
        r = await c.call_tool("read_issue", {"id": 7}, meta=meta)
    assert r.is_error and "proof_not_bound" in text(r) and w["ran"] == []


async def test_guard_require_token_binding_without_a_token():
    """In-process there are no headers, so no token can be found: refuse."""
    w = build_world(require_token_binding=True)
    meta = meta_for(w, "read_issue", {"id": 7}, access_token="tok-1")
    async with Client(w["server"]) as c:
        r = await c.call_tool("read_issue", {"id": 7}, meta=meta)
    assert r.is_error and "proof_not_bound" in text(r) and w["ran"] == []


class FakeCtx:
    """Just enough of Context for ProvenanceGuard.check: _meta plus optional HTTP headers."""
    def __init__(self, meta, headers=None):
        from types import SimpleNamespace
        self.request_context = SimpleNamespace(meta=meta)
        self.headers = headers


def _check(guard, w, headers, **kw):
    proof_token = kw.pop("proof_token", "tok-1")
    meta = meta_for(w, "read_issue", {"id": 7}, access_token=proof_token)
    return guard.check(FakeCtx(meta, headers), "read_issue", {"id": 7}, **kw)


def test_bearer_header_is_used_when_no_explicit_token():
    from agent_lineage import VerificationError
    w = build_world()
    guard = w["guard"]
    assert _check(guard, w, {"Authorization": "Bearer tok-1"}).caller == "worker"
    w = build_world()
    with pytest.raises(VerificationError) as e:
        _check(w["guard"], w, {"Authorization": "Bearer tok-2"})
    assert e.value.code.value == "proof_not_bound"


@pytest.mark.parametrize("headers", [{"authorization": "bearer tok-1"}, {"AUTHORIZATION": "Bearer   tok-1 "}],
                         ids=["lowercase", "uppercase+spaces"])
def test_bearer_header_name_and_scheme_are_case_insensitive(headers):
    w = build_world()
    assert _check(w["guard"], w, headers).caller == "worker"


def test_explicit_token_beats_the_header():
    from agent_lineage import VerificationError
    w = build_world()
    # header says tok-2 (wrong) but the explicit argument says tok-1 (right): explicit wins
    assert _check(w["guard"], w, {"Authorization": "Bearer tok-2"}, access_token="tok-1").caller == "worker"
    w = build_world()
    # and the other way round: explicit tok-2 is wrong even though the header is right
    with pytest.raises(VerificationError):
        _check(w["guard"], w, {"Authorization": "Bearer tok-1"}, access_token="tok-2")


def test_guard_level_token_beats_the_header():
    w = build_world(access_token="tok-1")
    assert _check(w["guard"], w, {"Authorization": "Bearer tok-2"}).caller == "worker"


@pytest.mark.parametrize("headers", [None, {}, {"Authorization": "Basic dXNlcjpwYXNz"}, {"Authorization": "Bearer"}],
                         ids=["none", "empty", "basic", "bearer-without-token"])
def test_no_usable_header_means_no_token(headers):
    from agent_lineage import VerificationError
    w = build_world()          # not required: the proof's ath is simply ignored
    assert _check(w["guard"], w, headers).caller == "worker"
    w = build_world(require_token_binding=True)
    with pytest.raises(VerificationError) as e:
        _check(w["guard"], w, headers)
    assert e.value.code.value == "proof_not_bound"


# ---- trust anchors, identity_check and the audit log through the guard ---------------------------

def test_the_guard_checks_every_anchor_at_startup():
    from agent_lineage import AnchorConfigError
    with pytest.raises(AnchorConfigError):
        ProvenanceGuard(trust_anchors={"user": {"keys": [], "max_scopes": []}}, audience=AUD)
    with pytest.raises(AnchorConfigError):
        ProvenanceGuard(trust_anchors={"ok": "AAAA", "bad": 5}, audience=AUD)


def test_the_guard_accepts_the_object_form_of_an_anchor():
    guard = build_world()["guard"]
    anchors = {"user": {"keys": [{"key": public_key_text(guard)}], "max_scope": ["read_issue", "post_comment"]}}
    assert ProvenanceGuard(trust_anchors=anchors, audience=AUD).trust_anchors["user"].max_scope


def public_key_text(guard):
    """The b64u text of the guard's first anchor key (for rebuilding an anchor in the test)."""
    from cryptography.hazmat.primitives import serialization
    from agent_lineage.keys import b64u
    raw = guard.trust_anchors["user"].keys[0].key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return b64u(raw)


async def test_identity_check_through_the_guard_blocks_an_unlisted_delegate():
    w = build_world(identity_check=lambda sub, cnf: sub == "orch")  # "worker" is not allowed
    async with Client(w["server"]) as c:
        r = await c.call_tool("read_issue", {"id": 7}, meta=meta_for(w, "read_issue", {"id": 7}))
    assert r.is_error and "wrong_signer" in text(r) and w["ran"] == []


async def test_identity_check_through_the_guard_lets_listed_delegates_through():
    w = build_world(identity_check=lambda sub, cnf: sub in ("orch", "worker"))
    async with Client(w["server"]) as c:
        r = await c.call_tool("read_issue", {"id": 7}, meta=meta_for(w, "read_issue", {"id": 7}))
    assert not r.is_error and w["ran"] == [("read_issue", 7)]


async def test_an_accepted_call_is_logged_as_one_structured_record(caplog):
    import json
    w = build_world()
    with caplog.at_level(logging.INFO, logger="agent_lineage.audit"):
        async with Client(w["server"]) as c:
            r = await c.call_tool("read_issue", {"id": 7}, meta=meta_for(w, "read_issue", {"id": 7}, nonce="n-77"))
    assert not r.is_error
    [rec] = [x for x in caplog.records if x.name == "agent_lineage.audit"]
    assert rec.levelno == logging.INFO
    assert rec.audit["root"] == "user" and rec.audit["chain"] == ["user", "orch", "worker"]
    assert (rec.audit["caller"], rec.audit["tool"], rec.audit["aud"], rec.audit["nonce"]) == \
        ("worker", "read_issue", AUD, "n-77")
    assert isinstance(rec.audit["time"], int)
    assert json.loads(rec.getMessage()) == rec.audit          # the message itself is the JSON record
    assert "issue 7" not in rec.getMessage() and w["chain"][0].split(".")[2] not in rec.getMessage()


async def test_a_refused_call_writes_a_refused_record_not_an_accepted_one(caplog):
    w = build_world()
    with caplog.at_level(logging.INFO, logger="agent_lineage.audit"):
        async with Client(w["server"]) as c:
            r = await c.call_tool("delete_repo", {"name": "prod"}, meta=meta_for(w, "delete_repo", {"name": "prod"}))
    assert r.is_error and "tool_not_in_scope" in text(r)
    records = [x for x in caplog.records if x.name == "agent_lineage.audit"]
    assert len(records) == 1
    record = json.loads(records[0].getMessage())
    assert record["event"] == "refused"
    assert record["error"] == "tool_not_in_scope"
    assert record["root"] == "user" and record["chain"] == ["user", "orch", "worker"]
    assert record["tool"] == "delete_repo"
    assert "args" not in record and "name" not in json.dumps(record)  # no arguments, ever


async def test_refused_call_audit_log_stays_valid_single_line_json(caplog):
    """The best-effort peek that fills a refused call's log record reads a chain WITHOUT
    checking it, so a crafted claim could try to break the log line (a quote, a newline, an
    attempted second JSON object...). json.dumps escapes every one of those inside a string
    value, so the line stays one line and one JSON value however nasty the input was."""
    w = build_world()
    nasty = 'mallory"}\n{"injected": true, "x": "\x00\r\n​'
    stranger = generate()
    claims = {"iss": "user", "sub": nasty, "cnf": public_b64(stranger), "scope": ["read_issue"],
             "iat": 0, "exp": 99_999_999_999}
    bad_root = jwt.encode(claims, stranger, algorithm="EdDSA", headers={"typ": "al-delegation+jwt"})
    chain = [bad_root]
    proof = issue_proof(stranger, caller=nasty, audience=AUD, tool="read_issue", args={"id": 7}, chain=chain)
    with caplog.at_level(logging.INFO, logger="agent_lineage.audit"):
        async with Client(w["server"]) as c:
            r = await c.call_tool("read_issue", {"id": 7}, meta=provenance_meta(chain, proof))
    assert r.is_error
    records = [x for x in caplog.records if x.name == "agent_lineage.audit"]
    assert len(records) == 1
    line = records[0].getMessage()
    assert "\n" not in line and "\r" not in line, "the log line must stay exactly one line"
    record = json.loads(line)  # must parse as exactly one JSON value, not two spliced together
    assert record["event"] == "refused"
    assert nasty in record["chain"]  # the nasty string survived, as DATA, not as log structure


async def test_a_raising_identity_check_is_logged_and_refused(caplog):
    def boom(sub, cnf):
        raise RuntimeError("directory is down")
    w = build_world(identity_check=boom)
    with caplog.at_level(logging.ERROR, logger="agent_lineage.audit"):
        async with Client(w["server"]) as c:
            r = await c.call_tool("read_issue", {"id": 7}, meta=meta_for(w, "read_issue", {"id": 7}))
    assert r.is_error and "wrong_signer" in text(r) and w["ran"] == []
    assert any(x.levelno == logging.ERROR and x.exc_info for x in caplog.records)


# ---- arguments must be a JSON object ------------------------------------------------------

async def _call_with_params(params):
    """Run a guarded no-argument tool with `params` as the request's raw params, and a proof
    signed over {}. Returns (error text or None, times the tool ran, audit records)."""
    from types import SimpleNamespace

    from mcp.server.mcpserver.exceptions import ToolError

    w = build_world()
    ran = []

    @w["guard"].require(name="read_issue")
    async def tool(ctx: Context) -> str:
        ran.append(True)
        return "ok"

    ctx = SimpleNamespace(headers=None, request_context=SimpleNamespace(
        meta=meta_for(w, "read_issue", {}), params=params))
    try:
        await tool(ctx=ctx)
    except ToolError as err:
        return str(err), len(ran)
    return None, len(ran)


@pytest.mark.parametrize("value", [None, [], "", 0, False, [1], "x"],
                         ids=["null", "empty-list", "empty-string", "zero", "false", "list", "string"])
async def test_arguments_that_are_not_an_object_are_malformed(value, caplog):
    with caplog.at_level(logging.INFO, logger="agent_lineage.audit"):
        error, ran = await _call_with_params({"name": "read_issue", "arguments": value})
    assert error and "malformed" in error
    assert ran == 0
    assert [r.audit["event"] for r in caplog.records if hasattr(r, "audit")] == ["refused"]


async def test_a_missing_arguments_key_means_an_empty_object():
    assert await _call_with_params({"name": "read_issue"}) == (None, 1)
