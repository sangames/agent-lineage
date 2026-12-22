"""gRPC binding tests: a real server on 127.0.0.1 (the OS picks the port), the official
grpcio client. The provenance travels in call metadata; the interceptor must fail closed.

Same attacks as tests/test_mcp_binding.py, run through gRPC instead, to prove the same
verifier gives the same answer regardless of transport. No new rule is being tested here --
see tests/test_grpc_failure_modes.py for what is actually gRPC-specific.
"""
import json
import logging

import grpc
import pytest

from agent_lineage import issue_delegation, issue_proof
from agent_lineage.errors import VerificationError
from agent_lineage.grpc_binding import issue_grpc_proof, provenance_metadata
from agent_lineage.keys import generate, public_b64
from agent_lineage.mcp_binding import META_KEY, ProvenanceGuard as McpProvenanceGuard

from _grpc_proto import echo_pb2
from _grpc_world import AUD, DELETE_METHOD, METHOD, build_world, say, serving


def test_happy_path_ok():
    w = build_world()
    with serving(w) as (stub, _):
        reply = say(stub, w)
    assert reply.text == "echo:hi"
    assert w["ran"] == [("Say", "hi")]


def test_tampered_args_after_signing_is_proof_not_bound():
    w = build_world()
    with serving(w) as (stub, _):
        with pytest.raises(grpc.RpcError) as exc:
            say(stub, w, sign_for_text="not what was actually sent")
    assert exc.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert "proof_not_bound" in exc.value.details()
    assert w["ran"] == []


def test_replay_is_refused_the_second_time():
    w = build_world()
    with serving(w) as (stub, _):
        first = say(stub, w, nonce="reused")
        with pytest.raises(grpc.RpcError) as exc:
            say(stub, w, nonce="reused")
    assert first.text == "echo:hi"
    assert exc.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert "replayed" in exc.value.details()
    assert w["ran"] == [("Say", "hi")]


def test_wrong_audience_is_refused():
    w = build_world()
    with serving(w) as (stub, _):
        with pytest.raises(grpc.RpcError) as exc:
            say(stub, w, audience="some-other-server")
    assert exc.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert "wrong_audience" in exc.value.details()
    assert w["ran"] == []


def test_widened_scope_confused_deputy_is_refused():
    """Orchestrator itself may call Delete; worker may not. A proof whose `tool` claim
    correctly matches the method actually called is still refused as tool_not_in_scope,
    because Delete is not in worker's own granted scope."""
    w = build_world()
    with serving(w) as (stub, _):
        with pytest.raises(grpc.RpcError) as exc:
            say(stub, w, tool=DELETE_METHOD)
    assert exc.value.code() == grpc.StatusCode.PERMISSION_DENIED
    assert "tool_not_in_scope" in exc.value.details()
    assert w["ran"] == []


def test_client_helper_round_trips_chain_and_proof():
    w = build_world()
    raw = echo_pb2().SayRequest(text="hi").SerializeToString()
    proof = issue_grpc_proof(w["worker"], caller="worker", audience=AUD, method=METHOD,
                             raw_request=raw, chain=w["chain"])
    metadata = provenance_metadata(w["chain"], proof)
    assert len(metadata) == 1
    key, value = metadata[0]
    assert key == "agent-lineage-provenance-bin"
    entry = json.loads(value)
    assert entry["chain"] == w["chain"]
    assert entry["proof"] == proof


def test_audit_log_has_no_args_or_tokens(caplog):
    w = build_world()
    with caplog.at_level(logging.INFO, logger="agent_lineage.audit"):
        with serving(w) as (stub, _):
            say(stub, w, args_text="super-secret-argument")
            with pytest.raises(grpc.RpcError):
                say(stub, w, tool=DELETE_METHOD)
    accepted = [r for r in caplog.records if '"event": "accepted"' in r.message]
    refused = [r for r in caplog.records if '"event": "refused"' in r.message]
    assert len(accepted) == 1 and len(refused) == 1
    for record in accepted + refused:
        assert "super-secret-argument" not in record.message
        assert w["chain"][0] not in record.message
        assert w["chain"][1] not in record.message


def test_mcp_proof_does_not_verify_on_grpc():
    """A proof built for the MCP binding (JCS-digested JSON args) must not verify when fed
    through the gRPC interceptor, which digests raw protobuf bytes instead."""
    w = build_world()
    mcp_style_proof = issue_proof(w["worker"], caller="worker", audience=AUD, tool=METHOD,
                                  args={"id": 7}, chain=w["chain"])
    with serving(w) as (stub, _):
        metadata = provenance_metadata(w["chain"], mcp_style_proof)
        with pytest.raises(grpc.RpcError) as exc:
            stub.Say(echo_pb2().SayRequest(text="hi"), metadata=metadata)
    assert exc.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert "proof_not_bound" in exc.value.details()
    assert w["ran"] == []


def test_grpc_proof_does_not_verify_on_mcp():
    """A proof built for the gRPC binding (a raw-bytes digest) must not verify against the
    MCP ProvenanceGuard, which expects an RFC 8785 JCS digest of JSON args instead."""
    user, orch, worker = generate(), generate(), generate()
    l0 = issue_delegation(user, issuer="user", delegate="orch", delegate_key=orch,
                          scope=["read_issue"])
    l1 = issue_delegation(orch, issuer="orch", delegate="worker", delegate_key=worker,
                          scope=["read_issue"], ttl=1800, prev=l0)
    chain = [l0, l1]
    grpc_style_proof = issue_grpc_proof(worker, caller="worker", audience=AUD,
                                        method="read_issue", raw_request=b"some raw bytes",
                                        chain=chain)
    guard = McpProvenanceGuard(trust_anchors={"user": public_b64(user)}, audience=AUD)

    class FakeRequestContext:
        meta = {META_KEY: {"chain": chain, "proof": grpc_style_proof}}
        params = None

    class FakeCtx:
        headers = None
        request_context = FakeRequestContext()

    with pytest.raises(VerificationError) as exc:
        guard.check(FakeCtx(), "read_issue", {"id": 7})
    assert exc.value.code.value == "proof_not_bound"
