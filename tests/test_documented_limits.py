"""One test for each limit docs/limits.md states under "What this does not do", so a line there
cannot outlive the behaviour it describes. These pin what the code does today; they are not
claims that it is what it should do."""
import logging

import grpc
import pytest
from starlette.datastructures import Headers

from agent_lineage import issue_delegation, issue_proof, verify_invocation
from agent_lineage.grpc_binding import issue_grpc_proof, provenance_metadata
from agent_lineage.keys import generate, public_b64
from agent_lineage.mcp_binding import _bearer_token

from _grpc_proto import echo_pb2
from _grpc_world import AUD, METHOD, build_world, say, serving
import test_mcp_binding as mcp_world


def _events(caplog):
    return [r.audit["event"] for r in caplog.records if hasattr(r, "audit")]


def test_grpc_uses_up_the_nonce_and_logs_accepted_before_decoding_the_request(caplog):
    w = build_world()
    garbage = b"\xff\xfe not a protobuf message"
    proof = issue_grpc_proof(w["worker"], caller="worker", audience=AUD, method=METHOD,
                             raw_request=garbage, chain=w["chain"], nonce="n")
    metadata = provenance_metadata(w["chain"], proof)
    with caplog.at_level(logging.INFO, logger="agent_lineage.audit"):
        with serving(w) as (_, address):
            raw_call = grpc.insecure_channel(address).unary_unary(
                METHOD, request_serializer=lambda x: x, response_deserializer=lambda x: x)
            for expected in (grpc.StatusCode.INVALID_ARGUMENT, grpc.StatusCode.UNAUTHENTICATED):
                with pytest.raises(grpc.RpcError) as exc:
                    raw_call(garbage, metadata=metadata)
                assert exc.value.code() == expected
    assert "replayed" in exc.value.details()
    assert _events(caplog) == ["accepted", "refused"]
    assert w["ran"] == []


def test_grpc_does_not_read_an_authorization_header():
    """The proof has no `ath`. If the header counted as a token, this would be refused."""
    w = build_world()
    proof = issue_grpc_proof(w["worker"], caller="worker", audience=AUD, method=METHOD,
                             raw_request=echo_pb2().SayRequest(text="hi").SerializeToString(),
                             chain=w["chain"])
    metadata = provenance_metadata(w["chain"], proof) + [("authorization", "Bearer some-token")]
    with serving(w) as (stub, _):
        assert stub.Say(echo_pb2().SayRequest(text="hi"), metadata=metadata).text == "echo:hi"


@pytest.mark.parametrize("raw", [
    [(b"authorization", b"Basic abc")],
    [(b"authorization", b"Bearer ")],
    [(b"authorization", b"Basic abc"), (b"authorization", b"Bearer tok")],
], ids=["not-bearer", "empty-token", "bearer-in-a-later-header"])
def test_mcp_finds_no_token_in_these_headers_so_ath_is_not_checked(raw):
    headers = Headers(raw=raw)
    assert _bearer_token(headers) is None
    w = mcp_world.build_world()  # no access_token configured, require_token_binding off
    meta = mcp_world.meta_for(w, "read_issue", {"id": 7}, access_token="another-token")
    ctx = mcp_world.FakeCtx(meta, headers)
    assert w["guard"].check(ctx, "read_issue", {"id": 7}).caller == "worker"


def test_mcp_reads_only_the_first_of_two_bearer_headers():
    headers = Headers(raw=[(b"authorization", b"Bearer one"), (b"authorization", b"Bearer two")])
    assert _bearer_token(headers) == "one"


def test_an_unknown_grpc_method_writes_no_audit_record(caplog):
    w = build_world()
    with caplog.at_level(logging.INFO, logger="agent_lineage.audit"):
        with serving(w) as (_, address):
            raw_call = grpc.insecure_channel(address).unary_unary("/no.such.Service/Method")
            with pytest.raises(grpc.RpcError) as exc:
                raw_call(b"")
    assert exc.value.code() == grpc.StatusCode.UNIMPLEMENTED
    assert _events(caplog) == []


def test_one_key_may_appear_under_two_agent_names():
    user, shared = generate(), generate()
    l0 = issue_delegation(user, issuer="user", delegate="first", delegate_key=shared, scope=["t"])
    l1 = issue_delegation(shared, issuer="first", delegate="second", delegate_key=shared,
                          scope=["t"], ttl=1800, prev=l0)
    proof = issue_proof(shared, caller="second", audience="s", tool="t", args={}, chain=[l0, l1])
    result = verify_invocation([l0, l1], proof, tool="t", args={}, audience="s",
                               trust_anchors={"user": public_b64(user)})
    assert result.chain == ["user", "first", "second"]


def test_identity_check_is_not_asked_about_the_root_issuer():
    user, agent = generate(), generate()
    chain = [issue_delegation(user, issuer="user", delegate="agent", delegate_key=agent,
                              scope=["t"])]
    proof = issue_proof(agent, caller="agent", audience="s", tool="t", args={}, chain=chain)
    asked = []
    verify_invocation(chain, proof, tool="t", args={}, audience="s",
                      trust_anchors={"user": public_b64(user)},
                      identity_check=lambda sub, cnf: asked.append(sub) or True)
    assert asked == ["agent"]
