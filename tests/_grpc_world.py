"""Shared fixtures for the gRPC binding tests: a tiny Echo service, a world (user -> orch ->
worker chain), and helpers to run a real server on 127.0.0.1 and send a signed call."""
import contextlib
from concurrent import futures

import grpc

from agent_lineage import issue_delegation
from agent_lineage.grpc_binding import (ProvenanceInterceptor, RECOMMENDED_SERVER_OPTIONS,
                                        issue_grpc_proof, provenance_metadata)
from agent_lineage.keys import generate, public_b64

from _grpc_proto import echo_pb2, echo_pb2_grpc

AUD = "issues-server"
METHOD = "/agent_lineage_test.Echo/Say"
DELETE_METHOD = "/agent_lineage_test.Echo/Delete"
STREAM_METHOD = "/agent_lineage_test.Echo/SayClientStream"
SERVER_STREAM_METHOD = "/agent_lineage_test.Echo/SayServerStream"


class EchoServicer:
    def __init__(self, ran):
        self.ran = ran

    def Say(self, request, context):
        self.ran.append(("Say", request.text))
        return echo_pb2().SayReply(text="echo:" + request.text)

    def Delete(self, request, context):
        self.ran.append(("Delete", request.text))
        return echo_pb2().SayReply(text="deleted:" + request.text)

    def SayClientStream(self, request_iterator, context):
        raise AssertionError("must never run: streaming is refused before the handler")

    def SayServerStream(self, request, context):
        raise AssertionError("must never run: streaming is refused before the handler")
        yield  # pragma: no cover


def build_world(**interceptor_kw):
    """user -> orch -> worker. Worker may call only Say; orch (but not worker) may also
    call Delete, used as the "confused deputy" scope check."""
    user, orch, worker = generate(), generate(), generate()
    l0 = issue_delegation(user, issuer="user", delegate="orch", delegate_key=orch,
                          scope=[METHOD, DELETE_METHOD])
    l1 = issue_delegation(orch, issuer="orch", delegate="worker", delegate_key=worker,
                          scope=[METHOD], ttl=1800, prev=l0)
    ran = []
    interceptor = ProvenanceInterceptor(trust_anchors={"user": public_b64(user)}, audience=AUD,
                                        **interceptor_kw)
    return dict(user=user, orch=orch, worker=worker, chain=[l0, l1], ran=ran,
                interceptor=interceptor, servicer=EchoServicer(ran))


@contextlib.contextmanager
def serving(w, *, options=RECOMMENDED_SERVER_OPTIONS):
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4),
                         interceptors=[w["interceptor"]], options=list(options))
    echo_pb2_grpc().add_EchoServicer_to_server(w["servicer"], server)
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()
    try:
        channel = grpc.insecure_channel(f"127.0.0.1:{port}", options=list(options))
        yield echo_pb2_grpc().EchoStub(channel), f"127.0.0.1:{port}"
    finally:
        server.stop(None).wait(timeout=10)


def say(stub, w, *, tool=METHOD, args_text="hi", sign_for_text=None, nonce="nonce-1",
        caller="worker", audience=AUD, **call_kw):
    """Build and send a request to whichever method `tool` names. `sign_for_text`, if given,
    signs the proof against a DIFFERENT text than what is actually sent -- i.e. tampering
    with args after signing. Extra `call_kw` (e.g. compression, timeout) pass straight to
    the underlying stub call."""
    request = echo_pb2().SayRequest(text=args_text)
    signed_bytes = (echo_pb2().SayRequest(text=sign_for_text).SerializeToString()
                    if sign_for_text is not None else request.SerializeToString())
    signer = w["worker"] if caller == "worker" else w["orch"]
    proof = issue_grpc_proof(signer, caller=caller, audience=audience, method=tool,
                             raw_request=signed_bytes, chain=w["chain"], nonce=nonce)
    metadata = provenance_metadata(w["chain"], proof)
    rpc = stub.Delete if tool == DELETE_METHOD else stub.Say
    return rpc(request, metadata=metadata, **call_kw)
